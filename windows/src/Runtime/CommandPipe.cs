using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Persona.Runtime;

/// <summary>
/// Командные каналы Persona (одна строка ASCII/UTF-8 на подключение, доступ — только SID текущего пользователя):
///   Persona.GUI.&lt;SID&gt;             — GUI (ярлыки профилей, «показать окно», open-browser);
///   Persona.CLI.&lt;SID&gt;.&lt;id:N&gt;      — супервизор «--launch» профиля (open-browser от его приложения).
/// Сервер однопоточный, читает не больше 16 КиБ до '\n' с таймаутом 2 с и передаёт обработчику PID клиента.
/// </summary>
public static class CommandPipe
{
    public const int MaxLineBytes = 16 * 1024;
    public static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(2);

    private static string? _sid;
    public static string Sid => _sid ??= WindowsIdentity.GetCurrent().User?.Value ?? "user";

    public static string GuiName(string? sid = null) => "Persona.GUI." + (sid ?? Sid);
    public static string CliName(Guid profileId) => CliName(Sid, profileId);
    public static string CliName(string sid, Guid profileId) => $"Persona.CLI.{sid}.{profileId:N}";
    public static string FullPath(string name) => @"\\.\pipe\" + name;

    /// <summary>
    /// Отправить одну строку серверу канала. requireSameExe — сервер должен быть тем же Persona.exe
    /// (защита от подмены канала чужим процессом при передаче ссылок входа).
    /// </summary>
    public static bool Send(string name, string line, int attempts = 3, int connectTimeoutMs = 2000, bool requireSameExe = false)
    {
        if (line.Contains('\n') || line.Contains('\r')) return false;
        var bytes = Encoding.UTF8.GetBytes(line + "\n");
        if (bytes.Length > MaxLineBytes) return false;
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            try
            {
                using var client = new NamedPipeClientStream(".", name, PipeDirection.Out, PipeOptions.None,
                    TokenImpersonationLevel.Identification);
                client.Connect(connectTimeoutMs);
                if (requireSameExe && !ServerIsSameExe(client)) return false;
                client.Write(bytes, 0, bytes.Length);
                client.Flush();
                try { client.WaitForPipeDrain(); } catch { }
                return true;
            }
            catch { if (attempt + 1 < attempts) Thread.Sleep(300); }
        }
        return false;
    }

    private static bool ServerIsSameExe(NamedPipeClientStream client)
    {
        try
        {
            if (!Native.GetNamedPipeServerProcessId(client.SafePipeHandle, out var pid) || pid == 0) return false;
            var serverPath = Native.ProcessPath((int)pid);
            var self = Environment.ProcessPath;
            return serverPath != null && self != null && string.Equals(serverPath, self, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    /// <summary>
    /// Фоновый сервер канала. onCommand(строка, PID клиента) вызывается в потоке сервера — долгую работу выносите
    /// (Dispatcher.BeginInvoke / Task.Run). Остановка — через token.
    /// </summary>
    public static Thread Serve(string name, Action<string, int> onCommand, CancellationToken token = default) =>
        Serve(name, (line, pid, _) => onCommand(line, pid), token);

    /// <summary>
    /// Фоновый сервер канала. onCommand(строка, PID клиента, путь exe клиента) вызывается в потоке сервера —
    /// долгую работу выносите (Dispatcher.BeginInvoke / Task.Run). Путь клиента читается синхронно, пока клиент
    /// держит подключение, чтобы короткий помощник «--open-browser» не успел завершиться. Остановка — через token.
    /// </summary>
    public static Thread Serve(string name, Action<string, int, string?> onCommand, CancellationToken token = default)
    {
        var t = new Thread(() =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    var security = new PipeSecurity();
                    security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl,
                        AccessControlType.Allow));
                    using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.In, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
                    server.WaitForConnectionAsync(token).GetAwaiter().GetResult();

                    int clientPid = 0;
                    string? clientPath = null;
                    try
                    {
                        if (Native.GetNamedPipeClientProcessId(server.SafePipeHandle, out var pid))
                        {
                            clientPid = (int)pid;
                            if (clientPid > 0) clientPath = Native.ProcessPath(clientPid);
                        }
                    }
                    catch { }

                    var line = ReadLineBoundedAsync(server, MaxLineBytes, ReadTimeout, token).GetAwaiter().GetResult();
                    if (!string.IsNullOrWhiteSpace(line))
                    {
                        try { onCommand(line.Trim(), clientPid, clientPath); } catch { }
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
                catch
                {
                    if (token.WaitHandle.WaitOne(500)) break;
                }
            }
        }) { IsBackground = true, Name = "Persona pipe " + name };
        t.Start();
        return t;
    }

    /// <summary>Строка до '\n' (не больше maxBytes байт) с общим таймаутом; null — таймаут, переполнение или ошибка.</summary>
    public static async Task<string?> ReadLineBoundedAsync(Stream stream, int maxBytes, TimeSpan timeout, CancellationToken token = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
        cts.CancelAfter(timeout);
        var buffer = new byte[Math.Min(4096, maxBytes)];
        using var ms = new MemoryStream();
        try
        {
            while (ms.Length < maxBytes)
            {
                int toRead = (int)Math.Min(buffer.Length, maxBytes - ms.Length);
                int n = await stream.ReadAsync(buffer.AsMemory(0, toRead), cts.Token).ConfigureAwait(false);
                if (n <= 0) break;   // клиент закрыл канал
                int nl = Array.IndexOf(buffer, (byte)'\n', 0, n);
                if (nl >= 0)
                {
                    ms.Write(buffer, 0, nl);
                    return Decode(ms);
                }
                ms.Write(buffer, 0, n);
            }
            // Без '\n': принимаем только если клиент закрыл канал и лимит не превышен.
            return ms.Length > 0 && ms.Length < maxBytes ? Decode(ms) : null;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return null;   // таймаут чтения
        }
        catch (IOException)
        {
            return ms.Length > 0 && ms.Length < maxBytes ? Decode(ms) : null;
        }

        static string? Decode(MemoryStream ms)
        {
            try { return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(ms.GetBuffer(), 0, (int)ms.Length).TrimEnd('\r'); }
            catch { return null; }
        }
    }
}
