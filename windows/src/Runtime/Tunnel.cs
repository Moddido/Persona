using System.Net;
using System.Net.Sockets;
using Persona.Net.Proxy;

namespace Persona.Runtime;

public static class LocalProxy
{
    /// <summary>Is something listening on 127.0.0.1:<paramref name="port"/>?</summary>
    public static async Task<bool> CanConnectAsync(int port, int timeoutMs = 500)
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var cts = new CancellationTokenSource(timeoutMs);
            await s.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), cts.Token).ConfigureAwait(false);
            return s.Connected;
        }
        catch { return false; }
    }

    /// <summary>Synchronous variant for compatibility. Only off the UI thread.</summary>
    public static bool CanConnect(int port) => CanConnectAsync(port).GetAwaiter().GetResult();
}

/// <summary>
/// Local proxy of one profile (or a temporary one for an IP check): an in-process HTTP + SOCKS5 listener on
/// 127.0.0.1 that tunnels everything through the profile's upstream proxy.
/// </summary>
public sealed class Tunnel
{
    public string Name { get; }
    private readonly ProxyConfig _proxy;
    private readonly string _password;
    private LocalProxyServer? _server;
    private volatile bool _stopRequested;
    private volatile bool _cancelled;
    private readonly object _logGate = new();
    private StreamWriter? _log;

    private int _ipv6Policy = (int)Ipv6Policy.Allow;

    public int Port { get; private set; }
    /// <summary>IPv6 policy for the next server start; <see cref="SetIpv6Policy"/> also applies it to the running server.</summary>
    public Ipv6Policy Ipv6Policy
    {
        get => (Ipv6Policy)Volatile.Read(ref _ipv6Policy);
        set => Volatile.Write(ref _ipv6Policy, (int)value);
    }
    /// <summary>Enable the internal <c>/_persona_dns</c> endpoint (persona-hook64.dll resolves names through the proxy).</summary>
    public bool EnableDnsResolve { get; set; } = true;
    /// <summary>Per-tunnel secret for <c>/_persona_dns</c>: 32 lowercase hex chars (matches SystemProfile.IsValidDnsProxyToken).</summary>
    public string DnsResolveToken { get; } =
        Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    /// <summary>The proxy runs inside this process: its PID while running (kept for the registry schema).</summary>
    public int ProcessId => IsRunning ? Environment.ProcessId : 0;
    /// <summary>Never written any more; kept so RegistryEntry.ConfigPath and legacy cleanup keep working.</summary>
    public string ConfigPath => Paths.ConfigFile(Name);
    public bool IsRunning => Volatile.Read(ref _server)?.IsListening == true;

    /// <summary>The local proxy stopped without being asked to (argument: SocketError code or -1).</summary>
    public event Action<int>? UnexpectedExit;

    public static bool Debug => Environment.GetEnvironmentVariable("PERSONA_DEBUG") == "1";

    public Tunnel(string name, ProxyConfig proxy, string password)
    {
        Name = name; _proxy = proxy; _password = password;
    }

    /// <summary>Old signature (the 4th argument was the sing-box path); ignored.</summary>
    public Tunnel(string name, ProxyConfig proxy, string password, string? _) : this(name, proxy, password) { }

    public async Task Start(int? fixedPort = null)
    {
        Paths.EnsureDirectories();
        Exception last = new PersonaException("локальный прокси не запустился");
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (_cancelled) throw new OperationCanceledException();
            LocalProxyServer? srv = null;
            try
            {
                srv = CreateServer();
                var s = srv;
                srv.Faulted += code => OnFaulted(s, code);
                srv.Start(fixedPort ?? 0);
                _stopRequested = false;
                Volatile.Write(ref _server, srv);
                // Synchronize policy in case SetIpv6Policy raced between CreateServer() and publishing _server.
                srv.SetIpv6Policy(Ipv6Policy);
                Port = srv.Port;
                if (_cancelled)
                {
                    await TerminateServer().ConfigureAwait(false);
                    throw new OperationCanceledException();
                }
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse && fixedPort != null)
            {
                last = new PersonaException($"Порт {fixedPort} занят: локальный прокси не смог его открыть.");
                if (srv != null) await srv.StopAsync().ConfigureAwait(false);
                await Task.Delay(500).ConfigureAwait(false);
                continue;
            }
            catch (SocketException e)
            {
                if (srv != null) await srv.StopAsync().ConfigureAwait(false);
                await TerminateServer().ConfigureAwait(false);
                throw new PersonaException("Не удалось открыть локальный порт прокси: " + e.Message);
            }
            catch
            {
                if (srv != null) await srv.StopAsync().ConfigureAwait(false);
                await TerminateServer().ConfigureAwait(false);
                throw;
            }

            try
            {
                await HealthCheck().ConfigureAwait(false);
                return;
            }
            catch
            {
                await TerminateServer().ConfigureAwait(false);
                throw;
            }
        }
        throw last;
    }

    private LocalProxyServer CreateServer()
    {
        var kind = _proxy.Type == ProxyType.Socks5 ? UpstreamKind.Socks5 : UpstreamKind.Http;
        var user = _proxy.Username ?? "";
        var upstream = new UpstreamOptions(kind, _proxy.Host.Trim(), _proxy.Port, user, user.Length > 0 ? _password : "");
        var opts = new LocalProxyOptions
        {
            Ipv6Policy = Ipv6Policy,
            DnsResolveToken = EnableDnsResolve ? DnsResolveToken : null,
            Log = Debug && !Name.StartsWith("tmp-", StringComparison.Ordinal) ? DebugLog : null,
        };
        return new LocalProxyServer(upstream, opts);
    }

    /// <summary>Change the IPv6 policy live (no restart, the port stays the same) and for later restarts.</summary>
    public void SetIpv6Policy(Ipv6Policy policy)
    {
        Ipv6Policy = policy;
        Volatile.Read(ref _server)?.SetIpv6Policy(policy);
    }

    /// <summary>Drop pooled upstream DoH connections (after sleep/wake or a network change).</summary>
    public void ResetTransport() => Volatile.Read(ref _server)?.ResetTransport();

    /// <summary>Does this tunnel use exactly this upstream (type, host, port, login, password)?</summary>
    public bool Matches(ProxyConfig proxy, string password) =>
        _proxy.Type == proxy.Type
        && string.Equals((_proxy.Host ?? "").Trim(), (proxy.Host ?? "").Trim(), StringComparison.OrdinalIgnoreCase)
        && _proxy.Port == proxy.Port
        && (_proxy.Username ?? "") == (proxy.Username ?? "")
        && _password == (password ?? "");

    private void OnFaulted(LocalProxyServer srv, int code)
    {
        if (!ReferenceEquals(srv, Volatile.Read(ref _server))) return;     // an old server after Restart()
        if (!_stopRequested) UnexpectedExit?.Invoke(code);
    }

    public async Task Restart()
    {
        await TerminateServer().ConfigureAwait(false);
        if (_cancelled) throw new OperationCanceledException();
        await Start().ConfigureAwait(false);
    }

    public async Task RestartSamePort()
    {
        var saved = Port;
        if (saved <= 0) { await Restart().ConfigureAwait(false); return; }
        await TerminateServer().ConfigureAwait(false);
        if (_cancelled) throw new OperationCanceledException();
        await Start(fixedPort: saved).ConfigureAwait(false);
    }

    public async Task Stop()
    {
        _cancelled = true;
        _stopRequested = true;
        await TerminateServer().ConfigureAwait(false);
        CloseLog();
    }

    public void KillSynchronously()
    {
        _cancelled = true;
        _stopRequested = true;
        try { Interlocked.Exchange(ref _server, null)?.Abort(); } catch { }
        Paths.TryDelete(ConfigPath);
        CloseLog();
    }

    private async Task HealthCheck()
    {
        var lastError = "нет ответа";
        for (int attempt = 0; attempt < 4; attempt++)
        {
            if (_cancelled) throw new OperationCanceledException();
            if (!IsRunning) throw new PersonaException("локальный прокси остановился во время проверки");
            try { await NetCheck.Health(Port).ConfigureAwait(false); return; }
            catch (Exception e)
            {
                lastError = e.InnerException?.Message ?? e.Message;
                if (attempt < 3) await Task.Delay(1000).ConfigureAwait(false);
            }
        }
        throw new PersonaException($"Health-check через прокси не прошёл ({Scrub(lastError)}).{UpstreamErrorHint()} Приложение не запущено.");
    }

    /// <summary>The latest upstream error of this tunnel (under 60 s old), without credentials, with a hint.</summary>
    private string UpstreamErrorHint()
    {
        var e = Volatile.Read(ref _server)?.LastProxyError;
        if (e == null || DateTime.UtcNow - e.TimestampUtc > TimeSpan.FromSeconds(60)) return "";
        var msg = Scrub(e.Message).Trim().TrimEnd('.');
        if (msg.Length > 200) msg = msg[..200];
        var why = e.Kind switch
        {
            ProxyErrorKind.ProxyAuth => " Похоже, неверный логин/пароль прокси или продавец пускает только с разрешённых IP.",
            ProxyErrorKind.ProxyRefused => " Порт прокси закрыт: проверьте адрес и порт.",
            ProxyErrorKind.ProxyTimeout => " Прокси не отвечает: проверьте адрес, порт и что прокси активирован.",
            ProxyErrorKind.ProxyProtocol => " Похоже, не тот тип прокси: попробуйте переключить SOCKS5 ↔ HTTP.",
            ProxyErrorKind.ProxyHostDns => " Не найден адрес прокси: проверьте имя хоста.",
            _ => "",
        };
        return $" прокси: {msg}.{why}";
    }

    private string Scrub(string s) => _password.Length > 0 ? s.Replace(_password, "***", StringComparison.Ordinal) : s;

    private async Task TerminateServer()
    {
        _stopRequested = true;
        var srv = Interlocked.Exchange(ref _server, null);
        if (srv != null)
            try { await srv.StopAsync().ConfigureAwait(false); } catch { }
        Paths.TryDelete(ConfigPath);     // legacy sing-box config, if any
    }

    /// <summary>Temporary tunnel: start, run the action, stop. Creates no files.</summary>
    public static Task<T> WithEphemeral<T>(ProxyConfig proxy, string password, Func<int, Task<T>> body) =>
        WithEphemeral(proxy, password, body, CancellationToken.None);

    /// <summary>
    /// Temporary tunnel (no DoH, no DNS endpoint, IPv6 as requested): start, run the action, stop.
    /// Cancelling <paramref name="ct"/> aborts the start (and the health check) and always stops the tunnel.
    /// </summary>
    public static async Task<T> WithEphemeral<T>(ProxyConfig proxy, string password, Func<int, Task<T>> body, CancellationToken ct)
    {
        if (!proxy.IsComplete) throw new PersonaException("Не заполнен адрес/порт прокси");
        ct.ThrowIfCancellationRequested();
        var t = new Tunnel("tmp-" + Guid.NewGuid().ToString("N")[..8], proxy, password ?? "")
        {
            EnableDnsResolve = false,
            Ipv6Policy = Ipv6Policy.Allow,
        };
        // Stop() sets _cancelled: Start()/HealthCheck() see it and throw OperationCanceledException.
        using var reg = ct.CanBeCanceled ? ct.Register(() => t._cancelled = true) : default;
        try
        {
            await t.Start();
            ct.ThrowIfCancellationRequested();
            return await body(t.Port);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }
        finally
        {
            await t.Stop();
        }
    }

    // ---------- debug log (PERSONA_DEBUG=1; never contains credentials) ----------

    private void DebugLog(string line)
    {
        lock (_logGate)
        {
            try
            {
                _log ??= new StreamWriter(new FileStream(Paths.ProxyLog(Name), FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                {
                    AutoFlush = true,
                };
                _log.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {Scrub(line)}");
            }
            catch { }
        }
    }

    private void CloseLog()
    {
        lock (_logGate)
        {
            try { _log?.Dispose(); } catch { }
            _log = null;
        }
    }
}
