using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Persona.Runtime;

/// <summary>
/// Установщик сторожа брандмауэра. Сам сторож — нативный persona-guard.exe (native/persona-guard.cpp), вшит
/// в Persona.exe, ставится в C:\Program Files\Persona\PersonaGuard.exe и работает от SYSTEM через задачу
/// «Persona\Guard» (--guard): ставит блокирующие правила на все .exe в %LOCALAPPDATA%\Persona\{Apps,Profiles}
/// всех пользователей и убирает правила удалённых файлов. Только блокирующие правила — даже если кто-то подложит
/// туда чужой exe, он лишь потеряет интернет. Ссылки и точки повторного анализа (junction) не обходятся.
///
/// Установка идемпотентна и сериализована на весь компьютер (Global\Persona.GuardInstall): если стоит тот же
/// сторож, задача есть и пульс живой — только --sync-once и /Run. Пульс пишет только сам сторож (без подделки).
/// </summary>
public static class Guard
{
    private const string GuardProcessName = "PersonaGuard";

    // ---------- установка / удаление (запускается с правами администратора) ----------

    public static int Install(bool force = false)
    {
        using var gate = new Mutex(false, @"Global\Persona.GuardInstall");
        bool taken = false;
        try
        {
            try { taken = gate.WaitOne(TimeSpan.FromMinutes(2)); }
            catch (AbandonedMutexException) { taken = true; }
            if (!taken) { Log("install skipped: another install is running"); return 4; }

            using (var me = Process.GetCurrentProcess())
                Log($"install begin pid={me.Id} ppid={ParentPid()} session={me.SessionId} user={WindowsIdentity.GetCurrent().Name} force={force}");

            PrepareProgramData();
            // Байты прямо из ресурса: не копируем из %LOCALAPPDATA% или из Downloads (Environment.ProcessPath) —
            // код со средним уровнем целостности мог бы подменить файл и получить выполнение от SYSTEM.
            var image = EmbeddedBinaries.ReadEmbedded(EmbeddedBinaries.GuardExeName);
            var hash = SHA256.HashData(image);

            if (!force && IsCurrent(hash))
            {
                RunSyncOnce();   // починить правила; бросает исключение при коде != 0
                // IgnoreNew: если сторож уже работает — ничего не делает
                Proc.Run(Proc.System32("schtasks.exe"), new[] { "/Run", "/TN", Firewall.TaskName }, 30000, Proc.OemEncoding());
                Log("install: already current");
                return 0;
            }

            StopTask();
            if (IsReparsePoint(Paths.GuardInstallDir))
                throw new PersonaException($"{Paths.GuardInstallDir} — ссылка (reparse point), установка отменена");
            Directory.CreateDirectory(Paths.GuardInstallDir);
            if (IsReparsePoint(Paths.GuardInstallDir))
                throw new PersonaException($"{Paths.GuardInstallDir} — ссылка (reparse point), установка отменена");
            WriteGuardExe(image, hash);

            var xml = Path.Combine(Paths.GuardInstallDir, "persona-guard-task.xml");
            File.WriteAllText(xml, TaskXml(Paths.GuardExe), Encoding.Unicode);
            var r = Proc.Run(Proc.System32("schtasks.exe"), new[] { "/Create", "/TN", Firewall.TaskName, "/XML", xml, "/F" }, 30000, Proc.OemEncoding());
            try { File.Delete(xml); } catch { }
            if (r.Code != 0) throw new Exception("schtasks /Create: " + r.Output.Trim());

            RunSyncOnce();   // правила сразу, тем же нативным кодом

            // Старый пульс (в т.ч. v1) не должен засчитаться за пульс нового сторожа
            Paths.TryDelete(Paths.GuardHeartbeat);
            var startedAt = DateTime.UtcNow;
            r = Proc.Run(Proc.System32("schtasks.exe"), new[] { "/Run", "/TN", Firewall.TaskName }, 30000, Proc.OemEncoding());
            if (r.Code != 0) throw new Exception("schtasks /Run: " + r.Output.Trim());
            if (!WaitForHeartbeat(startedAt, TimeSpan.FromSeconds(15)))
                throw new Exception("сторож не запустился (нет пульса за 15 с)");
            Log($"installed v{Firewall.GuardVersion}");
            return 0;
        }
        catch (Exception e)
        {
            Log("install failed: " + e.Message);
            return 1;
        }
        finally
        {
            if (taken) try { gate.ReleaseMutex(); } catch { }
        }
    }

    /// <summary>C:\ProgramData\Persona: владелец Administrators, писать могут только SYSTEM/администраторы.</summary>
    private static void PrepareProgramData()
    {
        if (IsReparsePoint(Paths.ProgramData))
            throw new PersonaException($"Папка {Paths.ProgramData} является ссылкой (reparse point) — установка отменена.");
        Directory.CreateDirectory(Paths.ProgramData);
        var di = new DirectoryInfo(Paths.ProgramData);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var acl = new DirectorySecurity();
        acl.SetOwner(admins);
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(acl);
        foreach (var f in new[] { Paths.GuardHeartbeat, Paths.GuardHeartbeat + ".tmp", Paths.GuardLog })
            if (IsReparsePoint(f)) try { File.Delete(f); } catch { }
    }

    /// <summary>Тот же exe, задача зарегистрирована, сторож жив и не старее GuardVersion.</summary>
    private static bool IsCurrent(byte[] hash)
    {
        try
        {
            if (IsReparsePoint(Paths.GuardInstallDir) || !File.Exists(Paths.GuardExe) || IsReparsePoint(Paths.GuardExe)) return false;
            using (var f = File.OpenRead(Paths.GuardExe))
                if (!SHA256.HashData(f).AsSpan().SequenceEqual(hash)) return false;
            var q = Proc.Run(Proc.System32("schtasks.exe"), new[] { "/Query", "/TN", Firewall.TaskName }, 30000, Proc.OemEncoding());
            if (q.Code != 0) return false;
            var st = Firewall.Status();
            return st.Alive && st.Version >= Firewall.GuardVersion;
        }
        catch { return false; }
    }

    /// <summary>.new (WriteThrough) → замена; занятый exe убиваем, в крайнем случае переименовываем.</summary>
    private static void WriteGuardExe(byte[] image, byte[] hash)
    {
        var dest = Paths.GuardExe;
        foreach (var old in Directory.EnumerateFiles(Paths.GuardInstallDir, Path.GetFileName(dest) + ".old-*"))
            try { File.Delete(old); } catch { }

        var tmp = dest + ".new";
        if (File.Exists(tmp) || Directory.Exists(tmp)) Paths.TryDelete(tmp);
        using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.WriteThrough))
            fs.Write(image);

        for (int i = 0; ; i++)
        {
            try { File.Move(tmp, dest, overwrite: true); break; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (i < 20) { KillGuardProcesses(); Thread.Sleep(250); continue; }
                // Запущенный exe нельзя перезаписать, но можно переименовать
                var old = dest + ".old-" + Guid.NewGuid().ToString("N")[..6];
                File.Move(dest, old);
                File.Move(tmp, dest);
                try { File.Delete(old); } catch { }
                break;
            }
        }

        using (var f = File.OpenRead(dest))
            if (!SHA256.HashData(f).AsSpan().SequenceEqual(hash))
                throw new PersonaException("PersonaGuard.exe записан с ошибкой (не совпал SHA-256)");
    }

    /// <summary>persona-guard.exe --sync-once: одна синхронизация правил. Бросает исключение при коде != 0.</summary>
    private static void RunSyncOnce()
    {
        var r = Proc.Run(Paths.GuardExe, new[] { "--sync-once" }, 60000);
        var output = r.Output.Trim();
        Log($"sync-once (код {r.Code}): {output}");
        if (r.Code == 0) return;
        throw new Exception(r.Code switch
        {
            2 => "Брандмауэр Windows (служба MpsSvc) недоступен",
            5 => "persona-guard --sync-once: нет прав администратора",
            -1 => "persona-guard --sync-once: " + output,
            _ => $"persona-guard --sync-once: код {r.Code}. {output}",
        });
    }

    /// <summary>Ждёт настоящий пульс нового сторожа: файл свежее startedUtc−1 с и version=GuardVersion.</summary>
    private static bool WaitForHeartbeat(DateTime startedUtc, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        var want = "version=" + Firewall.GuardVersion;
        while (true)
        {
            try
            {
                var p = Paths.GuardHeartbeat;
                if (File.Exists(p) && File.GetLastWriteTimeUtc(p) >= startedUtc.AddSeconds(-1)
                    && File.ReadAllText(p).Split('\n').Any(l => l.Trim() == want))
                    return true;
            }
            catch { /* сторож как раз заменяет файл */ }
            if (DateTime.UtcNow >= deadline) return false;
            Thread.Sleep(250);
        }
    }

    public static int Uninstall()
    {
        try
        {
            StopTask();
            Proc.Run(Proc.System32("schtasks.exe"), new[] { "/Delete", "/TN", Firewall.TaskName, "/F" });
            try { Firewall.RemoveAllRules(); }
            catch (Exception fe) { Log("uninstall remove rules: " + fe.Message); }
            Paths.TryDelete(Paths.GuardExe);
            Paths.TryDelete(Paths.GuardExe + ".new");
            Paths.TryDelete(Path.Combine(Paths.GuardInstallDir, "persona-guard-task.xml"));
            if (Directory.Exists(Paths.GuardInstallDir))
            {
                try
                {
                    foreach (var old in Directory.EnumerateFiles(Paths.GuardInstallDir, "PersonaGuard.exe.old-*"))
                        Paths.TryDelete(old);
                }
                catch { }
                try
                {
                    if (!Directory.EnumerateFileSystemEntries(Paths.GuardInstallDir).Any())
                        Directory.Delete(Paths.GuardInstallDir, recursive: false);
                }
                catch { }
            }
            Paths.TryDelete(Paths.GuardHeartbeat);
            Paths.TryDelete(Paths.GuardHeartbeat + ".tmp");
            Log("uninstalled");
            return 0;
        }
        catch (Exception e)
        {
            Log("uninstall failed: " + e.Message);
            return 1;
        }
    }

    private static void StopTask()
    {
        Proc.Run(Proc.System32("schtasks.exe"), new[] { "/End", "/TN", Firewall.TaskName });
        KillGuardProcesses();
    }

    private static void KillGuardProcesses()
    {
        foreach (var p in Process.GetProcessesByName(GuardProcessName))
        {
            try { p.Kill(); p.WaitForExit(3000); } catch { }
            p.Dispose();
        }
    }

    internal static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.Exists(path) || Directory.Exists(path))
                   && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch { return true; }
    }

    public static void Log(string line)
    {
        try
        {
            if (IsReparsePoint(Paths.ProgramData)) return;
            Directory.CreateDirectory(Paths.ProgramData);
            var path = Paths.GuardLog;
            if (IsReparsePoint(path)) return;
            if (File.Exists(path) && new FileInfo(path).Length > 512 * 1024) File.Delete(path);
            File.AppendAllText(path, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {line}\n");
        }
        catch { }
    }

    // ---------- PID родителя (для «install begin»: кто запускает повторные установки) ----------

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int infoClass, ref ProcessBasicInformation info, int size, out int returned);

    private static long ParentPid()
    {
        try
        {
            var pbi = new ProcessBasicInformation();
            using var me = Process.GetCurrentProcess();
            return NtQueryInformationProcess(me.Handle, 0, ref pbi, Marshal.SizeOf<ProcessBasicInformation>(), out _) == 0
                ? pbi.InheritedFromUniqueProcessId.ToInt64()
                : -1;
        }
        catch { return -1; }
    }

    private static string TaskXml(string exe) => $"""
        <?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo>
            <Author>Persona</Author>
            <Description>Persona: правила Брандмауэра Windows для копий приложений профилей (только блокирующие).</Description>
          </RegistrationInfo>
          <Triggers>
            <BootTrigger><Enabled>true</Enabled></BootTrigger>
          </Triggers>
          <Principals>
            <Principal id="Author">
              <UserId>S-1-5-18</UserId>
              <RunLevel>HighestAvailable</RunLevel>
            </Principal>
          </Principals>
          <Settings>
            <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
            <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
            <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
            <AllowHardTerminate>true</AllowHardTerminate>
            <StartWhenAvailable>true</StartWhenAvailable>
            <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
            <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
            <AllowStartOnDemand>true</AllowStartOnDemand>
            <Enabled>true</Enabled>
            <Hidden>true</Hidden>
            <RunOnlyIfIdle>false</RunOnlyIfIdle>
            <WakeToRun>false</WakeToRun>
            <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
            <Priority>7</Priority>
            <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
          </Settings>
          <Actions Context="Author">
            <Exec>
              <Command>{System.Security.SecurityElement.Escape(exe)}</Command>
              <Arguments>--guard</Arguments>
            </Exec>
          </Actions>
        </Task>
        """;
}
