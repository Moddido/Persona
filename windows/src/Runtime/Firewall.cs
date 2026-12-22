using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Persona.Runtime;

/// <summary>
/// Блокировка прямых соединений через Брандмауэр Windows.
///
/// Однократная настройка (UAC): Persona ставит нативный сторож persona-guard.exe (native/persona-guard.cpp, вшит
/// в Persona.exe) в C:\Program Files\Persona\PersonaGuard.exe и регистрирует задачу планировщика «Persona\Guard»
/// от имени SYSTEM (--guard). Сторож следит за папками %LOCALAPPDATA%\Persona\Apps и \Profiles всех пользователей
/// и на каждый появившийся .exe ставит правило «исходящие TCP/UDP, IPv4/IPv6 — запрещены всюду, кроме 127.0.0.0/8
/// и ::1». Копия приложения профиля и все её хелперы (это тот же exe), загруженный Claude Code и т.п. ходят только
/// в локальный прокси профиля. Остальная система не затрагивается, права администратора больше не нужны.
/// Логика правил одна — в persona-guard.exe (--guard и --sync-once); здесь только установка и проверки (чтение).
///
/// Перед каждым запуском Persona проверяет: сторож жив, на копии стоят правила, а пробник
/// (Apps\_probe\persona-probe.exe — жёсткая ссылка на persona-guard.exe) действительно не может выйти
/// в интернет по TCP и UDP.
/// </summary>
public static class Firewall
{
    public const string Group = "Persona";
    public const int GuardVersion = 2;
    public const string TaskName = @"Persona\Guard";

    /// <summary>Всё, кроме loopback (127.0.0.0/8 и ::1).</summary>
    public const string RemoteNonLoopback =
        "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

    // ---------- правила (COM HNetCfg.FwPolicy2) ----------

    private static dynamic Policy()
    {
        var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2") ?? throw new PersonaException("Брандмауэр Windows недоступен");
        return Activator.CreateInstance(t)!;
    }

    /// <summary>Имя правила. Та же формула — в persona-guard.cpp (RuleNameFromNorm), проверка: persona-guard.exe --rule-name.</summary>
    public static string RuleName(string exePath)
    {
        var h = SHA1.HashData(Encoding.UTF8.GetBytes(Normalize(exePath)));
        return "Persona: block " + Convert.ToHexString(h)[..16];
    }

    public static string Normalize(string path) => Path.GetFullPath(path).TrimEnd('\\').ToLowerInvariant();

    /// <summary>Пути exe (нормализованные), для которых есть правила Persona. null — прочитать нельзя.</summary>
    public static HashSet<string>? BlockedPaths()
    {
        try
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            dynamic policy = Policy();
            foreach (dynamic r in policy.Rules)
            {
                string? g = r.Grouping;
                if (g != Group) continue;
                string? app = r.ApplicationName;
                bool enabled = r.Enabled;
                int action = r.Action;
                int dir = r.Direction;
                if (app != null && enabled && action == 0 && dir == 2) set.Add(Normalize(app));
            }
            return set;
        }
        catch { return null; }
    }

    public static void RemoveAllRules()
    {
        dynamic policy = Policy();
        dynamic rules = policy.Rules;
        var names = new List<string>();
        foreach (dynamic r in rules)
        {
            string? g = r.Grouping;
            if (g == Group) names.Add((string)r.Name);
        }
        foreach (var n in names) { try { rules.Remove(n); } catch { } }
    }

    // ---------- состояние сторожа ----------

    public sealed record GuardStatus(bool Installed, bool Alive, int Version, DateTime? LastBeat);

    public static GuardStatus Status()
    {
        bool installed = File.Exists(Paths.GuardExe);
        DateTime? beat = null;
        int version = 0;
        try
        {
            if (File.Exists(Paths.GuardHeartbeat))
            {
                beat = File.GetLastWriteTimeUtc(Paths.GuardHeartbeat);
                var text = File.ReadAllText(Paths.GuardHeartbeat);
                foreach (var line in text.Split('\n'))
                    if (line.StartsWith("version=") && int.TryParse(line[8..].Trim(), out var v)) version = v;
            }
        }
        catch { }
        bool alive = beat.HasValue && DateTime.UtcNow - beat.Value < TimeSpan.FromSeconds(90);
        return new GuardStatus(installed, alive, version, beat);
    }

    public static bool IsConfigured => Status() is { Installed: true, Alive: true } s && s.Version >= GuardVersion;

    public static string NotConfigured =>
        "Блокировка прямых соединений не настроена. Нажмите «Настроить защиту» (один раз, Windows спросит разрешение администратора) — или выключите её в профиле.";

    // ---------- установка (UAC) ----------

    /// <summary>Запускает Persona.exe с правами администратора (окно UAC) и ждёт завершения.</summary>
    public static async Task RunElevated(string verb)
    {
        var self = Environment.ProcessPath ?? throw new PersonaException("Не найден путь Persona.exe");
        var psi = new ProcessStartInfo(self, verb) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
        Process? p;
        try { p = Process.Start(psi); }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            throw new PersonaException("Отменено: без разрешения администратора защиту не применить");
        }
        if (p == null) throw new PersonaException("Не удалось запустить настройку защиты");
        await p.WaitForExitAsync();
        if (p.ExitCode != 0)
        {
            var log = File.Exists(Paths.GuardLog) ? File.ReadLines(Paths.GuardLog).LastOrDefault() : null;
            throw new PersonaException($"Настройка не выполнена (код {p.ExitCode}). {log}");
        }
    }

    /// <summary>force — переустановить, даже если установлен тот же сторож и он жив.</summary>
    public static Task Install(bool force = false) => RunElevated(force ? "--install-guard --force" : "--install-guard");
    public static Task Uninstall() => RunElevated("--uninstall-guard");

    // ---------- проверка ----------

    public sealed record ProbeResult(bool TcpBlocked, bool UdpBlocked, bool Tcp6Blocked, bool LoopbackOpen, string Raw, bool Verifiable = true)
    {
        public bool HasOpenLeak => !LoopbackOpen || Raw.Contains("tcp=open") || Raw.Contains("udp=open") || Raw.Contains("tcp6=open");
        public bool IsHealthy => LoopbackOpen && (!Verifiable || (TcpBlocked && UdpBlocked && Tcp6Blocked));
    }

    /// <summary>Пробник (persona-guard.exe --probe) под правилом брандмауэра пытается выйти в интернет. Не на UI-потоке.</summary>
    public static ProbeResult Probe(CancellationToken ct = default)
    {
        var probe = AppCopy.EnsureProbe();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var r = Proc.Run(probe, new[] { "--probe", port.ToString() }, 20000, ct: ct);
        var o = r.Output;
        if (!o.Contains("tcp=")) throw new PersonaException("Проверка блокировки не выполнилась: " + o.Trim());
        var tcpBlocked = o.Contains("tcp=blocked");
        var udpBlocked = o.Contains("udp=blocked") || (tcpBlocked && o.Contains("udp=noreply"));
        var hasAnyOpen = o.Contains("tcp=open") || o.Contains("udp=open") || o.Contains("tcp6=open");
        var verifiable = hasAnyOpen || !o.Contains("tcp=unreachable");
        return new ProbeResult(tcpBlocked, udpBlocked, !o.Contains("tcp6=open"), o.Contains("lo=open"), o.Trim(), Verifiable: verifiable);
    }

    /// <summary>Ждёт, пока сторож поставит правила на все exe из списка.</summary>
    public static async Task<List<string>> WaitForRules(IEnumerable<string> exes, TimeSpan timeout, CancellationToken ct = default)
    {
        var want = exes.Select(Normalize).ToList();
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var have = await Task.Run(BlockedPaths, ct).ConfigureAwait(false);
            if (have == null) return new();        // читать правила нельзя — полагаемся на пробник
            var missing = want.Where(p => !have.Contains(p)).ToList();
            if (missing.Count == 0 || DateTime.UtcNow > deadline) return missing;
            await Task.Delay(500, ct).ConfigureAwait(false);
        }
    }

    // ЗЕРКАЛО kSkipDirNames в native/persona-guard.cpp: меняете здесь — меняйте и там.
    private static readonly HashSet<string> SkipDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cache", "Code Cache", "GPUCache", "GPUPersistentCache",
        "DawnGraphiteCache", "DawnWebGPUCache", "GraphiteDawnCache",
        "Service Worker", "blob_storage", "Crashpad", "Temp",
    };

    public static IEnumerable<string> ExesUnder(string root)
    {
        if (!Directory.Exists(root)) return Enumerable.Empty<string>();
        var list = new List<string>();
        var stack = new Stack<string>();
        stack.Push(root);
        var topOpts = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            try
            {
                if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) continue;
                foreach (var f in Directory.EnumerateFiles(dir, "*.exe", topOpts))
                    list.Add(f);
                foreach (var sub in Directory.EnumerateDirectories(dir, "*", topOpts))
                {
                    if (!SkipDirNames.Contains(Path.GetFileName(sub)))
                        stack.Push(sub);
                }
            }
            catch { }
        }
        return list;
    }
}
