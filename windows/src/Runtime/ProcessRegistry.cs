using System.Text.Json;

namespace Persona.Runtime;

/// <summary>Запись о запущенном профиле (run\registry.json): видна CLI и другим экземплярам Persona.</summary>
public sealed class RegistryEntry
{
    public Guid ProfileId { get; set; }
    public string ProfileName { get; set; } = "";
    public int SupervisorPid { get; set; }
    public string SupervisorKind { get; set; } = "gui";     // gui | cli
    public int SingboxPid { get; set; }
    public int? AppPid { get; set; }
    public string AppExecutable { get; set; } = "";
    public int Port { get; set; }
    public string UserDataDir { get; set; } = "";
    public string ConfigPath { get; set; } = "";
    public DateTime StartedAt { get; set; }
    /// <summary>IANA-пояс, который этот профиль держит в Windows (режим «Часовой пояс Windows»).</summary>
    public string? SystemTimeZone { get; set; }
    /// <summary>Аргументы и окружение запуска — нужны, чтобы передать ссылку claude:// в окно профиля.</summary>
    public List<string>? LaunchArgs { get; set; }
    public Dictionary<string, string>? LaunchEnv { get; set; }
    public bool IsClaude { get; set; }
    /// <summary>Схема ссылок приложения, которую Persona передаёт в окно профиля: "claude", "codex", "antigravity" или null.</summary>
    public string? AppScheme { get; set; }

    /// <summary>Схема записи с учётом старых записей (до AppScheme было только IsClaude).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? EffectiveScheme => AppScheme ?? (IsClaude ? ClaudeLinks.SchemeClaude : null);
}

public static class ProcessRegistry
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = false };

    public static List<RegistryEntry> All() =>
        File.Exists(Paths.RegistryFile) ? WithLock(ReadAll) : new();

    public static RegistryEntry? Entry(Guid id) => All().FirstOrDefault(e => e.ProfileId == id);

    public static void Upsert(RegistryEntry entry) => WithLock(() =>
    {
        var list = ReadAll().Where(e => e.ProfileId != entry.ProfileId).ToList();
        list.Add(entry);
        WriteAll(list);
        return 0;
    });

    public static void Modify(Guid id, Action<RegistryEntry> change) => WithLock(() =>
    {
        var list = ReadAll();
        var e = list.FirstOrDefault(x => x.ProfileId == id);
        if (e != null) { change(e); WriteAll(list); }
        return 0;
    });

    public static void Remove(Guid id) => WithLock(() =>
    {
        WriteAll(ReadAll().Where(e => e.ProfileId != id).ToList());
        return 0;
    });

    private static List<RegistryEntry> ReadAll()
    {
        try { return JsonSerializer.Deserialize<List<RegistryEntry>>(File.ReadAllText(Paths.RegistryFile), Opts) ?? new(); }
        catch { return new(); }
    }

    private static void WriteAll(List<RegistryEntry> list)
    {
        try { Paths.WriteAtomic(Paths.RegistryFile, JsonSerializer.Serialize(list, Opts)); } catch { }
    }

    private static T WithLock<T>(Func<T> body)
    {
        Paths.EnsureDirectories();
        for (int i = 0; ; i++)
        {
            try
            {
                using var fs = new FileStream(Paths.RegistryLock, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                return body();
            }
            catch (IOException) when (i < 100) { Thread.Sleep(30); }
        }
    }

    // ---------- «сироты» ----------

    public static bool IsSupervisorAlive(RegistryEntry e)
    {
        if (!Native.IsAlive(e.SupervisorPid)) return false;
        if (e.SupervisorPid == Environment.ProcessId) return true;
        var path = Native.ProcessPath(e.SupervisorPid);
        var ownLeaf = Path.GetFileName(Environment.ProcessPath ?? "Persona.exe");
        var leaf = path != null ? Path.GetFileName(path) : null;
        return leaf != null && (leaf.Equals(ownLeaf, StringComparison.OrdinalIgnoreCase) ||
                                leaf.StartsWith("Persona", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Чистит записи, чей супервизор умер, а также старые файлы в run\: временные tmp-*.json / tmp-*.log и
    /// конфиги/логи (*.json, *.log, *.proxy.log) профилей, у которых нет живой записи в реестре.
    /// registry.json, registry.lock, *.app.log и *.stop не трогаются.
    /// </summary>
    public static List<string> CleanupOrphans()
    {
        var cleaned = new List<string>();
        foreach (var e in All().Where(e => !IsSupervisorAlive(e)))
        {
            ForceCleanup(e);
            cleaned.Add(e.ProfileName);
        }
        try { CleanupRunFiles(); } catch { }
        if (cleaned.Count > 0 && !All().Any(e => e.SystemTimeZone != null)) SystemTimeZone.RestoreOriginal();
        try
        {
            var live = All().Select(e => e.EffectiveScheme).Where(x => x != null).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var scheme in ClaudeLinks.Schemes)
                if (!live.Contains(scheme)) ClaudeLinks.RestoreScheme(scheme);
        }
        catch { }
        return cleaned;
    }

    /// <summary>
    /// Старые файлы в run\ (старше 10 минут, чтобы не задеть профиль, который как раз запускается):
    /// tmp-* от временных туннелей и *.json / *.log / *.proxy.log профилей без живой записи в реестре
    /// (наследие sing-box и отладочные логи локального прокси).
    /// </summary>
    private static void CleanupRunFiles()
    {
        if (!Directory.Exists(Paths.RunDir)) return;
        var cutoff = DateTime.UtcNow.AddMinutes(-10);
        var live = new HashSet<Guid>(All().Select(e => e.ProfileId));
        var registry = Path.GetFileName(Paths.RegistryFile);
        foreach (var f in Directory.EnumerateFiles(Paths.RunDir))
        {
            var leaf = Path.GetFileName(f);
            if (leaf.Equals(registry, StringComparison.OrdinalIgnoreCase)) continue;
            string stem;
            if (leaf.EndsWith(".app.log", StringComparison.OrdinalIgnoreCase)) continue;
            else if (leaf.EndsWith(".proxy.log", StringComparison.OrdinalIgnoreCase)) stem = leaf[..^".proxy.log".Length];
            else if (leaf.EndsWith(".log", StringComparison.OrdinalIgnoreCase)) stem = leaf[..^".log".Length];
            else if (leaf.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) stem = leaf[..^".json".Length];
            else continue;                                     // registry.lock, *.stop, прочее
            bool orphan = stem.StartsWith("tmp-", StringComparison.OrdinalIgnoreCase)
                          || (Guid.TryParse(stem, out var id) && !live.Contains(id));
            if (!orphan) continue;
            try { if (File.GetLastWriteTimeUtc(f) < cutoff) Paths.TryDelete(f); } catch { }
        }
    }

    public static void ForceCleanup(RegistryEntry e)
    {
        // Записи старых версий могут хранить PID настоящего sing-box.exe: убиваем только его (проверка пути).
        // Теперь SingboxPid = PID самого супервизора (прокси внутри процесса) — его не трогаем никогда.
        if (e.SingboxPid > 0 && e.SingboxPid != e.SupervisorPid && e.SingboxPid != Environment.ProcessId &&
            Native.ProcessPath(e.SingboxPid) is { } sp && sp.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase))
            Native.Kill(e.SingboxPid);
        if (e.AppPid is > 0 && Native.ProcessPath(e.AppPid.Value) is { } ap && string.Equals(ap, e.AppExecutable, StringComparison.OrdinalIgnoreCase))
            Native.Kill(e.AppPid.Value);
        Paths.TryDelete(e.ConfigPath);
        Paths.TryDelete(Paths.StopRequest(e.ProfileId));
        Remove(e.ProfileId);
    }
}
