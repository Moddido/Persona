using System.Diagnostics;
using System.Text;
using Microsoft.Win32;

namespace Persona.Runtime;

public enum Engine { Claude, Codex, Antigravity, ChromeBrowser, Electron }

/// <summary>Сведения о целевом приложении (Electron/Chromium) на Windows.</summary>
public sealed record AppInfo(string InstallDir, string Executable, string DisplayName, string Version)
{
    public string ExeName => Path.GetFileName(Executable).ToLowerInvariant();

    public Engine Engine => ExeName switch
    {
        "claude.exe" => Engine.Claude,
        "codex.exe" or "openai codex.exe" => Engine.Codex,
        var n when n.StartsWith("codex", StringComparison.Ordinal) && n.EndsWith(".exe", StringComparison.Ordinal) => Engine.Codex,
        "antigravity.exe" => Engine.Antigravity,
        "chrome.exe" or "msedge.exe" or "brave.exe" or "vivaldi.exe" or "opera.exe" or "chromium.exe" or "yandex.exe" or "browser.exe"
            => Engine.ChromeBrowser,
        _ => Engine.Electron,
    };

    public bool IsChatGpt => ExeName == "chatgpt.exe";

    private static readonly string[] KnownExes =
    {
        "claude.exe", "codex.exe", "openai codex.exe", "chatgpt.exe", "antigravity.exe",
        "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "chromium.exe",
    };

    /// <summary>
    /// Путь — папка или .exe. Понимает установку Squirrel (Claude: %LOCALAPPDATA%\AnthropicClaude\app-X.Y.Z\claude.exe):
    /// берётся самая новая папка app-*.
    /// </summary>
    public static AppInfo Load(string path)
    {
        path = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        string exe;
        if (Directory.Exists(path))
        {
            var squirrel = LatestSquirrelExe(path, null);
            exe = squirrel ?? FindExeInDir(path) ?? throw new PersonaException($"В папке не найден исполняемый файл приложения: {path}");
        }
        else if (File.Exists(path) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            // Заглушка Squirrel (AnthropicClaude\claude.exe) → настоящий exe в app-*
            exe = LatestSquirrelExe(Path.GetDirectoryName(path)!, Path.GetFileName(path)) ?? path;
        }
        else throw new PersonaException($"Приложение не найдено: {path}");

        var vi = FileVersionInfo.GetVersionInfo(exe);
        var name = FirstNonEmpty(vi.ProductName, vi.FileDescription, Path.GetFileNameWithoutExtension(exe));
        var version = FirstNonEmpty(vi.ProductVersion, vi.FileVersion, VersionFromSquirrelDir(exe), "0");
        return new AppInfo(Path.GetDirectoryName(exe)!, exe, name, version);
    }

    public static bool TryLoad(string path, out AppInfo? info)
    {
        try { info = Load(path); return true; } catch { info = null; return false; }
    }

    /// <summary>null — приложение не найдено или путь пустой.</summary>
    public static AppInfo? TryLoad(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        return TryLoad(path, out var info) ? info : null;
    }

    private static string FirstNonEmpty(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))!.Trim();

    private static string? VersionFromSquirrelDir(string exe)
    {
        var dir = Path.GetFileName(Path.GetDirectoryName(exe)) ?? "";
        return dir.StartsWith("app-", StringComparison.OrdinalIgnoreCase) ? dir[4..] : null;
    }

    private static string? LatestSquirrelExe(string root, string? exeName)
    {
        if (!File.Exists(Path.Combine(root, "Update.exe"))) return null;
        var best = Directory.EnumerateDirectories(root, "app-*")
            .Select(d => (dir: d, ver: System.Version.TryParse(Path.GetFileName(d)[4..], out var v) ? v : new System.Version(0, 0)))
            .OrderByDescending(t => t.ver)
            .Select(t => t.dir)
            .FirstOrDefault(d => exeName != null ? File.Exists(Path.Combine(d, exeName)) : FindExeInDir(d) != null);
        if (best == null) return null;
        return exeName != null ? Path.Combine(best, exeName) : FindExeInDir(best);
    }

    private static string? FindExeInDir(string dir)
    {
        foreach (var k in KnownExes)
        {
            var p = Path.Combine(dir, k);
            if (File.Exists(p)) return p;
        }
        // Electron-приложение: exe рядом с resources\app.asar
        if (Directory.Exists(Path.Combine(dir, "resources")))
        {
            var exes = Directory.GetFiles(dir, "*.exe")
                .Where(f => !Path.GetFileName(f).StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase)
                            && !Path.GetFileName(f).Equals("Update.exe", StringComparison.OrdinalIgnoreCase)
                            && !Path.GetFileName(f).Contains("crashpad", StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(f => new FileInfo(f).Length)
                .ToList();
            if (exes.Count > 0) return exes[0];
        }
        return null;
    }
}

/// <summary>Найденное (или нет) приложение-пресет для мастера нового профиля.</summary>
public sealed record PresetApp(string Key, string Title, string Subtitle, string? DetectedPath, string? DetectedExe)
{
    public bool IsDetected => DetectedPath != null;
}

/// <summary>Стандартные места установки на Windows.</summary>
public static class AppLocator
{
    public const string KeyClaude = "claude";
    public const string KeyChatGpt = "chatgpt";
    public const string KeyCodex = "codex";
    public const string KeyAntigravity = "antigravity";
    public const string KeyCustom = "custom";

    private static string LocalAppData => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    private static string ProgramFiles => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

    /// <summary>Путь по умолчанию для нового профиля (быстро, без поиска MSIX — он в кнопке «Найти Claude»).</summary>
    public static string DefaultClaudePath() => Path.Combine(LocalAppData, "AnthropicClaude");

    // ---------- MSIX: одно перечисление реестра вместо Get-AppxPackage ----------

    private sealed record MsixPackage(string FullName, string Root);

    private static readonly object MsixGate = new();
    private static List<MsixPackage>? _msixPackages;
    private static DateTime _msixAt;

    /// <summary>
    /// Пакеты текущего пользователя: HKCU\Software\Classes\Local Settings\...\AppModel\Repository\Packages\&lt;FullName&gt;
    /// (значение PackageRootFolder). Кэш 30 с, без запуска PowerShell.
    /// </summary>
    private static List<MsixPackage> MsixPackages()
    {
        lock (MsixGate)
        {
            if (_msixPackages != null && DateTime.UtcNow - _msixAt < TimeSpan.FromSeconds(30)) return _msixPackages;
            var list = new List<MsixPackage>();
            try
            {
                using var root = Registry.CurrentUser.OpenSubKey(
                    @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
                if (root != null)
                {
                    foreach (var name in root.GetSubKeyNames())
                    {
                        if (!(name.Contains("Claude", StringComparison.OrdinalIgnoreCase)
                              || name.Contains("OpenAI", StringComparison.OrdinalIgnoreCase)
                              || name.Contains("ChatGPT", StringComparison.OrdinalIgnoreCase)
                              || name.Contains("Codex", StringComparison.OrdinalIgnoreCase)))
                            continue;
                        try
                        {
                            using var k = root.OpenSubKey(name);
                            if (k?.GetValue("PackageRootFolder") is string folder && folder.Length > 0)
                                list.Add(new MsixPackage(name, folder));
                        }
                        catch { }
                    }
                }
            }
            catch { }
            _msixPackages = list;
            _msixAt = DateTime.UtcNow;
            return list;
        }
    }

    private static string? FindMsixExe(Func<string, bool> matchName, params string[] relativeExes)
    {
        foreach (var pkg in MsixPackages().Where(p => matchName(p.FullName)).OrderByDescending(p => p.FullName, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var rel in relativeExes)
            {
                try
                {
                    var candidate = Path.Combine(pkg.Root, rel);
                    if (File.Exists(candidate)) return candidate;
                }
                catch { }
            }
        }
        return null;
    }

    private static string? FirstExisting(params string[] candidates)
    {
        foreach (var c in candidates)
        {
            try { if (File.Exists(c)) return c; } catch { }
        }
        return null;
    }

    // ---------- Claude ----------

    /// <summary>Claude из Microsoft Store / MSIX: сначала реестр пакетов, затем (медленно) Get-AppxPackage.</summary>
    private static string? _msixCache;
    public static string? FindMsixClaude() => FindMsixClaude(allowPowerShell: true);

    public static string? FindMsixClaude(bool allowPowerShell)
    {
        if (_msixCache != null && File.Exists(_msixCache)) return _msixCache;
        _msixCache = null;
        var fromRegistry = FindMsixExe(n => n.Contains("Claude", StringComparison.OrdinalIgnoreCase)
                                            && !n.Contains("ClaudeCode", StringComparison.OrdinalIgnoreCase),
                                       @"app\claude.exe", "claude.exe");
        if (fromRegistry != null) return _msixCache = fromRegistry;
        if (!allowPowerShell) return null;
        try
        {
            var r = Proc.Run("powershell.exe", new[] { "-NoProfile", "-NonInteractive", "-Command",
                "(Get-AppxPackage -Name '*Claude*' | Where-Object { $_.Publisher -like '*Anthropic*' } | Select-Object -First 1).InstallLocation" }, 15000);
            var loc = r.Output.Trim();
            if (r.Code == 0 && loc.Length > 0)
            {
                foreach (var candidate in new[] { Path.Combine(loc, "app", "claude.exe"), Path.Combine(loc, "claude.exe") })
                    if (File.Exists(candidate)) return _msixCache = candidate;
            }
        }
        catch { }
        return null;
    }

    /// <summary>Claude: установка Squirrel (%LOCALAPPDATA%\AnthropicClaude) или MSIX.</summary>
    public static string? FindClaude(bool allowPowerShell = true)
    {
        var squirrel = DefaultClaudePath();
        try
        {
            if (File.Exists(Path.Combine(squirrel, "Update.exe")) || File.Exists(Path.Combine(squirrel, "claude.exe")))
                return squirrel;
        }
        catch { }
        return FindMsixClaude(allowPowerShell);
    }

    // ---------- ChatGPT / Codex / Antigravity ----------

    public static string? FindChatGPT()
    {
        var local = LocalAppData;
        return FirstExisting(
                   Path.Combine(local, @"Programs\ChatGPT\ChatGPT.exe"),
                   Path.Combine(local, @"OpenAI\ChatGPT\ChatGPT.exe"),
                   Path.Combine(local, @"OpenAI\ChatGPT.exe"),
                   Path.Combine(ProgramFiles, @"ChatGPT\ChatGPT.exe"))
               ?? FindMsixExe(n => n.Contains("ChatGPT", StringComparison.OrdinalIgnoreCase),
                              "ChatGPT.exe", @"app\ChatGPT.exe");
    }

    public static string? FindCodex()
    {
        var local = LocalAppData;
        return FirstExisting(
                   Path.Combine(local, @"Programs\Codex\Codex.exe"),
                   Path.Combine(local, @"Programs\OpenAI Codex\Codex.exe"),
                   Path.Combine(local, @"Programs\OpenAI Codex\OpenAI Codex.exe"),
                   Path.Combine(local, @"OpenAI\Codex\Codex.exe"),
                   Path.Combine(ProgramFiles, @"Codex\Codex.exe"),
                   Path.Combine(ProgramFiles, @"OpenAI Codex\Codex.exe"))
               ?? FindMsixExe(n => n.Contains("Codex", StringComparison.OrdinalIgnoreCase),
                              "Codex.exe", @"app\Codex.exe", "OpenAI Codex.exe", @"app\OpenAI Codex.exe");
    }

    public static string? FindAntigravity() => FirstExisting(
        Path.Combine(LocalAppData, @"Programs\Antigravity\Antigravity.exe"),
        Path.Combine(ProgramFiles, @"Antigravity\Antigravity.exe"),
        Path.Combine(LocalAppData, @"Antigravity\Antigravity.exe"));

    /// <summary>
    /// Пресеты приложений для мастера профиля. Быстро (файлы + одно перечисление реестра MSIX, без PowerShell),
    /// можно вызывать из UI-потока; exe Squirrel-установки Claude разрешается через AppInfo.TryLoad.
    /// </summary>
    public static IReadOnlyList<PresetApp> DetectPresetApps()
    {
        static PresetApp Make(string key, string title, string subtitle, string? path)
        {
            string? exe = null;
            if (path != null)
                exe = path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !File.Exists(Path.Combine(Path.GetDirectoryName(path) ?? "", "Update.exe"))
                    ? path
                    : AppInfo.TryLoad(path)?.Executable;
            return new PresetApp(key, title, subtitle, path, exe);
        }

        return new[]
        {
            Make(KeyClaude, "Claude", "Anthropic · Claude Desktop", FindClaude(allowPowerShell: false)),
            Make(KeyChatGpt, "ChatGPT", "OpenAI · ChatGPT для Windows", FindChatGPT()),
            Make(KeyCodex, "Codex", "OpenAI · Codex", FindCodex()),
            Make(KeyAntigravity, "Antigravity", "Google · Antigravity", FindAntigravity()),
        };
    }

    /// <summary>Путь пресета по ключу (null — не найден или "custom").</summary>
    public static string? FindPreset(string? key) => key switch
    {
        KeyClaude => FindClaude(),
        KeyChatGpt => FindChatGPT(),
        KeyCodex => FindCodex(),
        KeyAntigravity => FindAntigravity(),
        _ => null,
    };

    public static string DefaultBrowserPath()
    {
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var candidates = new[]
        {
            Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"),
            Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"),
            Path.Combine(local, @"Google\Chrome\Application\chrome.exe"),
            Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"),
            Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe"),
        };
        return candidates.FirstOrDefault(File.Exists) ?? candidates[3];
    }
}

/// <summary>Версии Electron/Chromium приложения (нужны только для генератора User-Agent).</summary>
public sealed record EngineVersions(string? Electron, string? Chrome);

public static class EngineVersionDetector
{
    private static readonly Dictionary<string, EngineVersions> Cache = new();

    public static EngineVersions Versions(AppInfo app)
    {
        lock (Cache) if (Cache.TryGetValue(app.Executable, out var c)) return c;
        EngineVersions v;
        if (app.Engine == Engine.ChromeBrowser)
        {
            v = new EngineVersions(null, FileVersionInfo.GetVersionInfo(app.Executable).ProductVersion);
        }
        else
        {
            v = new EngineVersions(Scan(app.Executable, "Electron/", 3), Scan(app.Executable, "Chrome/", 4));
        }
        lock (Cache) Cache[app.Executable] = v;
        return v;
    }

    /// <summary>Самая частая строка «prefix&lt;версия&gt;» в бинарнике (Electron вшит прямо в exe).</summary>
    private static string? Scan(string file, string prefix, int components)
    {
        try
        {
            var needle = Encoding.ASCII.GetBytes(prefix);
            var counts = new Dictionary<string, int>();
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buf = new byte[1 << 20];
            var carry = Array.Empty<byte>();
            int read;
            while ((read = fs.Read(buf, 0, buf.Length)) > 0)
            {
                var data = new byte[carry.Length + read];
                Buffer.BlockCopy(carry, 0, data, 0, carry.Length);
                Buffer.BlockCopy(buf, 0, data, carry.Length, read);
                var span = data.AsSpan();
                int pos = 0;
                while (true)
                {
                    int hit = span[pos..].IndexOf(needle);
                    if (hit < 0) break;
                    int start = pos + hit + needle.Length, end = start;
                    while (end < data.Length && end - start < 24 && (data[end] is >= (byte)'0' and <= (byte)'9' || data[end] == (byte)'.')) end++;
                    if (end > start && end < data.Length)
                    {
                        var s = Encoding.ASCII.GetString(data, start, end - start).TrimEnd('.');
                        var parts = s.Split('.');
                        if (parts.Length == components && int.TryParse(parts[0], out var major) && major >= (components == 4 ? 90 : 10))
                            counts[s] = counts.GetValueOrDefault(s) + 1;
                    }
                    pos = start;
                }
                carry = data.AsSpan(Math.Max(0, data.Length - 40)).ToArray();
            }
            return counts.Count == 0 ? null : counts.MaxBy(kv => kv.Value).Key;
        }
        catch { return null; }
    }
}
