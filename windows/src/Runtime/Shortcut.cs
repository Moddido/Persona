using System.Text.RegularExpressions;

namespace Persona.Runtime;

/// <summary>
/// Ярлык профиля в меню «Пуск» (и по желанию на рабочем столе): Persona.exe --open-profile &lt;id&gt;.
/// Если Persona уже открыта, команда уходит в неё; иначе Persona стартует свёрнутой и запускает профиль.
/// </summary>
public static class Shortcut
{
    private static readonly Regex ProfileShortcutPattern = new(@"\([0-9a-fA-F]{8}\)\.lnk$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static string StartMenuDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Persona");
    private static string DesktopDir => Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);

    private static string FileName(Profile p)
    {
        var safe = string.Concat(p.Name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim();
        if (safe.Length == 0) safe = "Профиль";
        return $"{safe} ({Paths.Id8(p.Id)}).lnk";
    }

    private static IEnumerable<string> Existing(Guid id)
    {
        var suffix = $"({Paths.Id8(id)}).lnk";
        foreach (var dir in new[] { StartMenuDir, DesktopDir })
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var f in Directory.EnumerateFiles(dir, "*.lnk"))
                if (f.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) yield return f;
        }
    }

    public static bool Exists(Guid id) => Existing(id).Any();

    /// <summary>Создаёт ярлык в «Пуск» и на рабочем столе. Возвращает путь ярлыка на рабочем столе.</summary>
    public static string Create(Profile p)
    {
        Remove(p.Id);
        Directory.CreateDirectory(StartMenuDir);
        Write(Path.Combine(StartMenuDir, FileName(p)), p);
        var desktop = Path.Combine(DesktopDir, FileName(p));
        Write(desktop, p);
        return desktop;
    }

    public static void RefreshIfExists(Profile p)
    {
        try { if (Exists(p.Id)) Create(p); } catch { }
    }

    public static void Remove(Guid id)
    {
        foreach (var f in Existing(id).ToList()) { try { File.Delete(f); } catch { } }
    }

    public static void RemoveAll()
    {
        try
        {
            if (Directory.Exists(StartMenuDir))
            {
                foreach (var f in Directory.EnumerateFiles(StartMenuDir, "*.lnk"))
                {
                    try { File.Delete(f); } catch { }
                }
                if (!Directory.EnumerateFileSystemEntries(StartMenuDir).Any())
                    Directory.Delete(StartMenuDir, recursive: false);
            }
        }
        catch { }

        try
        {
            if (!Directory.Exists(DesktopDir)) return;
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            dynamic? shell = Activator.CreateInstance(shellType);
            if (shell == null) return;

            foreach (var f in Directory.EnumerateFiles(DesktopDir, "*.lnk"))
            {
                if (!ProfileShortcutPattern.IsMatch(Path.GetFileName(f))) continue;
                try
                {
                    dynamic sc = shell.CreateShortcut(f);
                    string? args = sc.Arguments as string;
                    string? target = sc.TargetPath as string;
                    if (!string.IsNullOrEmpty(args)
                        && args.Contains("--open-profile", StringComparison.OrdinalIgnoreCase)
                        && (string.IsNullOrEmpty(target) || Path.GetFileName(target).Contains("Persona", StringComparison.OrdinalIgnoreCase)))
                    {
                        File.Delete(f);
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static void Write(string lnk, Profile p)
    {
        var self = Environment.ProcessPath ?? throw new PersonaException("Не найден путь Persona.exe");
        var shellType = Type.GetTypeFromProgID("WScript.Shell") ?? throw new PersonaException("WScript.Shell недоступен");
        dynamic shell = Activator.CreateInstance(shellType)!;
        dynamic sc = shell.CreateShortcut(lnk);
        sc.TargetPath = self;
        sc.Arguments = $"--open-profile {p.Id}";
        sc.WorkingDirectory = Path.GetDirectoryName(self);
        sc.Description = $"Persona: {p.Name} — {p.Proxy.Host}";
        var icon = AppInfo.TryLoad(p.AppPath, out var app) && app != null ? app.Executable : self;
        sc.IconLocation = icon + ",0";
        sc.Save();
    }
}
