using System.Text.Json;

namespace Persona.Runtime;

/// <summary>
/// Отдельная копия приложения на профиль: %LOCALAPPDATA%\Persona\Apps\&lt;id8&gt;\.
/// Файлы — жёсткие ссылки NTFS на оригинал (мгновенно, место не занимает); если нельзя (другой диск,
/// пакет MSIX) — обычное копирование. Путь копии стабилен: правила Брандмауэра Windows привязаны к пути exe,
/// поэтому блокируется именно копия, а обычный Claude работает как раньше. Копия не видит Update.exe
/// Squirrel — автообновление в ней не запускается (обновляется оригинал, копия догоняет при запуске).
/// </summary>
public static class AppCopy
{
    private sealed record Marker(string SourceDir, string Version, string Exe);
    private const string MarkerName = ".persona-source.json";

    private static readonly HashSet<string> SkipDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "SetupMetrics", "Temp", "Crashpad", "Installer",
    };

    private static readonly HashSet<string> SkippableLockedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".log", ".tmp", ".lock",
    };

    private static T WithNamedLock<T>(string name, Func<T> body)
    {
        using var m = new Mutex(false, name);
        bool taken = false;
        try
        {
            try { taken = m.WaitOne(TimeSpan.FromSeconds(30)); }
            catch (AbandonedMutexException) { taken = true; }
            return body();
        }
        finally { if (taken) try { m.ReleaseMutex(); } catch { } }
    }

    public static AppInfo Ensure(Guid id, AppInfo source, Action<string>? progress = null) =>
        WithNamedLock(@"Local\Persona.AppCopy." + id.ToString("N"), () => EnsureLocked(id, source, progress));

    private static AppInfo EnsureLocked(Guid id, AppInfo source, Action<string>? progress)
    {
        var dest = Paths.AppCopyDir(id);
        var markerPath = Path.Combine(dest, MarkerName);
        var destExe = Path.Combine(dest, Path.GetFileName(source.Executable));
        try
        {
            if (File.Exists(markerPath) && File.Exists(destExe)
                && JsonSerializer.Deserialize<Marker>(File.ReadAllText(markerPath)) is { } m
                && string.Equals(m.SourceDir, source.InstallDir, StringComparison.OrdinalIgnoreCase)
                && m.Version == source.Version)
                return source with { InstallDir = dest, Executable = destExe };
        }
        catch { /* пересоздадим */ }

        Directory.CreateDirectory(Paths.AppsDir);
        var tmp = Path.Combine(Paths.AppsDir, ".tmp-" + Guid.NewGuid().ToString("N")[..8]);
        int linked = 0, copied = 0;
        try
        {
            CloneTree(source.InstallDir, tmp, ref linked, ref copied, progress);
            if (!File.Exists(Path.Combine(tmp, Path.GetFileName(source.Executable))))
                throw new PersonaException($"Не удалось скопировать исполняемый файл приложения: {Path.GetFileName(source.Executable)}");
            File.WriteAllText(Path.Combine(tmp, MarkerName),
                JsonSerializer.Serialize(new Marker(source.InstallDir, source.Version, source.Executable)));
        }
        catch (PersonaException)
        {
            Paths.TryDelete(tmp);
            throw;
        }
        catch (Exception e)
        {
            Paths.TryDelete(tmp);
            throw new PersonaException("Не удалось создать копию приложения: " + e.Message);
        }

        if (Directory.Exists(dest))
        {
            var old = Path.Combine(Paths.AppsDir, ".old-" + Guid.NewGuid().ToString("N")[..8]);
            for (int attempt = 0; ; attempt++)
            {
                // Сторож на миллисекунды открывает папки при обходе — пара коротких повторов
                try { Directory.Move(dest, old); break; }
                catch (Exception) when (attempt < 3) { Thread.Sleep(200); }
                catch (Exception e)
                {
                    Paths.TryDelete(tmp);
                    throw new PersonaException("Старая копия приложения занята (оно ещё работает?): " + e.Message);
                }
            }
            Paths.TryDelete(old);
        }
        Directory.Move(tmp, dest);
        CleanupLeftovers();
        return source with { InstallDir = dest, Executable = destExe };
    }

    private static void CloneTree(string src, string dst, ref int linked, ref int copied, Action<string>? progress)
    {
        Directory.CreateDirectory(dst);
        var opts = new EnumerationOptions { RecurseSubdirectories = false, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
        foreach (var f in Directory.EnumerateFiles(src, "*", opts))
        {
            var target = Path.Combine(dst, Path.GetFileName(f));
            try
            {
                if (Native.CreateHardLinkW(target, f, IntPtr.Zero)) linked++;
                else { File.Copy(f, target, overwrite: true); copied++; }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException
                                      && SkippableLockedExtensions.Contains(Path.GetExtension(f)))
            {
                continue;
            }
            if ((linked + copied) % 200 == 0) progress?.Invoke($"Подготовка копии приложения… {linked + copied} файлов");
        }
        foreach (var d in Directory.EnumerateDirectories(src, "*", opts))
        {
            var name = Path.GetFileName(d);
            if (SkipDirNames.Contains(name)) continue;
            try
            {
                CloneTree(d, Path.Combine(dst, name), ref linked, ref copied, progress);
            }
            catch (UnauthorizedAccessException)
            {
                // Пропускаем недоступные служебные подпапки (например, внутри C:\Program Files)
            }
        }
    }

    private static void CleanupLeftovers()
    {
        try
        {
            foreach (var d in Directory.EnumerateDirectories(Paths.AppsDir, ".old-*")) Paths.TryDelete(d);
            foreach (var d in Directory.EnumerateDirectories(Paths.AppsDir, ".tmp-*"))
                if (Directory.GetCreationTimeUtc(d) < DateTime.UtcNow.AddHours(-1)) Paths.TryDelete(d);
        }
        catch { }
    }

    public static void Remove(Guid id) => Paths.TryDelete(Paths.AppCopyDir(id));

    /// <summary>
    /// Пробник брандмауэра — жёсткая ссылка (или копия) на persona-guard.exe внутри Apps\_probe
    /// (на него тоже ставится правило). Путь стабилен — правило переживает обновление.
    /// </summary>
    public static string EnsureProbe() => WithNamedLock(@"Local\Persona.Probe", () =>
    {
        var src = EmbeddedBinaries.EnsureGuardExe()
                  ?? throw new PersonaException("В сборке нет persona-guard.exe — пересоберите Persona");
        Directory.CreateDirectory(Paths.ProbeDir);
        var probe = Paths.ProbeExe;
        if (!SameContent(probe, src))
        {
            var tmp = probe + ".new";                       // не *.exe — сторож его не замечает
            Paths.TryDelete(tmp);
            if (!Native.CreateHardLinkW(tmp, src, IntPtr.Zero)) File.Copy(src, tmp, true);   // тот же диск — обычно ссылка
            try { File.Move(tmp, probe, overwrite: true); }                                  // путь прежний — правило остаётся
            catch (Exception e) when ((e is IOException or UnauthorizedAccessException) && File.Exists(probe))
            {
                Paths.TryDelete(tmp);   // пробник сейчас запущен — оставляем старый (v1 тоже понимает --probe)
            }
        }
        return probe;
    });

    /// <summary>Оба файла есть, одинаковой длины и с одинаковым SHA-256 (~200 КБ — дёшево).</summary>
    private static bool SameContent(string a, string b)
    {
        try
        {
            if (!File.Exists(a) || !File.Exists(b)) return false;
            if (new FileInfo(a).Length != new FileInfo(b).Length) return false;
            using var fa = File.OpenRead(a);
            using var fb = File.OpenRead(b);
            return System.Security.Cryptography.SHA256.HashData(fa).AsSpan()
                .SequenceEqual(System.Security.Cryptography.SHA256.HashData(fb));
        }
        catch { return false; }
    }
}
