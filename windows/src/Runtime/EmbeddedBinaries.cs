using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Persona.Storage;

namespace Persona.Runtime;

/// <summary>
/// Распаковка встроенных в Persona.exe ресурсов (persona-hook64.dll, persona-guard.exe)
/// в %LOCALAPPDATA%\Persona\bin\&lt;sha12&gt;\ с дедупликацией и межпроцессным мьютексом.
/// Установщик сторожа (с правами администратора) берёт байты напрямую из ресурса — <see cref="ReadEmbedded"/>.
/// </summary>
public static class EmbeddedBinaries
{
    private const string Prefix = "Persona.Embedded.";
    private static readonly object Gate = new();
    private static string? _cachedDir;

    public const string GuardExeName = "persona-guard.exe";

    public static string? EnsureHookDll() => EnsureFile(HookInjector.DllName);

    /// <summary>Контекст пользователя: источник жёсткой ссылки для пробника брандмауэра.</summary>
    public static string? EnsureGuardExe() => EnsureFile(GuardExeName);

    /// <summary>
    /// Байты прямо из ресурса. Установщик с правами администратора НЕ должен копировать из %LOCALAPPDATA%
    /// (или из Environment.ProcessPath в Downloads): код со средним уровнем целостности мог бы подменить файл,
    /// а это выполнение кода от SYSTEM.
    /// </summary>
    public static byte[] ReadEmbedded(string fileName)
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(Prefix + fileName)
            ?? throw new PersonaException($"В сборке нет {fileName}");
        var buf = new byte[s.Length];
        s.ReadExactly(buf);
        return buf;
    }

    private static string? EnsureFile(string fileName)
    {
        var dir = EnsureExtractedDir();
        if (dir == null) return null;
        var p = Path.Combine(dir, fileName);
        if (File.Exists(p)) return p;
        lock (Gate) { _cachedDir = null; }
        dir = EnsureExtractedDir();
        if (dir == null) return null;
        p = Path.Combine(dir, fileName);
        return File.Exists(p) ? p : null;
    }

    public static string? EnsureExtractedDir()
    {
        lock (Gate)
        {
            if (_cachedDir != null && File.Exists(Path.Combine(_cachedDir, ".ready")))
                return _cachedDir;

            var asm = Assembly.GetExecutingAssembly();
            var resNames = asm.GetManifestResourceNames()
                .Where(n => n.StartsWith(Prefix, StringComparison.Ordinal))
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();
            if (resNames.Length == 0) return null;

            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var entries = new List<(string ResName, string FileName, long Length, byte[] FileSha)>(resNames.Length);
            foreach (var resName in resNames)
            {
                var fileName = resName[Prefix.Length..];
                if (fileName.Length == 0 || fileName.IndexOfAny(new[] { '/', '\\' }) >= 0) continue;
                using var s = asm.GetManifestResourceStream(resName);
                if (s == null) continue;
                var len = s.Length;
                var fileSha = SHA256.HashData(s);
                sha.AppendData(Encoding.UTF8.GetBytes($"{fileName}:{len}:"));
                sha.AppendData(fileSha);
                sha.AppendData(new[] { (byte)'\n' });
                entries.Add((resName, fileName, len, fileSha));
            }
            if (entries.Count == 0) return null;

            var bundleHash = Convert.ToHexString(sha.GetHashAndReset())[..12].ToLowerInvariant();
            var targetDir = Path.Combine(Paths.BinDir, bundleHash);
            var readyPath = Path.Combine(targetDir, ".ready");

            var sid = WindowsIdentity.GetCurrent().User?.Value ?? "user";
            using var mutex = new Mutex(false, @"Local\Persona.BinExtract." + sid);
            bool taken = false;
            try
            {
                try { taken = mutex.WaitOne(TimeSpan.FromSeconds(30)); }
                catch (AbandonedMutexException) { taken = true; }

                bool allReady = File.Exists(readyPath) && entries.All(e =>
                {
                    var p = Path.Combine(targetDir, e.FileName);
                    return File.Exists(p) && new FileInfo(p).Length == e.Length;
                });
                if (!allReady)
                {
                    Directory.CreateDirectory(targetDir);
                    foreach (var e in entries)
                    {
                        var dest = Path.Combine(targetDir, e.FileName);
                        if (File.Exists(dest) && new FileInfo(dest).Length == e.Length)
                        {
                            using var existing = File.OpenRead(dest);
                            if (SHA256.HashData(existing).AsSpan().SequenceEqual(e.FileSha))
                                continue;
                        }

                        var tmp = dest + ".tmp-" + Guid.NewGuid().ToString("N")[..6];
                        try
                        {
                            using (var src = asm.GetManifestResourceStream(e.ResName)!)
                            using (var dst = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                            {
                                src.CopyTo(dst);
                            }
                            File.Move(tmp, dest, overwrite: true);
                        }
                        catch
                        {
                            Paths.TryDelete(tmp);
                            throw;
                        }
                    }
                    File.WriteAllText(readyPath, bundleHash);
                }

                CleanupOldBundles(bundleHash);
                _cachedDir = targetDir;
                return targetDir;
            }
            finally
            {
                if (taken) try { mutex.ReleaseMutex(); } catch { }
            }
        }
    }

    private static void CleanupOldBundles(string currentHash)
    {
        try
        {
            if (!Directory.Exists(Paths.BinDir)) return;
            foreach (var d in Directory.EnumerateDirectories(Paths.BinDir))
            {
                if (!string.Equals(Path.GetFileName(d), currentHash, StringComparison.OrdinalIgnoreCase))
                {
                    try { Directory.Delete(d, recursive: true); } catch { }
                }
            }
        }
        catch { }
    }
}
