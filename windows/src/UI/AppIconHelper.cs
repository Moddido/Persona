using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Persona.UI;

/// <summary>
/// Значок настоящего .exe приложения (SHGetFileInfoW). HICON освобождается сразу (DestroyIcon), картинка
/// замораживается — её можно создавать в фоне и показывать в нескольких местах. Кэш ~64 записи.
/// </summary>
public static class AppIconHelper
{
    private const uint SHGFI_ICON = 0x000000100;
    private const uint SHGFI_LARGEICON = 0x000000000;
    private const uint SHGFI_SMALLICON = 0x000000001;
    private const int MaxEntries = 64;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFOW
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(string pszPath, uint dwFileAttributes, ref SHFILEINFOW psfi, uint cbFileInfo, uint uFlags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private static readonly ConcurrentDictionary<(string Path, bool Small), ImageSource?> Cache = new();
    private static readonly ConcurrentQueue<(string Path, bool Small)> Order = new();

    /// <summary>
    /// Значок для пути профиля (папка или .exe). null — путь пустой, файла нет или значок не извлёкся
    /// (UI показывает векторный значок-заглушку).
    /// </summary>
    public static ImageSource? Get(string? path, bool small = true)
    {
        var exe = ResolveExe(path);
        if (exe == null) return null;
        string key;
        try { key = Path.GetFullPath(exe).ToLowerInvariant(); }
        catch { return null; }
        var cacheKey = (key, small);
        if (Cache.TryGetValue(cacheKey, out var cached)) return cached;

        var img = Extract(exe, small);
        if (Cache.TryAdd(cacheKey, img))
        {
            Order.Enqueue(cacheKey);
            while (Cache.Count > MaxEntries && Order.TryDequeue(out var oldest))
                Cache.TryRemove(oldest, out _);
        }
        return img;
    }

    /// <summary>Папка (Squirrel, Electron) → её exe через AppInfo; .exe — как есть, если существует.</summary>
    private static string? ResolveExe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            var p = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
            if (File.Exists(p)) return p;
            if (Directory.Exists(p)) return AppInfo.TryLoad(p)?.Executable is { } exe && File.Exists(exe) ? exe : null;
        }
        catch { }
        return null;
    }

    private static ImageSource? Extract(string exe, bool small)
    {
        var info = new SHFILEINFOW();
        try
        {
            var res = SHGetFileInfoW(exe, 0, ref info, (uint)Marshal.SizeOf<SHFILEINFOW>(),
                SHGFI_ICON | (small ? SHGFI_SMALLICON : SHGFI_LARGEICON));
            if (res == IntPtr.Zero || info.hIcon == IntPtr.Zero) return ExtractAssociated(exe);
            var bmp = Imaging.CreateBitmapSourceFromHIcon(info.hIcon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            bmp.Freeze();
            return bmp;
        }
        catch { return null; }
        finally
        {
            if (info.hIcon != IntPtr.Zero)
                try { DestroyIcon(info.hIcon); } catch { }
        }
    }

    /// <summary>Запасной путь: System.Drawing.Icon.ExtractAssociatedIcon.</summary>
    private static ImageSource? ExtractAssociated(string exe)
    {
        try
        {
            using var icon = System.Drawing.Icon.ExtractAssociatedIcon(exe);
            if (icon == null) return null;
            var bmp = Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            bmp.Freeze();
            return bmp;
        }
        catch { return null; }
    }
}
