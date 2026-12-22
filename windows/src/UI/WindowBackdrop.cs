using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Persona.UI;

/// <summary>
/// Рамка окна Windows 11 под тему: тёмный/светлый заголовок (DWMWA_USE_IMMERSIVE_DARK_MODE) и скруглённые углы.
/// Никогда не бросает исключений: на старых Windows, в RDP или без DWM просто ничего не меняется.
/// </summary>
public static class WindowBackdrop
{
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19;   // Windows 10 до 20H1
    private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
    private const int DWMWCP_ROUND = 2;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    /// <summary>
    /// Применить к окну. Если HWND ещё нет — подписывается на SourceInitialized (один раз);
    /// при смене темы вызывается снова и меняет рамку сразу.
    /// </summary>
    public static void Apply(Window window, bool dark)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero)
            {
                void OnInit(object? s, EventArgs e)
                {
                    window.SourceInitialized -= OnInit;
                    ApplyToHandle(new WindowInteropHelper(window).Handle, dark);
                }
                window.SourceInitialized += OnInit;
                return;
            }
            ApplyToHandle(hwnd, dark);
        }
        catch { }
    }

    private static void ApplyToHandle(IntPtr hwnd, bool dark)
    {
        if (hwnd == IntPtr.Zero) return;
        try
        {
            int on = dark ? 1 : 0;
            if (DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref on, sizeof(int)) != 0)
                DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, ref on, sizeof(int));
        }
        catch { }
        try
        {
            int round = DWMWCP_ROUND;
            DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref round, sizeof(int));
        }
        catch { }
    }
}
