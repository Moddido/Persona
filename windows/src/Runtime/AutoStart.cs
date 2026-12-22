using Microsoft.Win32;

namespace Persona.Runtime;

/// <summary>Автозапуск Persona при входе пользователя в Windows (HKCU\...\Run).</summary>
public static class AutoStart
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "Persona";

    public static bool IsEnabled
    {
        get
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: false);
                return key?.GetValue(ValueName) is string s
                       && s.Contains("Persona.exe", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
    }

    public static void SetEnabled(bool enabled)
    {
        if (enabled)
        {
            var self = Environment.ProcessPath ?? throw new PersonaException("Не найден путь Persona.exe");
            using var key = Registry.CurrentUser.CreateSubKey(RunKey)
                            ?? throw new PersonaException("Не удалось открыть ветку реестра автозапуска");
            key.SetValue(ValueName, $"\"{self}\" --minimized", RegistryValueKind.String);
        }
        else
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true);
            key?.DeleteValue(ValueName, throwOnMissingValue: false);
        }
    }

    public static void Remove()
    {
        try { SetEnabled(false); } catch { }
    }
}
