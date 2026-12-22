using System.Security.Principal;
using Microsoft.Win32;

namespace Persona.Runtime;

/// <summary>
/// Часовой пояс на Windows. Chromium/Electron спрашивают пояс у Windows (ICU → GetDynamicTimeZoneInformation)
/// и переменную TZ игнорируют, поэтому сайт в окне Claude видел бы пояс компьютера.
/// Все операции сменяются под межпроцессным мьютексом (GUI + CLI не конфликтуют).
/// </summary>
public static class SystemTimeZone
{
    private static string MutexName => @"Local\Persona.TZ." + (WindowsIdentity.GetCurrent().User?.Value ?? "user");

    private static T WithCrossProcessLock<T>(Func<T> body)
    {
        using var m = new Mutex(false, MutexName);
        bool taken = false;
        try
        {
            try { taken = m.WaitOne(TimeSpan.FromSeconds(15)); }
            catch (AbandonedMutexException) { taken = true; }
            return body();
        }
        finally
        {
            if (taken) try { m.ReleaseMutex(); } catch { }
        }
    }

    public static string? CurrentWindowsId()
    {
        var r = Proc.Run(Proc.System32("tzutil.exe"), new[] { "/g" }, 10000, Proc.OemEncoding());
        var id = r.Output.Trim();
        return r.Code == 0 && id.Length > 0 ? id : null;
    }

    public static string ToWindowsId(string iana)
    {
        if (iana is "UTC" or "Etc/UTC") return "UTC";
        if (TimeZoneInfo.TryConvertIanaIdToWindowsId(iana, out var win)) return win!;
        throw new PersonaException($"Неизвестная таймзона: {iana}");
    }

    /// <summary>Ставит пояс Windows под межпроцессным мьютексом; первый раз запоминает исходный.</summary>
    public static string Apply(string iana) => WithCrossProcessLock(() => ApplyLocked(iana));

    private static string ApplyLocked(string iana)
    {
        var target = ToWindowsId(iana);
        var current = CurrentWindowsId();
        var settings = AppSettings.Load();
        if (settings.OriginalWindowsTimeZone == null)
        {
            if (current == null)
                throw new PersonaException("Не удалось определить текущий часовой пояс Windows — переключение отменено.");
            if (!AppSettings.TryUpdate(s => s.OriginalWindowsTimeZone = current))
                throw new PersonaException("Не удалось сохранить исходный часовой пояс Windows — переключение отменено.");
        }
        if (string.Equals(current, target, StringComparison.OrdinalIgnoreCase)) return target;
        Set(target);
        TimeZoneInfo.ClearCachedData();
        return target;
    }

    private static void Set(string windowsId)
    {
        var r = Proc.Run(Proc.System32("tzutil.exe"), new[] { "/s", windowsId }, 15000, Proc.OemEncoding());
        if (r.Code != 0)
            throw new PersonaException($"Не удалось сменить часовой пояс Windows на «{windowsId}»: {r.Output.Trim()}. " +
                                       "Проверьте, что пользователю разрешено менять часовой пояс, или выберите «Только для фоновых процессов».");
    }

    /// <summary>
    /// Профиль остановлен: если другие запущенные профили держат пояс — ставим пояс самого свежего из них,
    /// иначе возвращаем исходный.
    /// </summary>
    public static void Release(Guid stoppedProfile) => WithCrossProcessLock(() =>
    {
        var holders = ProcessRegistry.All()
            .Where(e => e.ProfileId != stoppedProfile && e.SystemTimeZone != null && ProcessRegistry.IsSupervisorAlive(e))
            .OrderByDescending(e => e.StartedAt)
            .ToList();
        try
        {
            if (holders.Count > 0) ApplyLocked(holders[0].SystemTimeZone!);
            else RestoreOriginalLocked();
        }
        catch { /* не критично для остановки */ }
        return 0;
    });

    /// <summary>Вернуть пояс, который был до Persona (и забыть его только после подтверждения возврата).</summary>
    public static void RestoreOriginal() => WithCrossProcessLock(() =>
    {
        RestoreOriginalLocked();
        return 0;
    });

    private static void RestoreOriginalLocked()
    {
        var orig = AppSettings.Load().OriginalWindowsTimeZone;
        if (orig == null) return;
        try
        {
            if (!string.Equals(CurrentWindowsId(), orig, StringComparison.OrdinalIgnoreCase))
                Set(orig);
            if (string.Equals(CurrentWindowsId(), orig, StringComparison.OrdinalIgnoreCase))
            {
                AppSettings.Update(s => s.OriginalWindowsTimeZone = null);
                TimeZoneInfo.ClearCachedData();
            }
        }
        catch { }
    }

    /// <summary>Включено ли «Устанавливать часовой пояс автоматически» (может вернуть пояс обратно).</summary>
    public static bool AutoTimeZoneEnabled
    {
        get
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\tzautoupdate");
                return k?.GetValue("Start") is int start && start != 4;
            }
            catch { return false; }
        }
    }
}
