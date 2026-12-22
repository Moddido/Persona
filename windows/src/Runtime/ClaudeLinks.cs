using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Persona.Runtime;

/// <summary>
/// Ссылки приложений (claude://, codex://, antigravity:// — возврат после входа в аккаунт и т.п.). Windows отдаёт
/// их одному обработчику из HKCU\Software\Classes\&lt;схема&gt; — обычно это обычное приложение, а запущенная копия
/// при старте ещё и перерегистрирует себя (без --user-data-dir и без прокси). Пока работают профили этого
/// приложения, Persona держит обработчик за собой и передаёт ссылку в окно нужного профиля (второй экземпляр с тем
/// же --user-data-dir передаёт её первому и сразу закрывается). Когда профилей нет — возвращает исходный.
/// </summary>
public static class ClaudeLinks
{
    public const string SchemeClaude = "claude";
    public const string SchemeCodex = "codex";
    public const string SchemeAntigravity = "antigravity";

    /// <summary>Все схемы, которые Persona умеет перехватывать.</summary>
    public static readonly IReadOnlyList<string> Schemes = new[] { SchemeClaude, SchemeCodex, SchemeAntigravity };

    public static bool IsSupportedScheme(string? scheme) =>
        scheme != null && Schemes.Contains(scheme.Trim(), StringComparer.OrdinalIgnoreCase);

    /// <summary>Схема ссылок приложения профиля (null — Persona ссылки этого приложения не перехватывает).</summary>
    public static string? SchemeFor(AppInfo app) => app.Engine switch
    {
        Engine.Claude => SchemeClaude,
        Engine.Codex => SchemeCodex,
        Engine.Antigravity => SchemeAntigravity,
        _ => null,
    };

    /// <summary>Название приложения для сообщений: claude → Claude, codex → Codex, antigravity → Antigravity.</summary>
    public static string AppTitle(string scheme) => Norm(scheme) switch
    {
        SchemeClaude => "Claude",
        SchemeCodex => "Codex",
        SchemeAntigravity => "Antigravity",
        var other => other,
    };

    private static string Norm(string scheme) => (scheme ?? "").Trim().ToLowerInvariant();

    private static string ClassKey(string scheme) => @"Software\Classes\" + Norm(scheme);
    private static string CommandKey(string scheme) => ClassKey(scheme) + @"\shell\open\command";

    private static string Self => Environment.ProcessPath ?? "Persona.exe";
    public static string OurCommand => $"\"{Self}\" --open-url \"%1\"";

    private static string? ReadCommand(string scheme)
    {
        using var k = Registry.CurrentUser.OpenSubKey(CommandKey(scheme));
        return k?.GetValue(null) as string;
    }

    private static bool IsOurs(string? cmd) =>
        cmd != null && (cmd.Contains("--open-url", StringComparison.OrdinalIgnoreCase)
                        && cmd.Contains("Persona", StringComparison.OrdinalIgnoreCase));

    private static bool IsCopy(string? cmd) =>
        cmd != null && cmd.Contains(Paths.AppsDir, StringComparison.OrdinalIgnoreCase);

    // ---------- исходные обработчики (AppSettings) ----------

    private static string? OriginalHandler(AppSettings s, string scheme) => Norm(scheme) switch
    {
        SchemeClaude => s.OriginalClaudeHandler,
        SchemeCodex => s.OriginalCodexHandler,
        SchemeAntigravity => s.OriginalAntigravityHandler,
        _ => null,
    };

    private static void SetOriginalHandler(AppSettings s, string scheme, string? value)
    {
        switch (Norm(scheme))
        {
            case SchemeClaude: s.OriginalClaudeHandler = value; break;
            case SchemeCodex: s.OriginalCodexHandler = value; break;
            case SchemeAntigravity: s.OriginalAntigravityHandler = value; break;
        }
    }

    // ---------- перехват / возврат ----------

    /// <summary>Убедиться, что claude:// ведёт в Persona (совместимость).</summary>
    public static void Assert() => AssertScheme(SchemeClaude);

    /// <summary>Убедиться, что &lt;схема&gt;:// ведёт в Persona. Дёшево, вызывается раз в секунду.</summary>
    public static void AssertScheme(string scheme)
    {
        if (!IsSupportedScheme(scheme)) return;
        try
        {
            var cur = ReadCommand(scheme);
            if (cur == OurCommand) return;
            if (cur != null && !IsOurs(cur) && !IsCopy(cur))
                AppSettings.Update(s => SetOriginalHandler(s, scheme, cur));
            using var cls = Registry.CurrentUser.CreateSubKey(ClassKey(scheme));
            cls.SetValue(null, "URL:" + Norm(scheme));
            cls.SetValue("URL Protocol", "");
            using var cmd = Registry.CurrentUser.CreateSubKey(CommandKey(scheme));
            cmd.SetValue(null, OurCommand);
        }
        catch { }
    }

    /// <summary>Вернуть исходный обработчик claude:// (совместимость).</summary>
    public static void Restore() => RestoreScheme(SchemeClaude);

    /// <summary>Вернуть исходный обработчик &lt;схема&gt;:// (если Persona его меняла).</summary>
    public static void RestoreScheme(string scheme)
    {
        if (!IsSupportedScheme(scheme)) return;
        try
        {
            var cur = ReadCommand(scheme);
            if (!IsOurs(cur) && !IsCopy(cur)) return;
            var orig = OriginalHandler(AppSettings.Load(), scheme);
            if (orig != null)
            {
                using var cmd = Registry.CurrentUser.CreateSubKey(CommandKey(scheme));
                cmd.SetValue(null, orig);
            }
            else
            {
                Registry.CurrentUser.DeleteSubKeyTree(ClassKey(scheme), throwOnMissingSubKey: false);
            }
        }
        catch { }
    }

    /// <summary>Вернуть исходные обработчики всех схем (удаление Persona, аварийная остановка).</summary>
    public static void RestoreAll()
    {
        foreach (var scheme in Schemes) RestoreScheme(scheme);
    }

    // ---------- запущенные профили ----------

    /// <summary>Запущенные профили Claude (из реестра сессий), новые первыми.</summary>
    public static List<RegistryEntry> RunningClaude() => RunningForScheme(SchemeClaude);

    /// <summary>Запущенные профили приложения со схемой &lt;scheme&gt; (из реестра сессий), новые первыми.</summary>
    public static List<RegistryEntry> RunningForScheme(string scheme) => ProcessRegistry.All()
        .Where(e => string.Equals(e.EffectiveScheme, Norm(scheme), StringComparison.OrdinalIgnoreCase)
                    && e.LaunchArgs != null && ProcessRegistry.IsSupervisorAlive(e)
                    && (e.AppPid == null || Native.IsAlive(e.AppPid.Value)))
        .OrderByDescending(e => e.StartedAt)
        .ToList();

    /// <summary>Передать ссылку в окно профиля (через защищённый запуск с перехватчиком и коротким таймаутом handoff).</summary>
    public static void Deliver(RegistryEntry e, string url)
    {
        if (e.AppPid is not { } pid || !Native.IsAlive(pid))
            throw new PersonaException($"Окно профиля «{e.ProfileName}» уже закрылось. Запустите профиль заново и повторите.");

        var args = e.LaunchArgs!.Append(url).ToList();
        var env = e.LaunchEnv != null
            ? new Dictionary<string, string>(e.LaunchEnv, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        Action<IntPtr>? beforeResume = null;
        if (env.TryGetValue("PERSONA_SYSTEM_JSON", out var sysJson) && !string.IsNullOrEmpty(sysJson) &&
            File.Exists(sysJson) && HookInjector.Locate() is { } hookDll)
        {
            beforeResume = hProc => HookInjector.Inject(hProc, hookDll, sysJson);
        }

        Native.AllowSetForegroundWindow(pid);
        using var jp = JobProcess.Start(e.AppExecutable, args, env, Paths.Home, logPath: null,
                                        killOnClose: true, beforeResume: beforeResume);
        // Повторный экземпляр Chromium должен передать ссылку первому и выйти за 1–2 с.
        // Если первый экземпляр успел умереть — убиваем временный процесс, чтобы он не остался без прокси-монитора.
        for (int i = 0; i < 60 && jp.IsRunning; i++) Thread.Sleep(100);
        if (jp.IsRunning) jp.KillAll();
    }

    /// <summary>Нет запущенных профилей Claude — отдать ссылку claude:// исходному обработчику (совместимость).</summary>
    public static void ForwardToOriginal(string url) => ForwardToOriginal(SchemeClaude, url);

    /// <summary>Нет запущенных профилей приложения — отдать ссылку исходному обработчику &lt;схема&gt;://.</summary>
    public static void ForwardToOriginal(string scheme, string url)
    {
        var orig = OriginalHandler(AppSettings.Load(), scheme) ?? ReadCommand(scheme);
        if (orig == null || IsOurs(orig))
            throw new PersonaException($"Не найден обработчик ссылок {Norm(scheme)}://. Запустите профиль {AppTitle(scheme)} и повторите.");
        var argv = SplitCommandLine(orig);
        if (argv.Count == 0) return;
        var psi = new ProcessStartInfo(argv[0]) { UseShellExecute = false };
        bool substituted = false;
        foreach (var a in argv.Skip(1))
        {
            if (a.Contains("%1")) { psi.ArgumentList.Add(a.Replace("%1", url)); substituted = true; }
            else psi.ArgumentList.Add(a);
        }
        if (!substituted) psi.ArgumentList.Add(url);
        using var _ = Process.Start(psi);
    }

    [DllImport("shell32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgvW(string cmd, out int argc);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr mem);

    public static List<string> SplitCommandLine(string cmd)
    {
        var ptr = CommandLineToArgvW(cmd, out var argc);
        if (ptr == IntPtr.Zero) return new();
        try
        {
            var list = new List<string>(argc);
            for (int i = 0; i < argc; i++) list.Add(Marshal.PtrToStringUni(Marshal.ReadIntPtr(ptr, i * IntPtr.Size))!);
            return list;
        }
        finally { LocalFree(ptr); }
    }
}
