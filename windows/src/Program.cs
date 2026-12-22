namespace Persona;

public static class Program
{
    public static string PipeName => CommandPipe.GuiName();
    public static string MutexName => @"Local\Persona.GUI." + CommandPipe.Sid;

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            switch (args[0])
            {
                case "--install-guard": return Guard.Install(force: args.Contains("--force"));
                case "--uninstall-guard": return Guard.Uninstall();
                case "--open-url": return args.Length > 1 ? UI.LinkChooser.Route(args[1]) : 64;
                // Ссылка входа от persona-hook64.dll (канал недоступен): передать владельцу сессии, без мьютекса GUI.
                case "--open-browser": return AuthLinks.RunHelper(args);
                // Установщик перед заменой файлов: закрыть окно Persona и остановить все профили (GUI и CLI).
                case "--stop-all": return StopAllProfiles();
                // Удаление: остановить профили и вернуть всё, что Persona меняла у пользователя.
                case "--cleanup-for-uninstall": return CleanupForUninstall();
                // Удаление вместе с данными профилей: снести все CNG/TPM-ключи Persona текущего пользователя.
                case "--cleanup-cng-all": CngKeys.DeleteAllPersonaKeys(); return 0;
            }
            if (Cli.Commands.Contains(args[0])) return Cli.Run(args);
        }

        // Один экземпляр GUI: второй запуск передаёт команду первому и выходит.
        // --minimized (автозапуск при входе в Windows): окно не показывается; если Persona уже работает — ничего не делаем.
        var minimized = args.Length > 0 && args[0] == "--minimized";
        string? command = args.Length > 1 && args[0] == "--open-profile" ? "launch " + args[1]
                        : minimized ? null
                        : "show";
        using var mutex = new Mutex(true, MutexName, out var first);
        if (!first)
        {
            if (command != null) SendToRunning(command);
            return 0;
        }
        var app = new UI.PersonaApp(startHidden: command != "show",
                                    initialCommand: command is null or "show" ? null : command);
        return app.Run();
    }

    public static bool SendToRunning(string command) => CommandPipe.Send(CommandPipe.GuiName(), command);

    /// <summary>Работает ли GUI Persona этого пользователя (его мьютекс существует).</summary>
    private static bool IsGuiRunning()
    {
        try
        {
            if (!Mutex.TryOpenExisting(MutexName, out var m)) return false;
            m.Dispose();
            return true;
        }
        catch (UnauthorizedAccessException) { return true; }   // есть, но открыть нельзя
        catch { return false; }
    }

    /// <summary>
    /// --stop-all: 1) окно Persona (команда «quit» по каналу GUI; ждём до 8 с, пока оно закроется);
    /// 2) оставшиеся сессии из реестра (CLI --launch, старые версии, «сироты») — просьба через файл .stop, до 6 с,
    /// затем принудительная очистка. Всегда возвращает 0: установка не должна зависеть от того, было ли что останавливать.
    /// </summary>
    public static int StopAllProfiles()
    {
        try
        {
            if (IsGuiRunning() &&
                CommandPipe.Send(CommandPipe.GuiName(), "quit", attempts: 1, connectTimeoutMs: 1500, requireSameExe: false))
            {
                var deadline = DateTime.UtcNow.AddSeconds(8);
                while (DateTime.UtcNow < deadline)
                {
                    if (!IsGuiRunning()) break;
                    Thread.Sleep(200);
                }
            }

            var entries = ProcessRegistry.All();
            if (entries.Count > 0)
            {
                foreach (var e in entries)
                {
                    try { Paths.EnsureDirectories(); File.WriteAllText(Paths.StopRequest(e.ProfileId), ""); } catch { }
                }
                var deadline = DateTime.UtcNow.AddSeconds(6);
                while (DateTime.UtcNow < deadline && ProcessRegistry.All().Count > 0) Thread.Sleep(200);
                foreach (var e in ProcessRegistry.All())
                {
                    try { ProcessRegistry.ForceCleanup(e); } catch { }
                }
            }
            try { ProcessRegistry.CleanupOrphans(); } catch { }
        }
        catch { }
        return 0;
    }

    /// <summary>
    /// --cleanup-for-uninstall: остановить всё, вернуть обработчики ссылок и часовой пояс Windows, убрать ярлыки
    /// профилей и автозапуск. Сторож брандмауэра снимается отдельно (--uninstall-guard).
    /// </summary>
    public static int CleanupForUninstall()
    {
        StopAllProfiles();
        try { ClaudeLinks.RestoreAll(); } catch { }
        try { SystemTimeZone.RestoreOriginal(); } catch { }
        try { Shortcut.RemoveAll(); } catch { }
        try { AutoStart.Remove(); } catch { }
        return 0;
    }

    /// <summary>
    /// Слушает команды от повторных запусков (ярлыки профилей, «показать окно») и «open-browser» от приложений профилей.
    /// onCommand(строка, PID клиента, путь exe клиента) — для проверки «open-browser» (AuthLinks.HandleCommandAsync).
    /// </summary>
    public static Thread StartCommandServer(Action<string, int, string?> onCommand, CancellationToken token = default) =>
        CommandPipe.Serve(CommandPipe.GuiName(), onCommand, token);

    public static Thread StartCommandServer(Action<string, int> onCommand, CancellationToken token = default) =>
        StartCommandServer((cmd, pid, _) => onCommand(cmd, pid), token);

    /// <summary>
    /// Совместимость со старым обработчиком без PID: «open-browser» сюда не передаётся (иначе старый
    /// обработчик показал бы окно) — такой GUI ссылки входа не открывает, DLL остаётся fail-closed.
    /// </summary>
    public static Thread StartCommandServer(Action<string> onCommand) =>
        StartCommandServer((cmd, _) =>
        {
            if (AuthLinks.IsCommand(cmd)) return;
            onCommand(cmd);
        });
}
