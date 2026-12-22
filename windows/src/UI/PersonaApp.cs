using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using WinForms = System.Windows.Forms;

namespace Persona.UI;

/// <summary>Общее состояние GUI: профили, рантайм, результаты проверок.</summary>
public sealed class AppModel
{
    public static AppModel Shared { get; } = new();

    public ProfileStore Store { get; } = new();
    public RuntimeManager Runtime { get; } = new("gui");
    public Dictionary<Guid, IPCheckResult> IpResults { get; } = new();
    /// <summary>Последняя живая проверка прокси профиля (привязана к параметрам прокси через ConfigKey).</summary>
    public Dictionary<Guid, ProxyCheckRecord> ProxyChecks { get; } = new();
    public HashSet<Guid> Checking { get; } = new();
    public string? LastEvent { get; set; }
    public bool FirewallBusy { get; set; }

    /// <summary>Сторож брандмауэра установлен, жив и не устарел (чтение файлов — недорого).</summary>
    public bool GuardOk => Firewall.IsConfigured;

    /// <summary>Изменилось что-то, что надо перерисовать (всегда на UI-потоке).</summary>
    public event Action? Changed;
    public event Action<string>? Notify;
    /// <summary>Нужно показать мастер защиты; аргумент — профиль, который запустить после «Готово» (или null).</summary>
    public event Action<Profile?>? SetupRequested;
    /// <summary>Сменилась палитра (например, тема Windows в режиме «Как в системе») — сбросить закэшированные кисти.</summary>
    public event Action? ThemeChanged;

    private AppModel()
    {
        Runtime.Changed += () => Ui(() => Changed?.Invoke());
        Runtime.Event += (text, important) => Ui(() =>
        {
            LastEvent = text;
            if (important) Notify?.Invoke(text);
            Changed?.Invoke();
        });
        Runtime.ProfileAutoUpdated += p => Ui(() =>
        {
            Store.Patch(p.Id, cur =>
            {
                cur.Timezone = p.Timezone;
                cur.Locale = p.Locale;
                cur.DetectedPlace = p.DetectedPlace;
                cur.DetectedCountry = p.DetectedCountry;
                cur.DetectedProxyKey = p.DetectedProxyKey;
                cur.Ipv6Detected = p.Ipv6Detected;
            });
            Changed?.Invoke();
        });
        Runtime.LiveIpUpdated += (id, res) => Ui(() => { IpResults[id] = res; Changed?.Invoke(); });
        Store.Changed += () => Ui(() => Changed?.Invoke());
    }

    public static void Ui(Action a)
    {
        var d = Application.Current?.Dispatcher;
        if (d == null || d.CheckAccess()) a();
        else d.BeginInvoke(a);
    }

    public void Event(string text) { LastEvent = text; Changed?.Invoke(); }

    /// <summary>Палитра сменилась: окна сбрасывают кэш кистей и перерисовываются.</summary>
    public void NotifyThemeChanged()
    {
        ThemeChanged?.Invoke();
        Changed?.Invoke();
    }

    public void Bootstrap()
    {
        var cleaned = Runtime.CleanupOrphans();
        if (cleaned.Count > 0) Event("Остановлены «осиротевшие» сессии: " + string.Join(", ", cleaned));
        // Persona могла упасть, оставив чужой часовой пояс / обработчик ссылок
        if (!ProcessRegistry.All().Any(e => e.SystemTimeZone != null)) SystemTimeZone.RestoreOriginal();
        foreach (var scheme in ClaudeLinks.Schemes)
            if (!ClaudeLinks.RunningForScheme(scheme).Any())
                ClaudeLinks.RestoreScheme(scheme);
        Runtime.StartMonitoring();
    }

    /// <summary>Открыть мастер защиты (pendingProfile — запустить после «Готово»).</summary>
    public void OpenSetup(Profile? pendingProfile = null) => SetupRequested?.Invoke(pendingProfile);

    /// <summary>
    /// Запуск профиля из окна, трея или ярлыка. Пока мастер защиты не пройден или профилю нужна блокировка, а сторож
    /// не настроен, — сначала мастер (он запустит профиль после «Готово»). Блокировку обходить нельзя: без
    /// подписчика (нет окна) профиль идёт в RuntimeManager.Start, который сам откажет без защиты.
    /// </summary>
    public void RequestStart(Profile profile)
    {
        if (Runtime.IsInMaintenance(profile.Id))
        {
            Event($"Профиль «{profile.Name}» сейчас обновляется или удаляется — подождите пару секунд.");
            return;
        }
        var needsSetup = (profile.FirewallLock && !Firewall.IsConfigured) || !AppSettings.Load().SetupCompleted;
        if (needsSetup && SetupRequested is { } handler) handler(profile);
        else _ = Runtime.Start(profile);
    }

    public async void Toggle(Profile p)
    {
        var st = Runtime.State(p.Id);
        if (st.IsActive || Runtime.IsRunning(p.Id)) await Runtime.Stop(p.Id);
        else RequestStart(p);
    }

    public void LaunchFromShortcut(Guid id)
    {
        if (Store.Get(id) is not { } p)
        {
            Event("Ярлык ссылается на удалённый профиль");
            Notify?.Invoke("Профиль этого ярлыка удалён. Удалите ярлык.");
            return;
        }
        if (Runtime.BringToFront(id)) return;
        if (Runtime.State(id).IsActive) return;
        RequestStart(p);
    }

    /// <summary>
    /// Проверка IP профиля. Работающая сессия переиспользуется, только если она поднята на этом же прокси
    /// (иначе черновик с новым прокси показал бы IP старого); в остальных случаях — живая проверка ProxyVerifier.
    /// Результат: IpResults (IP + замечания) и ProxyChecks (протокол, задержка, IPv6). Исключения не выходят наружу.
    /// </summary>
    public async Task CheckIP(Profile profile)
    {
        var id = profile.Id;
        if (!Checking.Add(id)) return;
        Changed?.Invoke();
        var proxy = profile.Proxy;
        var password = proxy.Password ?? "";
        try
        {
            if (Runtime.ActivePort(id) is { } port && Runtime.SessionMatchesProxy(id, proxy, password))
            {
                var ipv6Task = SafeHasIPv6(port);
                var info = await NetCheck.IpInfo(port);
                IpResults[id] = IPCheckResult.Evaluate(info, profile);
                var ipv6 = await ipv6Task;
                // Задержку рукопожатия через уже открытый туннель не измерить — обновляем прежнюю проверку этого же
                // прокси (IP, IPv6, время), а не придумываем новую.
                if (ProxyChecks.TryGetValue(id, out var prev) && prev.Matches(proxy) && prev.State.Verification is { } pv)
                {
                    var refreshed = pv with { Info = info, Ipv6 = ipv6 ?? pv.Ipv6, CheckedAt = DateTime.Now };
                    ProxyChecks[id] = prev with { State = ProxyCheckState.Ok(refreshed) };
                }
            }
            else
            {
                var key = ProxyCheckRecord.Key(proxy);
                var (ok, error) = await ProxyVerifier.VerifyAsync(proxy, password, schemeExplicit: true);
                var fresh = !ProxyChecks.TryGetValue(id, out var cur) || cur.ConfigKey == key;
                if (fresh)
                {
                    if (ok != null)
                    {
                        ProxyChecks[id] = new ProxyCheckRecord(ProxyCheckState.Ok(ok), key);
                        IpResults[id] = IPCheckResult.Evaluate(ok.Info, profile);
                    }
                    else
                    {
                        var failure = error ?? new ProxyVerifyFailure(null, "Проверка прокси не удалась", null, Array.Empty<ProxyType>());
                        ProxyChecks[id] = new ProxyCheckRecord(ProxyCheckState.Fail(failure), key);
                        IpResults[id] = new IPCheckResult
                        {
                            Error = failure.Hint is { Length: > 0 } hint ? $"{failure.Message} {hint}" : failure.Message,
                        };
                    }
                }
            }
        }
        catch (Exception e)
        {
            IpResults[id] = new IPCheckResult { Error = ProxyVerifier.RedactSecrets(e.Message, password, proxy.Username) };
        }
        finally
        {
            Checking.Remove(id);
            Changed?.Invoke();
        }
    }

    private static async Task<bool?> SafeHasIPv6(int port)
    {
        try { return await NetCheck.HasIPv6(port); }
        catch { return null; }
    }

    public async Task<IPInfo> Autodetect(ProxyConfig proxy) =>
        await Tunnel.WithEphemeral(proxy, proxy.Password, NetCheck.IpInfo);

    /// <summary>force — переустановить сторожа, даже если он уже стоит и жив (кнопка «Переустановить»).</summary>
    public async Task SetupFirewall(bool force = false)
    {
        if (FirewallBusy) return;   // двойной клик / вторая кнопка — второй UAC не нужен
        FirewallBusy = true; Changed?.Invoke();
        try
        {
            // Копии приложений всех защищённых профилей — заранее, чтобы сторож сразу поставил на них правила.
            var targets = Store.Profiles.Where(p => p.FirewallLock).ToList();
            await Task.Run(() =>
            {
                foreach (var p in targets)
                    if (AppInfo.TryLoad(p.AppPath, out var src) && src != null)
                        try { AppCopy.Ensure(p.Id, src); } catch { }
                AppCopy.EnsureProbe();
            });
            await Firewall.Install(force: force);
            Event("Защита настроена: копии приложений ходят только через прокси профиля");
        }
        catch (Exception e) { Event("Защита: " + e.Message); }
        finally { FirewallBusy = false; Changed?.Invoke(); }
    }

    public async Task RemoveFirewall()
    {
        if (FirewallBusy) return;
        FirewallBusy = true; Changed?.Invoke();
        try { await Firewall.Uninstall(); Event("Защита удалена"); }
        catch (Exception e) { Event("Защита: " + e.Message); }
        finally { FirewallBusy = false; Changed?.Invoke(); }
    }

    /// <summary>
    /// Удаление защиты с подтверждением: запущенные защищённые профили без сторожа сработали бы kill switch,
    /// поэтому сначала спрашиваем и останавливаем профили, потом удаляем сторожа.
    /// </summary>
    public async Task ConfirmAndRemoveFirewall(Window? owner = null)
    {
        if (FirewallBusy) return;
        var count = Runtime.LockedSessionCount;
        if (count > 0)
        {
            const string caption = "Удалить защиту?";
            var text = $"Сейчас запущено защищённых профилей: {count}. Перед удалением защиты Брандмауэра они будут остановлены (kill switch). Продолжить?";
            var r = owner != null
                ? MessageBox.Show(owner, text, caption, MessageBoxButton.YesNo, MessageBoxImage.Warning)
                : MessageBox.Show(text, caption, MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
            await Runtime.StopAll();
        }
        await RemoveFirewall();
    }
}

/// <summary>WPF-приложение без App.xaml: окно профилей + значок в области уведомлений.</summary>
public sealed class PersonaApp : Application
{
    private readonly bool _startHidden;
    private readonly string? _initialCommand;
    private MainWindow? _window;
    private WinForms.NotifyIcon? _tray;
    private bool _quitting;
    private bool _quitInProgress;
    private SetupDialog? _setupDialog;
    private Profile? _pendingAfterSetup;
    private readonly CancellationTokenSource _commandServerCts = new();

    // Возврат памяти, пока окно скрыто или свёрнуто (см. MemoryTrim)
    private static readonly TimeSpan TrimCooldown = TimeSpan.FromMinutes(2);
    private const long TrimGrowthBytes = 24L * 1024 * 1024;
    private DispatcherTimer? _trimTimer;        // разовый: через 3 с после скрытия, 10 с после скрытого старта
    private DispatcherTimer? _periodicTrim;     // раз в 15 мин, пока окно скрыто
    private DateTime _lastTrimUtc = DateTime.MinValue;
    private long _lastTrimCommittedBytes;

    public PersonaApp(bool startHidden, string? initialCommand)
    {
        _startHidden = startHidden;
        _initialCommand = initialCommand;
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        DispatcherUnhandledException += (_, e) =>
        {
            if (_window == null)
            {
                MessageBox.Show("Ошибка запуска Persona:\n" + e.Exception.Message, "Persona", MessageBoxButton.OK, MessageBoxImage.Error);
                e.Handled = true;
                Shutdown(1);
                return;
            }
            AppModel.Shared.Event("Ошибка: " + e.Exception.Message);
            e.Handled = true;
        };
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            // Обход для виртуальных машин/RDP с проблемным GPU-драйвером: PERSONA_SOFTWARE_RENDER=1
            if (Environment.GetEnvironmentVariable("PERSONA_SOFTWARE_RENDER") == "1")
                RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
            Theme.Apply(this);
            var model = AppModel.Shared;
            model.Bootstrap();
            var win = new MainWindow();
            _window = win;
            win.Closing += (_, args) =>
            {
                if (_quitting) return;
                if (AppSettings.Load().CloseToTray && model.Runtime.HasLocalSessions)
                {
                    args.Cancel = true;
                    win.Hide();
                    _tray?.ShowBalloonTip(3000, "Persona работает", "Профили запущены. Persona — в области уведомлений (kill switch работает).", WinForms.ToolTipIcon.Info);
                }
                else
                {
                    args.Cancel = true;
                    if (win.ConfirmDiscardOrSaveDirty()) _ = Quit(skipDirtyCheck: true);
                }
            };
            win.IsVisibleChanged += (_, _) => OnWindowVisibilityChanged();
            win.StateChanged += (_, _) => OnWindowVisibilityChanged();
            SessionEnding += (_, _) =>
            {
                _quitting = true;
                StopTrimTimers();
                try { model.Runtime.ForceStopAllSynchronous(); } catch { }
                try { if (_tray != null) { _tray.Visible = false; _tray.Dispose(); } } catch { }
            };
            SetupTray();
            model.Notify += text => _tray?.ShowBalloonTip(5000, "Persona", text, WinForms.ToolTipIcon.Warning);
            // Отложенно: мастер открывается уже после того, как вызвавший обработчик (клик, команда ярлыка) завершился.
            model.SetupRequested += pending => Dispatcher.BeginInvoke(() => ShowSetupDialog(pending));
            Microsoft.Win32.SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;
            Program.StartCommandServer((cmd, pid, path) => Dispatcher.BeginInvoke(() => _ = HandleCommandAsync(cmd, pid, path)),
                                       _commandServerCts.Token);
            SetupTrimTimers();
            if (!_startHidden) win.Show();
            else ScheduleTrim(TimeSpan.FromSeconds(10));
            if (_initialCommand != null) _ = HandleCommandAsync(_initialCommand, Environment.ProcessId, Environment.ProcessPath);
        }
        catch (Exception ex)
        {
            try { if (_tray != null) { _tray.Visible = false; _tray.Dispose(); } } catch { }
            MessageBox.Show("Не удалось запустить Persona:\n" + ex.Message, "Persona", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    /// <summary>
    /// Команда из канала: «open-browser …» от приложения профиля (ссылка входа → браузер профиля),
    /// «launch &lt;id&gt;» от ярлыка, иначе — показать окно. clientPid — PID отправителя (проверка «open-browser»).
    /// </summary>
    private async Task HandleCommandAsync(string cmd, int clientPid, string? clientPath = null)
    {
        try
        {
            if (AuthLinks.IsCommand(cmd))
            {
                var err = await AuthLinks.HandleCommandAsync(AppModel.Shared.Runtime, cmd, clientPid, AppModel.Shared.Store.Get, clientPath);
                if (err != null)
                {
                    AppModel.Shared.Event(err);
                    _tray?.ShowBalloonTip(5000, "Persona", err, WinForms.ToolTipIcon.Warning);
                }
                return;
            }
            if (cmd.StartsWith("launch ") && Guid.TryParse(cmd[7..], out var id))
            {
                AppModel.Shared.LaunchFromShortcut(id);
                return;
            }
            // «quit» — от установщика/удаления (--stop-all): остановить профили и выйти без вопросов и без окна.
            if (string.Equals(cmd, "quit", StringComparison.OrdinalIgnoreCase))
            {
                await Quit(skipDirtyCheck: true, skipStopConfirmation: true);
                return;
            }
            ShowWindow();
        }
        catch (Exception e) { AppModel.Shared.Event("Команда не выполнена: " + e.Message); }
    }

    // ================= память, пока окно скрыто =================

    private bool WindowHidden => _window == null || !_window.IsVisible || _window.WindowState == WindowState.Minimized;

    private void SetupTrimTimers()
    {
        _trimTimer = new DispatcherTimer(DispatcherPriority.ApplicationIdle);
        _trimTimer.Tick += (_, _) =>
        {
            _trimTimer?.Stop();
            if (WindowHidden && DateTime.UtcNow - _lastTrimUtc >= TrimCooldown) TrimNow();
        };
        _periodicTrim = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMinutes(15) };
        _periodicTrim.Tick += (_, _) =>
        {
            if (!WindowHidden) { _periodicTrim?.Stop(); return; }
            if (DateTime.UtcNow - _lastTrimUtc < TrimCooldown) return;
            if (GC.GetGCMemoryInfo().TotalCommittedBytes - _lastTrimCommittedBytes > TrimGrowthBytes) TrimNow();
        };
        if (WindowHidden) _periodicTrim.Start();
    }

    private void ScheduleTrim(TimeSpan delay)
    {
        if (_trimTimer == null) return;
        _trimTimer.Stop();
        _trimTimer.Interval = delay;
        _trimTimer.Start();
    }

    private void OnWindowVisibilityChanged()
    {
        if (_quitting) return;
        if (WindowHidden)
        {
            ScheduleTrim(TimeSpan.FromSeconds(3));
            if (_periodicTrim is { IsEnabled: false }) _periodicTrim.Start();
        }
        else
        {
            _trimTimer?.Stop();
            _periodicTrim?.Stop();
        }
    }

    private void TrimNow()
    {
        try { MemoryTrim.Run(); } catch { }
        _lastTrimUtc = DateTime.UtcNow;
        _lastTrimCommittedBytes = GC.GetGCMemoryInfo().TotalCommittedBytes;
    }

    private void StopTrimTimers()
    {
        _trimTimer?.Stop();
        _periodicTrim?.Stop();
        _trimTimer = null;
        _periodicTrim = null;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        StopTrimTimers();
        Microsoft.Win32.SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged;
        StopCommandServer();
        base.OnExit(e);
    }

    private void StopCommandServer()
    {
        try { _commandServerCts.Cancel(); } catch (ObjectDisposedException) { }
    }

    public void ShowWindow()
    {
        if (_window == null) return;
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    // ================= мастер защиты =================

    /// <summary>
    /// Мастер защиты (один экземпляр). Окно профилей видно — мастер поверх него; скрыто в трее — отдельным окном
    /// по центру экрана (главное окно не всплывает). «Готово» с ожидающим профилем — запуск профиля.
    /// </summary>
    private void ShowSetupDialog(Profile? pending)
    {
        if (_quitting || _quitInProgress) return;
        if (_setupDialog != null)
        {
            if (pending != null) _pendingAfterSetup = pending;
            if (_setupDialog.WindowState == WindowState.Minimized) _setupDialog.WindowState = WindowState.Normal;
            _setupDialog.Activate();
            return;
        }
        _pendingAfterSetup = null;
        var dlg = new SetupDialog(pending);
        if (_window is { IsVisible: true } w && w.WindowState != WindowState.Minimized)
        {
            dlg.Owner = w;
        }
        else
        {
            dlg.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            dlg.ShowInTaskbar = true;
        }
        _setupDialog = dlg;
        bool? result;
        try { result = dlg.ShowDialog(); }
        finally { _setupDialog = null; }
        var toStart = _pendingAfterSetup ?? pending;
        _pendingAfterSetup = null;
        if (result == true && toStart != null && !_quitting && !_quitInProgress)
            _ = AppModel.Shared.Runtime.Start(toStart);
    }

    // ================= тема Windows (режим «Как в системе») =================

    private void OnUserPreferenceChanged(object? sender, Microsoft.Win32.UserPreferenceChangedEventArgs e)
    {
        if (e.Category != Microsoft.Win32.UserPreferenceCategory.General) return;
        // Событие приходит из потока SystemEvents — работа с ресурсами только на UI-потоке.
        Dispatcher.BeginInvoke(() =>
        {
            if (_quitting || Theme.CurrentMode != ThemePreference.System) return;
            // «General» приходит на многие изменения настроек — палитру меняем, только если тема правда сменилась.
            if (Theme.ResolveDark(ThemePreference.System) == Theme.IsDark) return;
            Theme.Apply(this, ThemePreference.System);
            foreach (Window w in Windows) WindowBackdrop.Apply(w, Theme.IsDark);
            AppModel.Shared.NotifyThemeChanged();
        });
    }

    private void SetupTray()
    {
        var exe = Environment.ProcessPath;
        var menu = new WinForms.ContextMenuStrip();
        menu.Opening += (_, _) => BuildTrayMenu();
        _tray = new WinForms.NotifyIcon
        {
            Text = "Persona",
            Icon = exe != null ? System.Drawing.Icon.ExtractAssociatedIcon(exe) : System.Drawing.SystemIcons.Application,
            Visible = true,
            ContextMenuStrip = menu,
        };
        _tray.DoubleClick += (_, _) => ShowWindow();
        BuildTrayMenu();
    }

    private void BuildTrayMenu()
    {
        var menu = _tray!.ContextMenuStrip!;
        menu.Items.Clear();
        var model = AppModel.Shared;
        foreach (var s in model.Store.Summaries())
        {
            var st = model.Runtime.State(s.Id);
            var status = st.Kind switch
            {
                ProfileStateKind.Starting => " (запуск…)",
                ProfileStateKind.Stopping => " (остановка…)",
                ProfileStateKind.Failed => " (ошибка)",
                _ => "",
            };
            var item = new WinForms.ToolStripMenuItem(s.Name + status + (st.IsActive ? " — остановить" : " — запустить"))
            {
                Checked = st.Kind == ProfileStateKind.Running,
            };
            var id = s.Id;
            item.Click += (_, _) => Dispatcher.BeginInvoke(() =>
            {
                // Профиль читается только по клику — меню не клонирует профили при каждом открытии.
                if (model.Store.Get(id) is { } profile) model.Toggle(profile);
            });
            menu.Items.Add(item);
        }
        if (menu.Items.Count > 0) menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Открыть Persona", null, (_, _) => Dispatcher.BeginInvoke(ShowWindow));
        menu.Items.Add("Мастер защиты…", null, (_, _) => Dispatcher.BeginInvoke(() => model.OpenSetup(null)));
        var autoStart = new WinForms.ToolStripMenuItem("Запускать при входе в Windows") { Checked = AutoStart.IsEnabled };
        autoStart.Click += (_, _) => Dispatcher.BeginInvoke(() =>
        {
            try { AutoStart.SetEnabled(!AutoStart.IsEnabled); }
            catch (Exception ex) { model.Event("Автозапуск: " + ex.Message); }
        });
        menu.Items.Add(autoStart);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("Выход", null, (_, _) => Dispatcher.BeginInvoke(() => _ = Quit()));
    }

    /// <summary>
    /// Выход. skipStopConfirmation — без вопроса «Остановить запущенные профили?» (команда «quit» установщика):
    /// профили всё равно останавливаются, потому что без Persona kill switch не работает.
    /// </summary>
    public async Task Quit(bool skipDirtyCheck = false, bool skipStopConfirmation = false)
    {
        if (_quitting || _quitInProgress) return;
        if (!skipDirtyCheck && _window != null && !_window.ConfirmDiscardOrSaveDirty()) return;
        var model = AppModel.Shared;
        if (model.Runtime.HasLocalSessions)
        {
            if (!skipStopConfirmation)
            {
                var r = MessageBox.Show(
                    $"Запущено профилей: {model.Runtime.RunningCount}. Без Persona kill switch не работает, поэтому приложения и локальный прокси будут остановлены.",
                    "Остановить запущенные профили?", MessageBoxButton.OKCancel, MessageBoxImage.Question);
                if (r != MessageBoxResult.OK) return;
            }
            _quitInProgress = true;
            try { await model.Runtime.StopAll(); }
            catch (Exception e)
            {
                if (!skipStopConfirmation)
                {
                    _quitInProgress = false;
                    model.Event("Не удалось остановить профили: " + e.Message);
                    return;
                }
                // Установщик ждёт выхода: добиваем синхронно и выходим.
                try { model.Runtime.ForceStopAllSynchronous(); } catch { }
            }
        }
        _quitInProgress = true;
        _quitting = true;
        StopTrimTimers();
        StopCommandServer();
        if (_tray != null) { _tray.Visible = false; _tray.Dispose(); }
        Shutdown();
    }
}
