using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Shape = System.Windows.Shapes.Shape;
using ShapePath = System.Windows.Shapes.Path;

namespace Persona.UI;

public sealed class ProfileItem
{
    public Guid Id { get; init; }
    public string Name { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public Brush Dot { get; init; } = Brushes.Gray;
}

public partial class MainWindow : Window
{
    private static AppModel Model => AppModel.Shared;

    /// <summary>Поля, которые Persona сама обновляет в сохранённом профиле (регион по IP, IPv6) — для слияния с черновиком.</summary>
    private sealed record AutoFields(string Timezone, string Locale, string? Place, string? Country, string? DetectedKey, bool? Ipv6, string ProxyKey)
    {
        public static AutoFields Of(Profile p) =>
            new(p.Timezone, p.Locale, p.DetectedPlace, p.DetectedCountry, p.DetectedProxyKey, p.Ipv6Detected, p.ProxyKey);
    }

    private static readonly Geometry AlertIcon = Geo("M10.29,3.86 L1.82,18 A2,2 0 0 0 3.53,21 L20.47,21 A2,2 0 0 0 22.18,18 L13.71,3.86 A2,2 0 0 0 10.29,3.86 Z M12,9 L12,13 M12,17 L12.01,17");
    private static readonly Geometry CheckIcon = Geo("M20,6 L9,17 L4,12");
    private static readonly Geometry CrossIcon = Geo("M18,6 L6,18 M6,6 L18,18");

    private Profile? _draft;
    private AutoFields? _savedAuto;          // поля автообновления сохранённого профиля на момент выбора/сохранения
    private Guid _savedId;
    private long _savedVersion = -1;         // Model.Store.Version, для которого посчитан _savedKey
    private string? _savedKey;               // ContentKey сохранённого профиля
    private string? _draftKey;               // ContentKey черновика (null — пересчитать)
    private string? _dismissedError;
    private string? _dismissedStoreError;
    private bool _suppressSelection;
    private string _leaksKey = "";
    private string? _listSig;
    private DateTime _lastFirewallCheck = DateTime.MinValue;
    private bool _lastBusy;
    private bool _guardOk;
    private bool _pendingRefresh;
    private bool _syncingPassword;
    private bool _detecting;
    private int _modeIndex = -1;
    private string? _iconPath;
    private bool? _badgeMissing;
    private (Guid Id, IPCheckResult? Result, bool Checking, Firewall.ProbeResult? Probe, string? Key, bool Verifying, bool Stale, long Minute)? _ipMemo;
    private readonly Dictionary<(DependencyObject, DependencyProperty), string> _resRefs = new();
    private readonly Button[] _detectButtons;
    private readonly DispatcherTimer _timer;
    private readonly DispatcherTimer _debounce;
    private bool _closed;
    private bool _regeneratingMachine;
    private bool _deletingProfile;

    // ---- живая проверка прокси ----
    private static readonly TimeSpan ProxyVerifyDelay = TimeSpan.FromMilliseconds(600);
    /// <summary>Сколько успешная проверка годится для повторного использования (у ротируемых прокси IP меняется).</summary>
    private static readonly TimeSpan VerifyCacheTtl = TimeSpan.FromMinutes(2);
    /// <summary>Проверка прокси черновика: ждёт паузы в правке или идёт. Отменяется при смене профиля и закрытии окна.</summary>
    private CancellationTokenSource? _proxyVerifyCts;
    private string? _proxyVerifyKey;          // ProxyCheckRecord.Key прокси, который проверяется
    private Guid _proxyVerifyId;
    private bool _proxyVerifyUserInitiated;
    /// <summary>Проверка строки в поле «socks5://…» до «Применить».</summary>
    private CancellationTokenSource? _stringVerifyCts;
    private string? _stringVerifyKey;
    /// <summary>Успешные проверки по CacheKey (параметры + явный ли тип) — «Применить» берёт готовый результат.</summary>
    private readonly Dictionary<string, ProxyVerification> _verifyCache = new();
    /// <summary>Ключ прокси черновика при последнем обновлении: изменился — значит, пользователь правил прокси.</summary>
    private Guid _observedProxyId;
    private string? _observedProxyKey;
    private string? _previewSig;
    private object? _previewRecord;
    /// <summary>Профили, сохранённые во время работы с изменениями, которым нужен перезапуск.</summary>
    private readonly HashSet<Guid> _restartPending = new();

    public MainWindow()
    {
        InitializeComponent();
        ProxyTypeBox.ItemsSource = Enum.GetValues<ProxyType>();
        TzModeBox.ItemsSource = Enum.GetValues<TimeZoneMode>();
        Ipv6Box.ItemsSource = Enum.GetValues<IPv6Mode>();
        ProxyGuardBox.ItemsSource = Enum.GetValues<ProxyGuardMode>();
        WebrtcBox.ItemsSource = Enum.GetValues<WebRtcPolicy>();
        UaModeBox.ItemsSource = Enum.GetValues<UAMode>();
        UaPlatformBox.ItemsSource = Enum.GetValues<UAPlatform>();
        var zones = CountryMap.AllTimeZones();
        TimezoneBox.ItemsSource = zones;
        MinTimezoneBox.ItemsSource = zones;
        var locales = CountryMap.CommonLocales;
        LocaleBox.ItemsSource = locales;
        MinLocaleBox.ItemsSource = locales;
        _detectButtons = new[] { MinDetectButton, DetectButton };
        var v = typeof(MainWindow).Assembly.GetName().Version;
        VersionText.Text = v != null ? $"Persona {v.Major}.{v.Minor}.{v.Build}" : "Persona";

        // Обновление по таймеру — раз в 2 с и только пока окно видно; правки черновика — через короткий debounce.
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += (_, _) => RefreshDraftDependent(draftChanged: false);
        _debounce = new DispatcherTimer(DispatcherPriority.Normal) { Interval = TimeSpan.FromMilliseconds(150) };
        _debounce.Tick += (_, _) => { _debounce.Stop(); RefreshDraftDependent(draftChanged: true); };

        Detail.AddHandler(TextBoxBase.TextChangedEvent, new TextChangedEventHandler((_, _) => ArmDebounce()));
        Detail.AddHandler(Selector.SelectionChangedEvent, new SelectionChangedEventHandler((_, _) => ArmDebounce()));
        Detail.AddHandler(ToggleButton.CheckedEvent, new RoutedEventHandler((_, _) => ArmDebounce()));
        Detail.AddHandler(ToggleButton.UncheckedEvent, new RoutedEventHandler((_, _) => ArmDebounce()));
        Detail.AddHandler(PasswordBox.PasswordChangedEvent, new RoutedEventHandler((_, _) => ArmDebounce()));

        Model.Changed += RefreshAll;
        Model.ThemeChanged += OnThemeChanged;
        Tabs.SelectionChanged += (_, e) =>
        {
            if (e.Source != Tabs) return;
            RefreshLeaks(force: true);
            RefreshLiveHealth();
        };
        IsVisibleChanged += (_, _) => UpdateTimerState();
        StateChanged += (_, _) => UpdateTimerState();
        Closed += (_, _) =>
        {
            _closed = true;
            _timer.Stop();
            _debounce.Stop();
            CancelProxyVerify();
            CancelStringVerify();
            Model.Changed -= RefreshAll;
            Model.ThemeChanged -= OnThemeChanged;
        };
        WindowBackdrop.Apply(this, Theme.IsDark);
        UpdateThemeIcon();

        RefreshList();
        var first = Model.Store.Summaries().FirstOrDefault();
        if (first != null) Select(first.Id);
        RefreshAll();
    }

    // ================= видимость и таймеры =================

    private bool ActiveView => IsVisible && WindowState != WindowState.Minimized;

    private void UpdateTimerState()
    {
        if (!ActiveView)
        {
            if (_debounce.IsEnabled) _pendingRefresh = true;
            _timer.Stop();
            _debounce.Stop();
            return;
        }
        if (!_timer.IsEnabled) _timer.Start();
        if (_pendingRefresh) RefreshAll();
    }

    private void ArmDebounce()
    {
        _draftKey = null;
        if (!ActiveView) { _pendingRefresh = true; return; }
        _debounce.Stop();
        _debounce.Start();
    }

    // ================= список =================

    private string DotKey(Guid id)
    {
        var st = Model.Runtime.State(id);
        return st.Kind switch
        {
            ProfileStateKind.Running => Model.Runtime.Health(id)?.Kind switch
            {
                ProxyHealthKind.Dead or ProxyHealthKind.CountryChanged => "DangerBrush",
                ProxyHealthKind.Degraded => "Warn",
                _ => "Ok",
            },
            ProfileStateKind.Starting or ProfileStateKind.Stopping => "Warn",
            ProfileStateKind.Failed => "DangerBrush",
            _ => "Idle",
        };
    }

    /// <summary>
    /// «Германия · UTC+01:00 · Максимальный». Без текущего времени: подпись входит в сигнатуру списка, и время
    /// пересобирало бы список каждую минуту.
    /// </summary>
    private static string Subtitle(ProfileSummary s)
    {
        if (string.IsNullOrWhiteSpace(s.Host)) return "Прокси не задан";
        var mode = s.IsolationMode.Title();
        if (RegionText.Place(s.ResolvedCountry, null) is not { } place) return $"{s.Host}:{s.Port} · {mode}";
        return RegionText.UtcOffset(s.Timezone) is { } offset ? $"{place} · {offset} · {mode}" : $"{place} · {mode}";
    }

    private static string ProfilesWord(int n)
    {
        var m100 = n % 100;
        var m10 = n % 10;
        if (m100 is >= 11 and <= 14) return $"{n} профилей";
        return m10 switch { 1 => $"{n} профиль", 2 or 3 or 4 => $"{n} профиля", _ => $"{n} профилей" };
    }

    private void RefreshList()
    {
        var sums = Model.Store.Summaries();
        var rows = new List<(ProfileSummary S, string Dot, string Sub)>(sums.Count);
        var sb = new StringBuilder(Theme.IsDark ? "D" : "L");
        foreach (var s in sums)
        {
            var dot = DotKey(s.Id);
            var sub = Subtitle(s);
            rows.Add((s, dot, sub));
            sb.Append('\u001e').Append(s.Id).Append('\u001f').Append(s.Name).Append('\u001f').Append(sub).Append('\u001f').Append(dot);
        }
        var sig = sb.ToString();
        if (sig != _listSig)
        {
            _listSig = sig;
            var items = rows.Select(r => new ProfileItem
            {
                Id = r.S.Id, Name = r.S.Name, Subtitle = r.Sub, Dot = (Brush)FindResource(r.Dot),
            }).ToList();
            _suppressSelection = true;
            try { ProfileList.ItemsSource = items; }
            finally { _suppressSelection = false; }
        }
        SyncListSelection();
        ProfileCountText.Text = ProfilesWord(sums.Count);
        EmptyState.Visibility = sums.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (sums.Count == 0)
        {
            Detail.Visibility = Visibility.Collapsed;
            _draft = null;
            CancelProxyVerify();
        }
    }

    private void SyncListSelection()
    {
        var want = _draft?.Id;
        if ((ProfileList.SelectedItem as ProfileItem)?.Id == want) return;
        _suppressSelection = true;
        try
        {
            ProfileList.SelectedItem = (ProfileList.ItemsSource as IEnumerable<ProfileItem>)?.FirstOrDefault(i => i.Id == want);
        }
        finally { _suppressSelection = false; }
    }

    private void ProfileList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection || ProfileList.SelectedItem is not ProfileItem item || item.Id == _draft?.Id) return;
        if (IsDirty)
        {
            var r = MessageBox.Show($"Сохранить изменения в профиле «{_draft!.Name}»?", "Persona",
                MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
            if (r == MessageBoxResult.Cancel || (r == MessageBoxResult.Yes && !Save()))
            {
                SyncListSelection();
                return;
            }
        }
        Select(item.Id);
    }

    private void Select(Guid id)
    {
        var p = Model.Store.Get(id);
        if (p == null) return;
        // Проверка прокси прежнего профиля больше не нужна; первая сверка ключа у нового — не правка пользователя.
        CancelProxyVerify();
        _observedProxyKey = null;
        _previewSig = null;
        _draft = p;
        _savedAuto = AutoFields.Of(p);
        _savedId = p.Id;
        _savedVersion = Model.Store.Version;
        _savedKey = Model.Store.ContentKey(p.Id);
        _dismissedError = null;
        _iconPath = null;
        _badgeMissing = null;
        ProxyString.Text = "";
        Rebind();
        Detail.Visibility = Visibility.Visible;
        RefreshList();
        RefreshAll();
    }

    private void Rebind()
    {
        Detail.DataContext = null;
        Detail.DataContext = _draft;
        _draftKey = null;
        _leaksKey = "";
        _ipMemo = null;
        SyncPasswordFromDraft();
        UpdateModeUi(animate: false);
        RefreshDraftDependent(draftChanged: true);
    }

    // ================= «не сохранено» без клонирования =================

    /// <summary>Подтянуть ключ сохранённого профиля, если хранилище изменилось (и слить автообновления в черновик).</summary>
    private void SyncSavedState()
    {
        if (_draft == null) return;
        var ver = Model.Store.Version;
        if (_savedId == _draft.Id && _savedVersion == ver) return;
        var sameProfile = _savedId == _draft.Id;
        var oldKey = _savedKey;
        _savedId = _draft.Id;
        _savedVersion = ver;
        var key = Model.Store.ContentKey(_draft.Id);
        if (key == null)
        {
            // профиль удалён (например, из другой копии Persona или CLI)
            _draft = null;
            _savedKey = null;
            _draftKey = null;
            CancelProxyVerify();
            Detail.Visibility = Visibility.Collapsed;
            return;
        }
        _savedKey = key;
        if (sameProfile && key != oldKey) MergeSaved(oldKey);
    }

    /// <summary>
    /// Persona сама меняет сохранённый профиль при запуске (регион по IP, проверка IPv6) — подтягиваем это в черновик,
    /// не сбивая поля, которые пользователь сейчас правит.
    /// </summary>
    private void MergeSaved(string? oldSavedKey)
    {
        if (_draft == null || Model.Store.Get(_draft.Id) is not { } saved) return;
        var prev = _savedAuto;
        if (prev == null) { _savedAuto = AutoFields.Of(saved); return; }
        if (_draft.ContentKey() == oldSavedKey)
        {
            // Прокси мог смениться извне (CLI, другая копия) — это не правка в окне: сверяем ключ заново.
            if (ProxyCheckRecord.Key(saved.Proxy) != ProxyCheckRecord.Key(_draft.Proxy))
            {
                CancelProxyVerify();
                _observedProxyKey = null;
            }
            _draft = saved;
            _savedAuto = AutoFields.Of(saved);
            Rebind();
            return;
        }
        bool boundChanged = false;
        if (_draft.Timezone == prev.Timezone && _draft.Timezone != saved.Timezone) { _draft.Timezone = saved.Timezone; boundChanged = true; }
        if (_draft.Locale == prev.Locale && _draft.Locale != saved.Locale) { _draft.Locale = saved.Locale; boundChanged = true; }
        if (_draft.DetectedPlace == prev.Place) _draft.DetectedPlace = saved.DetectedPlace;
        if (_draft.DetectedCountry == prev.Country) _draft.DetectedCountry = saved.DetectedCountry;
        if (_draft.DetectedProxyKey == prev.DetectedKey) _draft.DetectedProxyKey = saved.DetectedProxyKey;
        if (_draft.Ipv6Detected == prev.Ipv6) _draft.Ipv6Detected = saved.Ipv6Detected;
        _savedAuto = AutoFields.Of(saved);
        _draftKey = null;
        if (boundChanged) Rebind();
    }

    private string DraftKey => _draftKey ??= _draft?.ContentKey() ?? "";

    private bool IsDirty
    {
        get
        {
            if (_draft == null) return false;
            SyncSavedState();
            if (_draft == null) return false;
            return DraftKey != _savedKey;
        }
    }

    // ================= обновление =================

    private void RefreshAll()
    {
        if (!ActiveView) { _pendingRefresh = true; return; }
        _pendingRefresh = false;
        SyncSavedState();
        RefreshList();
        RefreshFirewall(force: Model.FirewallBusy != _lastBusy);
        var storeErr = Model.Store.LastError;
        var showStoreErr = storeErr != null && storeErr != _dismissedStoreError;
        StoreErrorBanner.Visibility = showStoreErr ? Visibility.Visible : Visibility.Collapsed;
        if (showStoreErr && StoreErrorText.Text != storeErr) StoreErrorText.Text = storeErr;
        var status = Model.LastEvent ?? storeErr ?? "Готово";
        if (StatusText.Text != status) StatusText.Text = status;
        RefreshDraftDependent(draftChanged: false);
    }

    private void RefreshFirewall(bool force = false)
    {
        if (!force && DateTime.UtcNow - _lastFirewallCheck < TimeSpan.FromSeconds(5)) return;
        _lastFirewallCheck = DateTime.UtcNow;
        var busy = Model.FirewallBusy;
        _lastBusy = busy;
        var st = Firewall.Status();
        _guardOk = st.Installed && st.Alive && st.Version >= Firewall.GuardVersion;
        string state, desc, dot;
        if (_guardOk)
        {
            state = "Активно";
            desc = "Брандмауэр Windows активен: копии профилей выходят в сеть только через прокси профиля.";
            dot = "Ok";
        }
        else if (st.Installed && st.Alive)
        {
            state = "Устарела";
            desc = "Сторож старой версии после обновления Persona — нажмите «Настроить защиту».";
            dot = "Warn";
        }
        else if (st.Installed)
        {
            state = "Не отвечает";
            desc = "Сторож установлен, но не отвечает. Нажмите «Настроить защиту».";
            dot = "DangerBrush";
        }
        else
        {
            state = "Не настроена";
            desc = "Нужна один раз для режима «Максимальный»: Windows спросит разрешение администратора.";
            dot = "Idle";
        }
        if (busy) { state = "Настройка…"; dot = "Warn"; }
        GuardStateText.Text = state;
        GuardCard.ToolTip = desc;
        FirewallStatus.Text = desc;
        FirewallStatus.Visibility = _guardOk ? Visibility.Collapsed : Visibility.Visible;
        Res(GuardDot, Shape.FillProperty, dot);
        FirewallSetup.Visibility = _guardOk ? Visibility.Collapsed : Visibility.Visible;
        GuardMoreButton.Visibility = _guardOk || st.Installed ? Visibility.Visible : Visibility.Collapsed;
        GuardReinstallItem.Visibility = st.Installed ? Visibility.Visible : Visibility.Collapsed;
        GuardRemoveItem.Visibility = st.Installed ? Visibility.Visible : Visibility.Collapsed;
        FirewallSetup.IsEnabled = GuardMoreButton.IsEnabled = !busy;
    }

    private void RefreshDraftDependent(bool draftChanged)
    {
        if (draftChanged) _draftKey = null;
        RefreshFirewall();
        if (_draft == null) return;
        var dirty = IsDirty;
        if (_draft == null) return;
        var d = _draft;
        DirtyText.Visibility = dirty ? Visibility.Visible : Visibility.Collapsed;
        SaveButton.IsEnabled = dirty;

        // ---- состояние ----
        var state = Model.Runtime.State(d.Id);
        var health = Model.Runtime.Health(d.Id);
        Res(StateDot, Shape.FillProperty, DotKey(d.Id));
        var healthSuffix = (state.Kind == ProfileStateKind.Running && health != null) ? health.Kind switch
        {
            ProxyHealthKind.Ok => $" · {(health.Country ?? "?")} · {health.LatencyMs} мс",
            ProxyHealthKind.Degraded => $" · сбой прокси ({health.Failures}/3)",
            ProxyHealthKind.Dead => " · прокси недоступен",
            ProxyHealthKind.CountryChanged => $" · страна сменилась ({health.Expected}→{health.Actual})",
            _ => " · проверка прокси…",
        } : "";
        StateText.Text = state.Kind switch
        {
            ProfileStateKind.Running => (Model.Runtime.ActivePort(d.Id) is { } port ? $"Запущен · 127.0.0.1:{port}" : "Запущен") + healthSuffix,
            ProfileStateKind.Starting => state.Message ?? "Запуск…",
            ProfileStateKind.Stopping => "Остановка…",
            ProfileStateKind.Failed => "Не удалось запустить",
            _ => "Остановлен",
        };
        // Блокировка прямых соединений без сторожа: запуск сначала откроет мастер защиты (RequestStart).
        // _guardOk — тот же признак, что Model.GuardOk (Firewall.IsConfigured), но без чтения файлов на каждую правку.
        var needsGuard = d.FirewallLock && !_guardOk && !state.IsActive;
        PreLaunchLockBanner.Visibility = needsGuard ? Visibility.Visible : Visibility.Collapsed;
        RunButton.Content = state.IsActive
            ? (state.Kind == ProfileStateKind.Starting ? "Отменить" : "Остановить")
            : needsGuard ? "Настроить…" : "Запустить";
        RunButton.ToolTip = needsGuard ? "Сначала мастер защиты — после «Готово» профиль запустится" : null;
        RunButton.IsEnabled = state.Kind != ProfileStateKind.Stopping;
        if (!state.IsActive) _restartPending.Remove(d.Id);

        var err = state.Kind == ProfileStateKind.Failed && state.Message != _dismissedError ? state.Message : null;
        ErrorBanner.Visibility = err != null ? Visibility.Visible : Visibility.Collapsed;
        if (err != null && ErrorText.Text != err) ErrorText.Text = err;

        // ---- приложение ----
        var app = CachedApp(d.AppPath);
        RefreshAppBadge(d, app);
        var engine = app?.Engine ?? Engine.Claude;

        // ---- прокси и регион ----
        var detected = d.AutoFromProxy
            ? $"Последнее определение: {d.DetectedPlace ?? "ещё не определено"} · {d.Timezone} · {d.Locale}"
            : "Задайте вручную или нажмите «Определить сейчас».";
        DetectedText.Text = detected;
        MinDetectedText.Text = detected;
        MinManualRegion.Visibility = d.AutoFromProxy ? Visibility.Collapsed : Visibility.Visible;
        foreach (var b in _detectButtons) b.IsEnabled = d.Proxy.IsComplete && !_detecting;
        RegionChipText.Text = $"{d.Timezone} · {d.Locale} · {(d.AutoFromProxy ? "авто" : "вручную")}";
        ProxyTargetChip.Text = d.Proxy.IsComplete ? $"{d.Proxy.Type.Title()} · {d.Proxy.Host}:{d.Proxy.Port}" : "Прокси не задан";
        ObserveProxyEdits(d);
        if (!ReferenceEquals(d, _draft)) return;
        RefreshProxyPreview(d);

        // ---- режим ----
        UpdateModeUi(animate: true);
        MaxGuardHint.Visibility = d.IsolationMode == IsolationPreset.Maximum && d.FirewallLock && !_guardOk
            ? Visibility.Visible : Visibility.Collapsed;

        Ipv6Hint.Text = d.Ipv6Mode switch
        {
            IPv6Mode.Auto => "При каждом запуске Persona проверяет, выходит ли прокси в IPv6. Если нет — IPv6 отключается: сайты открываются только по IPv4." +
                             (d.Ipv6Detected is { } h ? (h ? " Последняя проверка: IPv6 у прокси есть." : " Последняя проверка: IPv6 у прокси нет — отключён.") : ""),
            IPv6Mode.Block => "Прокси всегда выходит по IPv4: имена резолвятся только в IPv4 (через тот же прокси, DNS не утекает), IPv6-адреса отклоняются.",
            _ => "Прокси сам выбирает IPv4 или IPv6. Если у него есть IPv6, сайты могут увидеть его IPv6-адрес.",
        };
        WebrtcHint.Text = engine == Engine.ChromeBrowser
            ? ""
            : "Флаги WebRTC действуют только в браузерах на Chromium. В Claude и Electron-приложениях WebRTC/UDP закрывает Брандмауэр (kill switch).";
        WebrtcHint.Visibility = WebrtcHint.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        ClaudeOnlyHint.Visibility = engine == Engine.Claude ? Visibility.Collapsed : Visibility.Visible;
        CodexOnlyHint.Visibility = engine == Engine.Codex ? Visibility.Collapsed : Visibility.Visible;
        DeviceHint.Text = $"Пусто — «{d.EffectiveDeviceName}» (стабильное для профиля). Подменяется имя устройства, COMPUTERNAME/USERDOMAIN и параметры system.json.";
        SystemSpoofPanel.Visibility = d.SpoofSystemIdentity ? Visibility.Visible : Visibility.Collapsed;
        if (d.IsolationMode != IsolationPreset.Minimal && (d.SpoofSystemIdentity || d.IsolationMode == IsolationPreset.Maximum))
        {
            var summary = CachedSystemProfile(d).Summary;
            MachineSummaryText.Text = summary;
            MaxMachineText.Text = summary;
        }
        ProxyGuardBox.IsEnabled = d.MonitorProxy;

        UaCustom.Visibility = d.UserAgent.Mode == UAMode.Custom ? Visibility.Visible : Visibility.Collapsed;
        UaPreset.Visibility = d.UserAgent.Mode == UAMode.Preset ? Visibility.Visible : Visibility.Collapsed;
        UaHint.Text = engine != Engine.ChromeBrowser && d.UserAgent.Mode != UAMode.AppDefault
            ? "Claude и Electron-приложения игнорируют --user-agent: настройка действует только для браузеров на Chromium."
            : "";
        UaHint.Visibility = UaHint.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;

        if (Tabs.SelectedIndex == 1)
        {
            RefreshLeaks();
            RefreshLiveHealth();
        }
        RefreshIpResult();
    }

    /// <summary>Значок, название и версия зафиксированного приложения в шапке профиля.</summary>
    private void RefreshAppBadge(Profile d, AppInfo? app)
    {
        var iconSource = app?.Executable ?? d.AppPath;
        if (_iconPath != iconSource)
        {
            _iconPath = iconSource;
            var img = AppIconHelper.Get(iconSource);
            AppIconImage.Source = img;
            AppIconImage.Visibility = img != null ? Visibility.Visible : Visibility.Collapsed;
            AppIconFallback.Visibility = img == null ? Visibility.Visible : Visibility.Collapsed;
        }
        var missing = app == null;
        if (app != null)
        {
            AppBadgeText.Text = $"{app.DisplayName} {app.Version}".Trim();
            AppBadge.ToolTip = string.Equals(d.AppPath, app.Executable, StringComparison.OrdinalIgnoreCase)
                ? d.AppPath
                : d.AppPath + "\n" + app.Executable;
        }
        else
        {
            AppBadgeText.Text = string.IsNullOrWhiteSpace(d.AppPath) ? "Приложение не выбрано" : "Приложение не найдено";
            AppBadge.ToolTip = "Приложение не найдено — укажите путь через «…»";
        }
        if (_badgeMissing != missing)
        {
            _badgeMissing = missing;
            Res(AppBadge, Border.BorderBrushProperty, missing ? "DangerBorder" : "Stroke");
            Res(AppBadge, Border.BackgroundProperty, missing ? "DangerBg" : "BadgeBg");
            Res(AppBadgeText, TextBlock.ForegroundProperty, missing ? "DangerBrush" : "Fg");
        }
        AppLockIcon.Visibility = d.AppLocked ? Visibility.Visible : Visibility.Collapsed;
    }

    private (string Path, DateTime At, AppInfo? Info) _appCache = ("", DateTime.MinValue, null);
    private (Guid Id, string Device, DateTime At, SystemProfile? Profile) _sysCache = (Guid.Empty, "", DateTime.MinValue, null);

    /// <summary>AppInfo с кэшем на 15 с (FileVersionInfo читается с диска).</summary>
    private AppInfo? CachedApp(string path)
    {
        if (_appCache.Path == path && DateTime.UtcNow - _appCache.At < TimeSpan.FromSeconds(15)) return _appCache.Info;
        var info = AppInfo.TryLoad(path);
        _appCache = (path, DateTime.UtcNow, info);
        return info;
    }

    private SystemProfile CachedSystemProfile(Profile d)
    {
        if (_sysCache.Id == d.Id && _sysCache.Device == d.EffectiveDeviceName && _sysCache.Profile != null
            && DateTime.UtcNow - _sysCache.At < TimeSpan.FromSeconds(30))
            return _sysCache.Profile;
        // Только чтение без записи черновиков на диск (system.json сохраняется при запуске).
        var sp = SystemProfile.Load(d.Id) ?? SystemProfile.Generate(d.EffectiveDeviceName, d.Id);
        sp.ComputerName = d.EffectiveDeviceName;
        _sysCache = (d.Id, d.EffectiveDeviceName, DateTime.UtcNow, sp);
        return sp;
    }

    // ================= режим защиты (капсула) =================

    private void UpdateModeUi(bool animate)
    {
        var mode = _draft?.IsolationMode ?? IsolationPreset.Maximum;
        var idx = mode switch { IsolationPreset.Minimal => 0, IsolationPreset.Maximum => 1, _ => 2 };
        MinimalPanel.Visibility = idx == 0 ? Visibility.Visible : Visibility.Collapsed;
        MaximumPanel.Visibility = idx == 1 ? Visibility.Visible : Visibility.Collapsed;
        CustomPanel.Visibility = idx == 2 ? Visibility.Visible : Visibility.Collapsed;
        ModeTagText.Text = mode.Title();
        Res(ModeMinimalTitle, TextBlock.ForegroundProperty, idx == 0 ? "Fg" : "Muted");
        Res(ModeMaximumTitle, TextBlock.ForegroundProperty, idx == 1 ? "Fg" : "Muted");
        Res(ModeCustomTitle, TextBlock.ForegroundProperty, idx == 2 ? "Fg" : "Muted");
        if (idx == _modeIndex) return;
        var first = _modeIndex < 0;
        _modeIndex = idx;
        MoveThumb(animate && !first);
    }

    private void MoveThumb(bool animate)
    {
        var w = ModeGrid.ActualWidth / 3;
        var x = Math.Max(0, _modeIndex) * w;
        if (!animate || w <= 0)
        {
            ModeThumbTransform.BeginAnimation(TranslateTransform.XProperty, null);
            ModeThumbTransform.X = x;
            return;
        }
        var anim = new DoubleAnimation(x, TimeSpan.FromMilliseconds(180))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
        };
        ModeThumbTransform.BeginAnimation(TranslateTransform.XProperty, anim);
    }

    private void ModeGrid_SizeChanged(object sender, SizeChangedEventArgs e) => MoveThumb(animate: false);

    private void Mode_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null || sender is not Button { Tag: string tag } || !Enum.TryParse<IsolationPreset>(tag, out var mode)) return;
        if (_draft.IsolationMode == mode) return;
        if (mode == IsolationPreset.Custom) _draft.IsolationMode = IsolationPreset.Custom;   // флаги остаются как были
        else _draft.ApplyPreset(mode);
        _draftKey = null;
        UpdateModeUi(animate: true);
        Rebind();   // чекбоксы и списки показывают новые значения (Profile без INotifyPropertyChanged)
    }

    // ================= прокси: строка, ручные поля, пароль =================

    /// <summary>
    /// Прокси из строки так, как его применит «Применить»: без схемы тип остаётся прежним типом профиля
    /// (он же — первый кандидат автоопределения).
    /// </summary>
    private ProxyConfig StringConfig(ParsedProxy p) => new()
    {
        Type = p.Type ?? _draft?.Proxy.Type ?? ProxyType.Socks5,
        Host = p.Host,
        Port = p.Port,
        Username = p.Username,
        Password = p.Password,
    };

    private void ProxyString_TextChanged(object sender, TextChangedEventArgs e)
    {
        var t = ProxyString.Text.Trim();
        if (t.Length == 0)
        {
            CancelStringVerify();
            ProxyParseHint.Visibility = Visibility.Collapsed;
            return;
        }
        ProxyParseHint.Visibility = Visibility.Visible;
        var p = ProxyStringParser.Parse(t);
        if (p == null)
        {
            CancelStringVerify();
            ProxyParseHint.Text = "Строку не удалось разобрать: socks5://логин:пароль@хост:порт или хост:порт:логин:пароль.";
            Res(ProxyParseHint, TextBlock.ForegroundProperty, "DangerBrush");
            return;
        }
        var cfg = StringConfig(p);
        var schemeExplicit = p.Type != null;
        var key = CacheKey(cfg, schemeExplicit);
        var summary = $"{(schemeExplicit ? cfg.Type.Title() : "SOCKS5 / HTTP")} · {p.Host}:{p.Port}" +
                      (p.Username.Length > 0 ? $" · логин {p.Username}" : "");
        // правка не изменила параметры (пробел и т. п.) — идущая проверка строки остаётся
        if (_stringVerifyCts != null && _stringVerifyKey == key) return;
        CancelStringVerify();
        if (TryCachedVerification(key, out var cached))
        {
            ShowStringVerified(summary, cached, schemeExplicit);
            return;
        }
        ProxyParseHint.Text = summary + " · проверяю прокси…";
        Res(ProxyParseHint, TextBlock.ForegroundProperty, "Muted");
        StartStringVerify(cfg, schemeExplicit, key, summary);
    }

    private void ShowStringVerified(string summary, ProxyVerification v, bool schemeExplicit)
    {
        var place = RegionText.Place(v.Info.Country, v.Info.City);
        ProxyParseHint.Text = $"{summary} · работает: {v.Type.Title()}{(schemeExplicit ? "" : " (автоопределён)")}, {v.HandshakeMs} мс" +
                              (place != null ? $", {place}" : "") + " — нажмите «Применить».";
        Res(ProxyParseHint, TextBlock.ForegroundProperty, "Ok");
    }

    private async void StartStringVerify(ProxyConfig cfg, bool schemeExplicit, string key, string summary)
    {
        CancelStringVerify();
        if (_closed) return;
        var cts = new CancellationTokenSource();
        _stringVerifyCts = cts;
        _stringVerifyKey = key;
        try
        {
            await Task.Delay(ProxyVerifyDelay, cts.Token);
            var (ok, error) = await ProxyVerifier.VerifyAsync(cfg, cfg.Password, schemeExplicit, cts.Token);
            if (cts.IsCancellationRequested || _closed || !ReferenceEquals(_stringVerifyCts, cts)) return;
            if (ok != null)
            {
                RememberVerification(key, ok);
                ShowStringVerified(summary, ok, schemeExplicit);
            }
            else
            {
                var hint = error?.Hint is { Length: > 0 } h ? " " + h : "";
                ProxyParseHint.Text = $"{summary} · {error?.Message ?? "проверка не удалась"}.{hint} Применить можно и так.";
                Res(ProxyParseHint, TextBlock.ForegroundProperty, "DangerBrush");
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!cts.IsCancellationRequested && !_closed && ReferenceEquals(_stringVerifyCts, cts))
            {
                ProxyParseHint.Text = $"{summary} · проверка не удалась: {ProxyVerifier.RedactSecrets(ex.Message, cfg.Password, cfg.Username)}";
                Res(ProxyParseHint, TextBlock.ForegroundProperty, "DangerBrush");
            }
        }
        finally
        {
            if (ReferenceEquals(_stringVerifyCts, cts))
            {
                _stringVerifyCts = null;
                _stringVerifyKey = null;
            }
            cts.Dispose();
        }
    }

    private void CancelStringVerify()
    {
        var cts = _stringVerifyCts;
        _stringVerifyCts = null;
        _stringVerifyKey = null;
        if (cts == null) return;
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
        // Dispose — в finally StartStringVerify, который владеет источником.
    }

    private void Parse_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        var parsed = ProxyStringParser.Parse(ProxyString.Text);
        if (parsed == null) { Model.Event("Строку прокси не удалось разобрать"); return; }
        var schemeExplicit = parsed.Type != null;
        // Ключ — до применения: без схемы первым кандидатом был прежний тип профиля.
        TryCachedVerification(CacheKey(StringConfig(parsed), schemeExplicit), out var cached);
        if (parsed.Type is { } t) _draft.Proxy.Type = t;
        _draft.Proxy.Host = parsed.Host;
        _draft.Proxy.Port = parsed.Port;
        _draft.Proxy.Username = parsed.Username;
        _draft.Proxy.Password = parsed.Password;
        _draft.DetectedCountry = null;
        _draft.DetectedPlace = null;
        _draft.DetectedProxyKey = null;
        _draft.Ipv6Detected = null;
        ProxyString.Text = "";
        // новый прокси уже учтён: проверку запускаем сами, с явностью типа из строки
        _observedProxyId = _draft.Id;
        _observedProxyKey = _draft.Proxy.IsComplete ? ProxyCheckRecord.Key(_draft.Proxy) : "";
        Rebind();
        Model.Event($"Прокси: {_draft.Proxy.Type.Title()} {parsed.Host}:{parsed.Port}" + (parsed.Username.Length > 0 ? " с логином" : "") + ". Не забудьте «Сохранить».");
        if (cached != null)
        {
            CancelProxyVerify();
            ApplyVerificationToDraft(_draft, cached, schemeExplicit, userInitiated: true);
            RefreshDraftDependent(draftChanged: true);
        }
        else
        {
            VerifyProxyNow(schemeExplicit);
        }
    }

    private void ManualToggle_Changed(object sender, RoutedEventArgs e)
    {
        var open = ManualToggle.IsChecked == true;
        ManualProxyPanel.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        ManualChevronRotate.Angle = open ? 180 : 0;
    }

    /// <summary>Пароль из черновика → оба поля (без записи обратно в черновик).</summary>
    private void SyncPasswordFromDraft()
    {
        _syncingPassword = true;
        try
        {
            var pwd = _draft?.Proxy.Password ?? "";
            if (ProxyPasswordBox.Password != pwd) ProxyPasswordBox.Password = pwd;
            if (ProxyPasswordPlainBox.Text != pwd) ProxyPasswordPlainBox.Text = pwd;
        }
        finally { _syncingPassword = false; }
    }

    private void ProxyPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_syncingPassword || _draft == null) return;
        _draft.Proxy.Password = ProxyPasswordBox.Password;
        _syncingPassword = true;
        try { ProxyPasswordPlainBox.Text = ProxyPasswordBox.Password; }
        finally { _syncingPassword = false; }
        _draftKey = null;
    }

    private void ProxyPasswordPlainBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncingPassword || _draft == null) return;
        _draft.Proxy.Password = ProxyPasswordPlainBox.Text;
        _syncingPassword = true;
        try { ProxyPasswordBox.Password = ProxyPasswordPlainBox.Text; }
        finally { _syncingPassword = false; }
        _draftKey = null;
    }

    private void PasswordEye_Changed(object sender, RoutedEventArgs e)
    {
        var show = PasswordEye.IsChecked == true;
        SyncPasswordFromDraft();
        ProxyPasswordPlainBox.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        ProxyPasswordBox.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        EyeOpenIcon.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        EyeOffIcon.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        PasswordEye.ToolTip = show ? "Скрыть пароль" : "Показать пароль";
    }

    // ================= живая проверка прокси и что будет подменяться =================

    /// <summary>Ключ кэша: параметры прокси (пароль — только HMAC) + явный ли тип (без схемы допустим другой протокол).</summary>
    private static string CacheKey(ProxyConfig cfg, bool schemeExplicit) =>
        ProxyCheckRecord.Key(cfg) + (schemeExplicit ? "|explicit" : "|auto");

    private void RememberVerification(string cacheKey, ProxyVerification v)
    {
        if (_verifyCache.Count > 32)
            foreach (var old in _verifyCache.Where(kv => DateTime.Now - kv.Value.CheckedAt >= VerifyCacheTtl).Select(kv => kv.Key).ToList())
                _verifyCache.Remove(old);
        _verifyCache[cacheKey] = v;
    }

    private bool TryCachedVerification(string cacheKey, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out ProxyVerification? v)
    {
        if (_verifyCache.TryGetValue(cacheKey, out var found) && DateTime.Now - found.CheckedAt < VerifyCacheTtl)
        {
            v = found;
            return true;
        }
        v = null;
        return false;
    }

    private static ProxyConfig SnapshotProxy(ProxyConfig p) => new()
    {
        Type = p.Type,
        Host = (p.Host ?? "").Trim(),
        Port = p.Port,
        Username = p.Username ?? "",
        Password = p.Password ?? "",
    };

    private bool ProxyVerifyPendingFor(Profile d, string key) =>
        _proxyVerifyCts != null && _proxyVerifyId == d.Id && _proxyVerifyKey == key;

    /// <summary>
    /// Ключ прокси черновика сменился без Rebind нового профиля — значит, пользователь правит прокси (строка, поля, тип,
    /// пароль): проверка через паузу 600 мс. Для только что открытого профиля без результата для этих параметров —
    /// одна фоновая проверка (её результат черновик не меняет).
    /// </summary>
    private void ObserveProxyEdits(Profile d)
    {
        var key = d.Proxy.IsComplete ? ProxyCheckRecord.Key(d.Proxy) : "";
        if (_observedProxyId == d.Id && _observedProxyKey == key) return;
        var userEdit = _observedProxyId == d.Id && _observedProxyKey != null;
        if (!userEdit && !ActiveView) return;   // окно скрыто (старт в трее) — сверим, когда его откроют
        _observedProxyId = d.Id;
        _observedProxyKey = key;
        if (key.Length == 0)
        {
            CancelProxyVerify();
            return;
        }
        if (userEdit)
        {
            // Тип выбран в поле «Тип» — он явный.
            StartProxyVerify(schemeExplicit: true, userInitiated: true, ProxyVerifyDelay);
            return;
        }
        if (Model.Checking.Contains(d.Id) || ProxyVerifyPendingFor(d, key)) return;
        if (Model.ProxyChecks.TryGetValue(d.Id, out var rec) && rec.ConfigKey == key) return;
        StartProxyVerify(schemeExplicit: true, userInitiated: false, ProxyVerifyDelay);
    }

    /// <summary>«Применить» / явный запуск: проверка без паузы.</summary>
    private void VerifyProxyNow(bool schemeExplicit)
    {
        StartProxyVerify(schemeExplicit, userInitiated: true, TimeSpan.Zero);
        RefreshDraftDependent(draftChanged: false);
    }

    private void CancelProxyVerify()
    {
        var cts = _proxyVerifyCts;
        _proxyVerifyCts = null;
        _proxyVerifyKey = null;
        _proxyVerifyUserInitiated = false;
        if (cts == null) return;
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
        // Dispose — в finally StartProxyVerify, который владеет источником.
    }

    /// <summary>
    /// Проверка прокси черновика (снимок параметров). userInitiated — результат применяется к черновику: рабочий тип для
    /// строки без схемы и регион при «Определять по IP» (видно «не сохранено»). Иначе только запоминается в ProxyChecks.
    /// </summary>
    private async void StartProxyVerify(bool schemeExplicit, bool userInitiated, TimeSpan delay)
    {
        CancelProxyVerify();
        if (_closed || _draft is not { } d || !d.Proxy.IsComplete) return;
        var cfg = SnapshotProxy(d.Proxy);
        var key = ProxyCheckRecord.Key(d.Proxy);
        var id = d.Id;
        var cts = new CancellationTokenSource();
        _proxyVerifyCts = cts;
        _proxyVerifyKey = key;
        _proxyVerifyId = id;
        _proxyVerifyUserInitiated = userInitiated;
        _previewSig = null;
        _ipMemo = null;
        try
        {
            if (delay > TimeSpan.Zero) await Task.Delay(delay, cts.Token);
            var (ok, error) = await ProxyVerifier.VerifyAsync(cfg, cfg.Password, schemeExplicit, cts.Token);
            if (cts.IsCancellationRequested || _closed || !ReferenceEquals(_proxyVerifyCts, cts)) return;
            _proxyVerifyCts = null;
            _proxyVerifyKey = null;
            OnProxyVerified(id, key, cfg, schemeExplicit, userInitiated, ok, error);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!cts.IsCancellationRequested && !_closed && ReferenceEquals(_proxyVerifyCts, cts))
            {
                _proxyVerifyCts = null;
                _proxyVerifyKey = null;
                OnProxyVerified(id, key, cfg, schemeExplicit, userInitiated, null, new ProxyVerifyFailure(null,
                    "Проверка прокси не удалась: " + ProxyVerifier.RedactSecrets(ex.Message, cfg.Password, cfg.Username),
                    null, Array.Empty<ProxyType>()));
            }
        }
        finally
        {
            if (ReferenceEquals(_proxyVerifyCts, cts))
            {
                _proxyVerifyCts = null;
                _proxyVerifyKey = null;
            }
            cts.Dispose();
            if (!_closed && _draft?.Id == id)
            {
                _previewSig = null;
                _ipMemo = null;
                RefreshDraftDependent(draftChanged: false);
            }
        }
    }

    private void OnProxyVerified(Guid id, string key, ProxyConfig cfg, bool schemeExplicit, bool userInitiated,
                                 ProxyVerification? ok, ProxyVerifyFailure? error)
    {
        if (ok != null) RememberVerification(CacheKey(cfg, schemeExplicit), ok);
        // Профиль сменили или прокси уже правят дальше — результат не для текущих параметров (новая проверка уже ждёт).
        if (_draft is not { } d || d.Id != id || ProxyCheckRecord.Key(d.Proxy) != key) return;
        if (ok == null)
        {
            var failure = error ?? new ProxyVerifyFailure(null, "Проверка прокси не удалась", null, Array.Empty<ProxyType>());
            Model.ProxyChecks[id] = new ProxyCheckRecord(ProxyCheckState.Fail(failure), key);
            Model.IpResults[id] = new IPCheckResult
            {
                Error = failure.Hint is { Length: > 0 } hint ? $"{failure.Message} {hint}" : failure.Message,
            };
            return;
        }
        ApplyVerificationToDraft(d, ok, schemeExplicit, userInitiated);
    }

    /// <summary>
    /// Успешная проверка текущего черновика: ProxyChecks/IpResults и (если её начал пользователь) рабочий протокол и регион
    /// в черновике — до сохранения и запуска видно, какие пояс/язык/место будут у профиля.
    /// </summary>
    private void ApplyVerificationToDraft(Profile d, ProxyVerification ver, bool schemeExplicit, bool userInitiated)
    {
        bool typeChanged = false, regionChanged = false;
        if (userInitiated)
        {
            if (!schemeExplicit && ver.Type != d.Proxy.Type)
            {
                d.Proxy.Type = ver.Type;
                typeChanged = true;
            }
            if (d.AutoFromProxy)
            {
                var tz = d.Timezone;
                var loc = d.Locale;
                CountryMap.Apply(ver.Info, d);     // после Type: DetectedProxyKey = ProxyKey с рабочим типом
                d.Ipv6Detected = ver.Ipv6;
                regionChanged = tz != d.Timezone || loc != d.Locale;
            }
        }
        var key = ProxyCheckRecord.Key(d.Proxy);
        if (typeChanged)
        {
            // смена типа — не правка пользователя: не запускать проверку заново
            _observedProxyId = d.Id;
            _observedProxyKey = key;
        }
        Model.IpResults[d.Id] = IPCheckResult.Evaluate(ver.Info, d);
        Model.ProxyChecks[d.Id] = new ProxyCheckRecord(ProxyCheckState.Ok(ver), key);
        _draftKey = null;
        _ipMemo = null;
        _previewSig = null;
        _leaksKey = "";
        // Только затронутые привязки — без Rebind, чтобы не сбить курсор в поле, которое сейчас правят.
        if (typeChanged) UpdateBindingTarget(ProxyTypeBox, Selector.SelectedItemProperty);
        if (regionChanged)
        {
            foreach (var box in new[] { TimezoneBox, MinTimezoneBox, LocaleBox, MinLocaleBox })
                UpdateBindingTarget(box, ComboBox.TextProperty);
        }
        if (userInitiated && (typeChanged || regionChanged))
        {
            var parts = new List<string>();
            if (typeChanged) parts.Add($"тип {ver.Type.Title()} (определён автоматически)");
            if (regionChanged) parts.Add($"{d.Timezone}, {d.Locale}");
            var place = RegionText.Place(ver.Info.Country, ver.Info.City);
            Model.Event($"Прокси работает ({ver.HandshakeMs} мс{(place != null ? ", " + place : "")}): " + string.Join(" · ", parts) +
                        ". Не забудьте «Сохранить».");
        }
    }

    private static void UpdateBindingTarget(DependencyObject target, DependencyProperty property) =>
        BindingOperations.GetBindingExpression(target, property)?.UpdateTarget();

    /// <summary>Карточка в «Прокси»: статус живой проверки и что будет подменяться (IP, место, пояс, язык).</summary>
    private void RefreshProxyPreview(Profile d)
    {
        if (!d.Proxy.IsComplete)
        {
            ProxyPreviewCard.Visibility = Visibility.Collapsed;
            _previewSig = null;
            return;
        }
        var key = ProxyCheckRecord.Key(d.Proxy);
        Model.ProxyChecks.TryGetValue(d.Id, out var rec);
        var matches = rec != null && rec.ConfigKey == key;
        var verifying = ProxyVerifyPendingFor(d, key) || Model.Checking.Contains(d.Id);
        var minute = DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute;
        var sig = string.Join("\u001f", d.Id, key, verifying, d.AutoFromProxy, d.Timezone, d.Locale, d.DetectedPlace,
                              d.DetectedCountry, d.DetectedProxyKey, d.ProxyKey, minute);
        if (sig == _previewSig && ReferenceEquals(rec, _previewRecord) && ProxyPreviewCard.Visibility == Visibility.Visible) return;
        _previewSig = sig;
        _previewRecord = rec;
        ProxyPreviewCard.Visibility = Visibility.Visible;

        var ver = matches ? rec!.State.Verification : null;
        var fail = matches ? rec!.State.Failure : null;
        var stale = rec != null && !matches;   // результат есть, но для прежних параметров прокси

        // ---- статус ----
        string status, dot, bg = "BadgeBg", border = "Stroke", statusColor = "Fg";
        string? hint = null;
        var hintColor = "Muted";
        if (verifying)
        {
            dot = "Warn";
            status = stale ? "Устарело / проверяю новый прокси…" : "Проверяю прокси…";
        }
        else if (ver != null)
        {
            dot = "Ok";
            bg = "OkBg";
            var ipv6 = ver.Ipv6 switch { true => "есть", false => "нет", _ => "?" };
            status = $"Прокси работает · {ver.Type.Title()} · {ver.HandshakeMs} мс · IPv6: {ipv6}";
            hint = $"Проверено в {ver.CheckedAt:HH:mm}.";
        }
        else if (fail != null)
        {
            dot = "DangerBrush";
            bg = "DangerBg";
            border = "DangerBorder";
            statusColor = "DangerBrush";
            status = fail.Message;
            hint = fail.Hint;
            hintColor = "DangerBrush";
        }
        else if (stale)
        {
            dot = "Warn";
            status = "Устарело: параметры прокси изменены после проверки";
            hint = "Нажмите «Проверить IP», чтобы проверить новый прокси.";
        }
        else
        {
            dot = "Idle";
            status = "Прокси ещё не проверялся";
            hint = "Нажмите «Проверить IP» — проверка покажет выходной IP и регион.";
        }
        Res(ProxyPreviewCard, Border.BackgroundProperty, bg);
        Res(ProxyPreviewCard, Border.BorderBrushProperty, border);
        Res(ProxyVerifyDot, Shape.FillProperty, dot);
        ProxyVerifyStatusText.Text = status;
        Res(ProxyVerifyStatusText, TextBlock.ForegroundProperty, statusColor);
        ProxyVerifyHintText.Text = hint ?? "";
        ProxyVerifyHintText.Visibility = string.IsNullOrEmpty(hint) ? Visibility.Collapsed : Visibility.Visible;
        Res(ProxyVerifyHintText, TextBlock.ForegroundProperty, hintColor);

        // ---- что будет подменяться ----
        var info = ver?.Info;
        if (info != null)
        {
            var ip = string.IsNullOrWhiteSpace(info.Ip) ? "—" : info.Ip!.Trim();
            SpoofIpText.Text = string.IsNullOrWhiteSpace(info.Org) ? ip : $"{ip} · {info.Org!.Trim()}";
        }
        else
        {
            SpoofIpText.Text = verifying ? "проверяю…" : fail != null ? "— (прокси не ответил)" : stale ? "— устарело (прокси изменён)" : "не проверен";
        }

        var savedPlaceFresh = d.DetectedProxyKey == d.ProxyKey;
        if (info != null)
        {
            var place = RegionText.Place(info.Country, info.City) ?? info.Country ?? "не определено";
            if (Profile.IsValidCountryCode(info.Country)) place += $" ({info.Country!.Trim().ToUpperInvariant()})";
            SpoofLocationText.Text = place;
        }
        else if (d.ResolvedCountry is { } cc)
        {
            var comma = d.DetectedPlace?.IndexOf(',') ?? -1;
            var city = comma >= 0 ? d.DetectedPlace![(comma + 1)..].Trim() : null;
            var place = RegionText.Place(cc, city) ?? cc;
            SpoofLocationText.Text = $"{place} ({cc})" + (savedPlaceFresh ? " · по последнему определению" : " · устарело (для прежнего прокси)");
        }
        else
        {
            SpoofLocationText.Text = d.AutoFromProxy ? "не определено — определится по IP прокси" : "не определено";
        }

        // Пояс и язык: при «Определять по IP» запуск возьмёт их из проверки, иначе — заданные в профиле.
        var tz = d.AutoFromProxy && ver?.Timezone is { } vtz ? vtz : d.Timezone;
        var loc = d.AutoFromProxy && ver?.SuggestedLocale is { } vloc ? vloc : d.Locale;
        var tzParts = new[]
        {
            string.IsNullOrWhiteSpace(tz) ? "не задан" : tz.Trim(),
            RegionText.UtcOffset(tz),
            RegionText.LocalTime(tz) is { } now ? "сейчас " + now : null,
        }.Where(s => !string.IsNullOrEmpty(s));
        SpoofTzText.Text = string.Join(" · ", tzParts) + (d.AutoFromProxy ? "" : " · вручную");
        var lang = RegionText.Language(loc);
        var locText = string.IsNullOrWhiteSpace(loc) ? "не задан" : loc.Trim();
        SpoofLocaleText.Text = (lang != null && lang != locText ? $"{locText} · {lang}" : locText) + (d.AutoFromProxy ? "" : " · вручную");

        string? note = null;
        if (stale && (verifying || ver == null))
            note = "Устарело: значения обновятся после проверки нового прокси.";
        else if (d.AutoFromProxy && ver != null && (tz != d.Timezone || loc != d.Locale))
            note = $"По IP прокси при запуске будут {tz} и {loc} (сейчас в профиле {d.Timezone}, {d.Locale}).";
        else if (d.AutoFromProxy && ver == null)
            note = "Пояс и язык определяются по IP прокси при каждом запуске.";
        SpoofNoteText.Text = note ?? "";
        SpoofNoteText.Visibility = note == null ? Visibility.Collapsed : Visibility.Visible;
    }

    // ================= проверка и утечки =================

    private void RefreshLiveHealth()
    {
        if (_draft == null) return;
        var health = Model.Runtime.Health(_draft.Id);
        LiveHealthText.Text = health == null
            ? "Монитор прокси: профиль не запущен"
            : health.Kind switch
            {
                ProxyHealthKind.Ok => $"Монитор прокси: OK · IP {health.Ip ?? "?"} ({health.Country ?? "?"}) · {health.LatencyMs} мс · {health.CheckedAt:T}",
                ProxyHealthKind.Degraded => $"Монитор прокси: сбой ({health.Failures}/3) — {health.Error}",
                ProxyHealthKind.Dead => $"Монитор прокси: прокси недоступен — {health.Error}",
                ProxyHealthKind.CountryChanged => $"Монитор прокси: страна сменилась {health.Expected} → {health.Actual} ({health.Ip})",
                _ => "Монитор прокси: проверка…",
            };
    }

    private void RefreshLeaks(bool force = false)
    {
        if (_draft == null) return;
        var portOpt = Model.Runtime.ActivePort(_draft.Id);
        var key = DraftKey + "|" + portOpt + "|" + Tabs.SelectedIndex;
        if (!force && key == _leaksKey) return;
        _leaksKey = key;
        var d = _draft;
        CheckVia.Text = Model.Runtime.IsRunning(d.Id) ? "через работающий прокси профиля" : "через временный прокси";
        var app = CachedApp(d.AppPath);
        if (app == null)
        {
            CommandText.Text = "Приложение не найдено: " + d.AppPath;
            ProxyBridgeText.Text = "";
            ReplacedText.Text = "";
            LeaksList.ItemsSource = null;
            return;
        }
        var port = portOpt ?? 0;
        var cred = d.Proxy.Username.Length > 0 ? d.Proxy.Username + ":••••••@" : "";
        ProxyBridgeText.Text = $"Локальный прокси (HTTP+SOCKS5): 127.0.0.1:{(port > 0 ? port.ToString() : "<порт>")} → " +
                               $"{(d.Proxy.Type == ProxyType.Socks5 ? "socks5" : "http")}://{cred}{d.Proxy.Host}:{d.Proxy.Port}";
        try
        {
            var shownApp = d.IsolatedCopy || d.FirewallLock
                ? app with { InstallDir = Paths.AppCopyDir(d.Id), Executable = Path.Combine(Paths.AppCopyDir(d.Id), Path.GetFileName(app.Executable)) }
                : app;
            var ua = d.UserAgent.Mode == UAMode.Custom ? LaunchSpec.ResolveUserAgent(d, shownApp, new EngineVersions(null, null)) : null;
            SystemProfile? sp = null;
            if (LaunchSpec.NeedsHook(d, shownApp.Engine))
            {
                sp = CachedSystemProfile(d);
                SystemProfile.ApplyLaunchSettings(sp, d, shownApp.Executable, throwOnUnknownTz: false, appEngine: shownApp.Engine);
            }
            var previewUdd = shownApp.Engine == Engine.Claude ? Paths.ClaudeDataDir(d.Id) : d.DataDirectory;
            var spec = LaunchSpec.Make(d, port, previewUdd, shownApp, ua, systemProfile: sp);
            CommandText.Text = spec.DisplayCommand().Replace(":0 ", ":<порт> ").Replace("127.0.0.1:0", "127.0.0.1:<порт>");
        }
        catch (Exception ex) { CommandText.Text = "Команду запуска не удалось построить: " + ex.Message; }
        LeaksList.ItemsSource = LaunchSpec.KnownLeaks(app, d);

        var minimal = d.IsolationMode == IsolationPreset.Minimal;
        var dllAvailable = HookInjector.Locate() != null;
        var hook = !minimal && dllAvailable;
        var replaced = new List<string> { "IP (через встроенный локальный прокси профиля)" };
        if (d.FirewallLock)
            replaced.Add("прямые соединения и WebRTC/UDP закрыты Брандмауэром Windows (kill switch)");
        if (d.StrictDns && (app.Engine != Engine.Claude || hook))
            replaced.Add("локальный DNS заблокирован (резолв через прокси)");
        replaced.Add(hook && d.SpoofLocaleDll && !string.IsNullOrWhiteSpace(d.Locale)
            ? "язык системы и доступные языки (DLL + --lang + Preferences)"
            : "язык и локаль (--lang)");
        replaced.Add(d.TimeZoneMode switch
        {
            TimeZoneMode.PerProcess => hook
                ? "часовой пояс внутри приложения (DLL-перехват + TZ, Windows не меняется)"
                : "часовой пояс фоновых процессов (TZ; без DLL браузерный движок видит пояс Windows)",
            TimeZoneMode.System => "часовой пояс Windows на время работы (запасной режим, tzutil)",
            _ => "часовой пояс фоновых процессов (TZ)",
        });
        replaced.Add("имя компьютера (COMPUTERNAME, имя устройства)");
        if (d.SpoofSystemIdentity && hook)
            replaced.Add("DLL-перехват system.json: имя ПК и пользователя, MachineGuid, SMBIOS, CPU/RAM, MAC, сборка Windows");
        if (d.HideRemoteSession && hook)
            replaced.Add("RDP-сессия скрыта (SM_REMOTESESSION, SESSIONNAME, CLIENTNAME)");
        if (app.Engine == Engine.Claude && d.IsolateCngKeys && hook)
            replaced.Add("ключи устройства Windows CNG/TPM (отдельный namespace на профиль)");
        if (d.RouteAuthLinks && hook)
            replaced.Add("страницы входа открываются в браузере профиля через его прокси");
        replaced.Add("данные профиля, cookies, ключ шифрования cookies (DPAPI) и device ID");
        if (d.IsolateTemp) replaced.Add("временные файлы (TEMP)");
        if (app.Engine == Engine.Claude && d.IsolateClaudeCode) replaced.Add("настройки и вход Claude Code");
        if (d.IsolateHome) replaced.Add("домашняя папка фоновых процессов");
        ReplacedText.Text = "Подменяется: " + string.Join(", ", replaced) + ".";
    }

    private void RefreshIpResult()
    {
        if (_draft == null) return;
        var d = _draft;
        var checking = Model.Checking.Contains(d.Id);
        Model.IpResults.TryGetValue(d.Id, out var r);
        var probe = Model.Runtime.LastFirewallProbe;
        var proxyKey = d.Proxy.IsComplete ? ProxyCheckRecord.Key(d.Proxy) : "";
        var verifying = proxyKey.Length > 0 && ProxyVerifyPendingFor(d, proxyKey);
        // Результат проверки относится к прежним параметрам прокси (их поменяли в черновике после проверки).
        var stale = r != null && Model.ProxyChecks.TryGetValue(d.Id, out var rec) && rec.ConfigKey != proxyKey;
        var minute = DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute;   // «сейчас 19:15» в KPI региона
        (Guid, IPCheckResult?, bool, Firewall.ProbeResult?, string?, bool, bool, long) memo =
            (d.Id, r, checking, probe, DraftKey, verifying, stale, minute);
        if (_ipMemo is { } m && m.Equals(memo)) return;
        _ipMemo = memo;

        CheckIpButton.IsEnabled = CheckIpQuickButton.IsEnabled = !checking;
        CheckIpButton.Content = checking ? "Проверяю…" : "Проверить IP";
        CheckIpQuickButton.Content = checking ? "Проверяю…" : "Проверить IP";
        IpWarnings.Children.Clear();

        // ---- KPI 1: выходной IP + плашка в карточке прокси ----
        var info = r?.Error == null ? r?.Info : null;
        var warnings = info != null ? IPCheckResult.Evaluate(info, d).Warnings : new List<string>();
        if (r == null)
        {
            KpiIpValue.Text = checking ? "Проверяю…" : "Не проверялся";
            KpiIpSub.Text = d.Proxy.IsComplete ? "Нажмите «Проверить IP»." : "Сначала укажите прокси.";
            KpiIpOrg.Text = "";
            Res(KpiIpDot, Shape.FillProperty, "Idle");
        }
        else if (r.Error != null)
        {
            KpiIpValue.Text = "Ошибка";
            KpiIpSub.Text = r.Error;
            KpiIpOrg.Text = "";
            Res(KpiIpDot, Shape.FillProperty, "DangerBrush");
            IpWarnings.Children.Add(MessageRow(r.Error, "DangerBrush", CrossIcon));
        }
        else
        {
            var i = r.Info!;
            KpiIpValue.Text = i.Ip ?? "—";
            var place = RegionText.Place(i.Country, i.City) ?? i.Country;
            var region = !string.IsNullOrWhiteSpace(i.Region) && !string.Equals(i.Region, i.City, StringComparison.OrdinalIgnoreCase)
                ? i.Region : null;
            KpiIpSub.Text = string.Join(" · ", new[] { place, region }.Where(s => !string.IsNullOrEmpty(s))) +
                            (stale ? " · устарело: прокси изменён" : "");
            KpiIpOrg.Text = i.Org ?? "";
            Res(KpiIpDot, Shape.FillProperty, stale ? "Idle" : warnings.Count == 0 ? "Ok" : "Warn");
        }

        if (!d.Proxy.IsComplete)
        {
            IpPillText.Text = "Прокси не задан";
            Res(IpPillDot, Shape.FillProperty, "Idle");
        }
        else if (checking || verifying)
        {
            IpPillText.Text = stale ? "Устарело · проверяю…" : "Проверяю…";
            Res(IpPillDot, Shape.FillProperty, "Warn");
        }
        else if (stale)
        {
            IpPillText.Text = "IP устарел — прокси изменён";
            Res(IpPillDot, Shape.FillProperty, "Warn");
        }
        else if (r?.Error != null)
        {
            IpPillText.Text = "Ошибка проверки";
            Res(IpPillDot, Shape.FillProperty, "DangerBrush");
        }
        else if (info != null)
        {
            IpPillText.Text = $"IP {(warnings.Count == 0 ? "OK" : "· проверьте регион")} · {info.Ip} · {info.Country}";
            Res(IpPillDot, Shape.FillProperty, warnings.Count == 0 ? "Ok" : "Warn");
        }
        else
        {
            IpPillText.Text = "IP не проверялся";
            Res(IpPillDot, Shape.FillProperty, "Idle");
        }

        // ---- KPI 2: прямой трафик ----
        if (d.IsolationMode == IsolationPreset.Minimal)
        {
            KpiDirectValue.Text = "Выключено (Минимальный)";
            KpiDirectSub.Text = "Прямые соединения не блокируются. Для kill switch выберите «Максимальный» или держите VPN.";
            Res(KpiDirectDot, Shape.FillProperty, "Idle");
        }
        else if (!d.FirewallLock)
        {
            KpiDirectValue.Text = "Выключено";
            KpiDirectSub.Text = "Блокировка Брандмауэром выключена в настройках профиля.";
            Res(KpiDirectDot, Shape.FillProperty, "Warn");
        }
        else if (probe == null)
        {
            KpiDirectValue.Text = "Проверка при запуске";
            KpiDirectSub.Text = "Пробник проверит TCP, UDP и IPv6 при следующем запуске с защитой.";
            Res(KpiDirectDot, Shape.FillProperty, "Idle");
        }
        else if (probe.TcpBlocked && probe.UdpBlocked && probe.Tcp6Blocked && probe.LoopbackOpen)
        {
            KpiDirectValue.Text = "TCP/UDP/IPv6 закрыты";
            KpiDirectSub.Text = "Loopback открыт: приложение выходит только через локальный прокси.";
            Res(KpiDirectDot, Shape.FillProperty, "Ok");
        }
        else
        {
            var open = new List<string>();
            if (!probe.TcpBlocked) open.Add("TCP");
            if (!probe.UdpBlocked) open.Add("UDP");
            if (!probe.Tcp6Blocked) open.Add("IPv6");
            KpiDirectValue.Text = open.Count > 0 ? "Открыто: " + string.Join(", ", open) : "Loopback закрыт";
            KpiDirectSub.Text = open.Count > 0
                ? "Прямой трафик не заблокирован — переустановите защиту."
                : "Приложение не достучится до локального прокси — проверьте правила брандмауэра.";
            Res(KpiDirectDot, Shape.FillProperty, "DangerBrush");
        }

        // ---- KPI 3: регион и время ----
        // Значение — место выхода (по IP или по последнему определению), подпись — пояс/язык профиля и сверка с IP.
        var ipPlace = info != null ? RegionText.Place(info.Country, info.City) ?? info.Country : null;
        string? savedPlace = null;
        if (d.ResolvedCountry is { } rc)
        {
            var comma = d.DetectedPlace?.IndexOf(',') ?? -1;
            savedPlace = RegionText.Place(rc, comma >= 0 ? d.DetectedPlace![(comma + 1)..].Trim() : null);
        }
        var tzDetails = new[]
        {
            RegionText.UtcOffset(d.Timezone),
            RegionText.LocalTime(d.Timezone) is { } now ? "сейчас " + now : null,
        }.Where(s => !string.IsNullOrEmpty(s)).ToArray();
        var lang = RegionText.Language(d.Locale);
        var regionSub = $"Пояс: {d.Timezone}" + (tzDetails.Length > 0 ? $" · {string.Join(" · ", tzDetails)}" : "") +
                        $"\nЯзык: {d.Locale}" + (lang != null && lang != d.Locale ? $" · {lang}" : "");
        if (info != null)
        {
            var ipTz = string.IsNullOrWhiteSpace(info.Timezone) ? "?" : info.Timezone!.Trim();
            var ipOffset = RegionText.UtcOffset(info.Timezone);
            regionSub += $"\nIP: {ipTz}" + (ipOffset != null ? $" · {ipOffset}" : "") + (stale ? " · устарело" : "");
        }
        KpiRegionSub.Text = regionSub;
        if (info == null)
        {
            KpiRegionValue.Text = savedPlace != null ? savedPlace + " · IP не проверялся" : "Не проверялся";
            Res(KpiRegionDot, Shape.FillProperty, "Idle");
        }
        else if (warnings.Count == 0)
        {
            KpiRegionValue.Text = (ipPlace != null ? ipPlace + " · " : "") + "совпадает с IP";
            Res(KpiRegionDot, Shape.FillProperty, stale ? "Idle" : "Ok");
        }
        else
        {
            KpiRegionValue.Text = (ipPlace != null ? ipPlace + " · " : "") + "не совпадает с IP";
            Res(KpiRegionDot, Shape.FillProperty, stale ? "Idle" : "Warn");
        }

        if (info != null)
        {
            foreach (var w in warnings) IpWarnings.Children.Add(MessageRow(w, "Warn", AlertIcon));
            if (warnings.Count == 0) IpWarnings.Children.Add(MessageRow("Часовой пояс и язык согласованы со страной IP", "Ok", CheckIcon));
        }
    }

    private static Geometry Geo(string data)
    {
        var g = Geometry.Parse(data);
        g.Freeze();
        return g;
    }

    private static UIElement MessageRow(string text, string colorKey, Geometry icon)
    {
        var path = new ShapePath
        {
            Data = icon, Width = 14, Height = 14, Stretch = Stretch.Uniform, StrokeThickness = 1.6,
            StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round,
            VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 2, 10, 0),
        };
        path.SetResourceReference(Shape.StrokeProperty, colorKey);
        var tb = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        tb.SetResourceReference(TextBlock.ForegroundProperty, colorKey);
        var row = new DockPanel { Margin = new Thickness(2, 0, 0, 8) };
        DockPanel.SetDock(path, Dock.Left);
        row.Children.Add(path);
        row.Children.Add(tb);
        return row;
    }

    /// <summary>Кисть темы по ключу (DynamicResource из кода) — без лишней работы, если ключ не изменился.</summary>
    private void Res(DependencyObject o, DependencyProperty p, string key)
    {
        if (_resRefs.TryGetValue((o, p), out var cur) && cur == key) return;
        _resRefs[(o, p)] = key;
        if (o is FrameworkElement fe) fe.SetResourceReference(p, key);
        else if (o is FrameworkContentElement fce) fce.SetResourceReference(p, key);
    }

    // ================= тема =================

    /// <summary>Значок — текущий режим: монитор (как в системе), луна (тёмная), солнце (светлая).</summary>
    private void UpdateThemeIcon()
    {
        var mode = Theme.CurrentMode;
        AutoIcon.Visibility = mode == ThemePreference.System ? Visibility.Visible : Visibility.Collapsed;
        MoonIcon.Visibility = mode == ThemePreference.Dark ? Visibility.Visible : Visibility.Collapsed;
        SunIcon.Visibility = mode == ThemePreference.Light ? Visibility.Visible : Visibility.Collapsed;
        ThemeButton.ToolTip = mode switch
        {
            ThemePreference.System => $"Тема: системная ({(Theme.IsDark ? "сейчас тёмная" : "сейчас светлая")}) — нажмите для тёмной",
            ThemePreference.Dark => "Тема: тёмная — нажмите для светлой",
            _ => "Тема: светлая — нажмите, чтобы следовать теме Windows",
        };
    }

    /// <summary>Как в системе → тёмная → светлая → как в системе.</summary>
    private void Theme_Click(object sender, RoutedEventArgs e)
    {
        var next = Theme.CurrentMode switch
        {
            ThemePreference.System => ThemePreference.Dark,
            ThemePreference.Dark => ThemePreference.Light,
            _ => ThemePreference.System,
        };
        AppSettings.Update(s =>
        {
            s.ThemeMode = next;
            s.DarkTheme = Theme.ResolveDark(next);   // для старых версий, которые знают только DarkTheme
        });
        Theme.Apply(Application.Current, next);
        foreach (Window w in Application.Current.Windows) WindowBackdrop.Apply(w, Theme.IsDark);
        Model.NotifyThemeChanged();   // → OnThemeChanged + перерисовка
    }

    /// <summary>Палитра сменилась (кнопка темы или тема Windows в режиме «Как в системе»): сбросить кэши готовых кистей.</summary>
    private void OnThemeChanged()
    {
        _listSig = null;     // точки статуса в списке — готовые кисти, пересобрать
        _ipMemo = null;
        _leaksKey = "";
        _previewSig = null;
        UpdateThemeIcon();
        RefreshList();
        RefreshAll();
    }

    // ================= действия =================

    private bool ConfirmOverwriteCorruptIfNeeded()
    {
        if (!Model.Store.LoadFailed) return true;
        var bak = Model.Store.BackupVerified
            ? "Проверенная резервная копия (profiles.json.bak-*) сохранена."
            : "ВНИМАНИЕ: резервную копию создать не удалось!";
        var r = MessageBox.Show(
            $"Исходный файл profiles.json загрузился с ошибкой:\n{Model.Store.LastError}\n\n{bak}\n\nПерезаписать profiles.json?",
            "Подтверждение сохранения", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        return r == MessageBoxResult.Yes;
    }

    private bool TryUpsertWithConfirm(Profile p)
    {
        if (!ConfirmOverwriteCorruptIfNeeded()) return false;
        Model.Store.Upsert(p, confirmOverwriteCorrupt: Model.Store.LoadFailed);
        return true;
    }

    /// <summary>silent — без сообщения «сохранён» (перед запуском), кроме заметок для работающего профиля.</summary>
    private bool Save(bool silent = false)
    {
        if (_draft == null) return true;
        if (string.IsNullOrWhiteSpace(_draft.Name)) _draft.Name = "Профиль";
        if (_savedAuto != null && _draft.ProxyKey != _savedAuto.ProxyKey && _draft.DetectedProxyKey != _draft.ProxyKey)
        {
            _draft.DetectedCountry = null;
            _draft.DetectedPlace = null;
            _draft.DetectedProxyKey = null;
            _draft.Ipv6Detected = null;
        }
        var id = _draft.Id;
        var before = Model.Store.Get(id);   // копия: что было сохранено до этого (для работающего профиля)
        if (!TryUpsertWithConfirm(_draft)) return false;
        if (_draft == null) return true;
        _savedAuto = AutoFields.Of(_draft);
        _savedId = _draft.Id;
        _savedVersion = Model.Store.Version;
        _savedKey = Model.Store.ContentKey(_draft.Id);
        _draftKey = null;
        var saved = Model.Store.Get(id) ?? _draft;
        var runningNote = ApplyToRunningSession(before, saved);
        if (!silent || runningNote != null) Model.Event($"Профиль «{saved.Name}» сохранён" + (runningNote ?? ""));
        return true;
    }

    /// <summary>
    /// Сохранённый профиль запущен: то, что можно, применяется сразу (имя, монитор и его реакция, ссылки claude://,
    /// IPv6, пояс/язык для браузера профиля и проверок); прокси и структурные настройки — после перезапуска.
    /// Возвращает заметку для строки состояния (null — профиль не запущен).
    /// </summary>
    private string? ApplyToRunningSession(Profile? before, Profile saved)
    {
        Model.Runtime.ApplyLiveProfileUpdate(saved);   // без локальной сессии ничего не делает
        if (!Model.Runtime.State(saved.Id).IsActive)
        {
            _restartPending.Remove(saved.Id);
            return null;
        }

        var restart = new List<string>();
        if (!Model.Runtime.SessionMatchesProxy(saved.Id, saved.Proxy, saved.Proxy.Password)) restart.Add("прокси");
        if (before != null)
        {
            void Need(bool changed, string what)
            {
                if (changed && !restart.Contains(what)) restart.Add(what);
            }
            Need(!string.Equals(before.AppPath, saved.AppPath, StringComparison.OrdinalIgnoreCase), "приложение");
            Need(before.IsolationMode != saved.IsolationMode, "режим защиты");
            Need(before.IsolatedCopy != saved.IsolatedCopy || before.FirewallLock != saved.FirewallLock, "копия и Брандмауэр");
            Need(before.StrictDns != saved.StrictDns, "строгий DNS");
            Need(before.TimeZoneMode != saved.TimeZoneMode || before.SpoofLocaleDll != saved.SpoofLocaleDll, "подмена пояса и языка");
            Need(before.SpoofSystemIdentity != saved.SpoofSystemIdentity || before.HideRemoteSession != saved.HideRemoteSession
                 || before.IsolateCngKeys != saved.IsolateCngKeys
                 || !string.Equals(before.DeviceName, saved.DeviceName, StringComparison.Ordinal), "идентичность ПК");
            Need(before.RouteAuthLinks != saved.RouteAuthLinks || before.CoworkViaProxy != saved.CoworkViaProxy, "ссылки входа и Cowork");
            Need(before.IsolateTemp != saved.IsolateTemp || before.IsolateHome != saved.IsolateHome
                 || before.IsolateClaudeCode != saved.IsolateClaudeCode || before.IsolateCodexHome != saved.IsolateCodexHome, "папки окружения");
            Need(before.UserAgent.Mode != saved.UserAgent.Mode || before.UserAgent.Custom != saved.UserAgent.Custom
                 || before.UserAgent.Preset.Platform != saved.UserAgent.Preset.Platform
                 || before.UserAgent.Preset.ChromeVersion != saved.UserAgent.Preset.ChromeVersion
                 || before.UserAgent.Preset.RemoveAppToken != saved.UserAgent.Preset.RemoveAppToken
                 || before.UserAgent.Preset.RemoveElectronToken != saved.UserAgent.Preset.RemoveElectronToken
                 || before.WebrtcPolicy != saved.WebrtcPolicy, "User-Agent и WebRTC");
            Need(!string.Equals(before.BrowserPath ?? "", saved.BrowserPath ?? "", StringComparison.OrdinalIgnoreCase), "браузер профиля");
        }

        var live = new List<string>();
        var regionChanged = false;
        if (before != null)
        {
            if (!string.Equals(before.Name, saved.Name, StringComparison.Ordinal)) live.Add("имя");
            if (before.MonitorProxy != saved.MonitorProxy || before.ProxyGuard != saved.ProxyGuard) live.Add("монитор прокси");
            if (before.RouteClaudeLinks != saved.RouteClaudeLinks) live.Add("ссылки claude://");
            if (before.Ipv6Mode != saved.Ipv6Mode) live.Add("IPv6");
            regionChanged = before.Timezone != saved.Timezone || before.Locale != saved.Locale;
            if (regionChanged) live.Add("пояс и язык для браузера профиля и проверок");
        }

        if (restart.Count > 0) _restartPending.Add(saved.Id);
        var sb = new StringBuilder();
        if (live.Count > 0) sb.Append(" · сразу применено: ").Append(string.Join(", ", live));
        if (restart.Count > 0)
            sb.Append(" · после перезапуска профиля: ").Append(string.Join(", ", restart));
        else if (_restartPending.Contains(saved.Id))
            sb.Append(" · ранее сохранённые изменения вступят в силу после перезапуска профиля");
        if (regionChanged) sb.Append(" · само приложение увидит новый пояс и язык после перезапуска");
        return sb.Length > 0 ? sb.ToString() : null;
    }

    private void Save_Click(object sender, RoutedEventArgs e) => Save();

    public bool ConfirmDiscardOrSaveDirty()
    {
        if (!IsDirty) return true;
        var r = MessageBox.Show($"Сохранить изменения в профиле «{_draft!.Name}»?", "Persona",
            MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
        if (r == MessageBoxResult.Cancel) return false;
        if (r == MessageBoxResult.Yes) return Save();
        return true;
    }

    private void AddProfile_Click(object sender, RoutedEventArgs e)
    {
        if (!ConfirmDiscardOrSaveDirty()) return;
        var dlg = new NewProfileDialog { Owner = this };
        if (dlg.ShowDialog() != true || dlg.CreatedProfile is not { } p) return;
        if (!TryUpsertWithConfirm(p)) return;
        Select(p.Id);
        Model.Event($"Профиль «{p.Name}» создан ({p.IsolationMode.Title()})");
    }

    private void RepickApp_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Filter = "Приложение (*.exe)|*.exe",
            Title = "Выберите .exe приложения профиля",
        };
        try
        {
            if (CachedApp(_draft.AppPath) is { } cur && Directory.Exists(cur.InstallDir)) dlg.InitialDirectory = cur.InstallDir;
        }
        catch { }
        if (dlg.ShowDialog(this) != true) return;
        var picked = NewProfileDialog.NormalizeAppPath(dlg.FileName);
        if (AppInfo.TryLoad(picked) is not { } info)
        {
            Model.Event("Не удалось распознать приложение: " + dlg.FileName);
            return;
        }
        _draft.AppPath = picked;
        _draft.AppLocked = true;
        _draft.AppPresetKind = NewProfileDialog.KindFromExe(info.Executable) ?? AppLocator.KeyCustom;
        _appCache = ("", DateTime.MinValue, null);
        _iconPath = null;
        _badgeMissing = null;
        _leaksKey = "";
        RefreshDraftDependent(draftChanged: true);
        Model.Event($"Приложение профиля: {info.DisplayName} {info.Version}. Не забудьте «Сохранить».");
    }

    private async void RegenerateMachine_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null || _regeneratingMachine) return;
        var draft = _draft;
        var id = draft.Id;
        if (Model.Runtime.State(id).IsActive || ProcessRegistry.Entry(id) != null || Model.Runtime.IsInMaintenance(id))
        {
            MessageBox.Show(
                $"Профиль «{draft.Name}» сейчас запущен или занят.\n\nСначала остановите профиль, чтобы сменить виртуальную машину и пересоздать ключи устройства Windows CNG/TPM.",
                "Сначала остановите профиль", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var confirm = MessageBox.Show(
            $"Сгенерировать новую виртуальную машину для профиля «{draft.Name}»?\n\n" +
            "Изменятся MachineGuid, SMBIOS и MAC-адрес, а также будут безвозвратно удалены ключи устройства Windows CNG/TPM (и кэш device-registry) этого профиля — может потребоваться повторный вход в аккаунт.",
            "Новая машина и сброс ключей устройства", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;
        if (!Model.Runtime.TryEnterMaintenance(id))
        {
            MessageBox.Show(
                $"Профиль «{draft.Name}» был запущен или уже обновляется.\n\nОстановите профиль и повторите попытку.",
                "Профиль занят", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var deviceName = draft.EffectiveDeviceName;
        var includeLegacy = draft.CngLegacyFallback;
        _regeneratingMachine = true;
        RegenerateMachineButton.IsEnabled = false;
        MaxRegenerateMachineButton.IsEnabled = false;
        try
        {
            var (sp, removedCng) = await Task.Run(() =>
            {
                var removed = CngKeys.DeleteForProfile(id, includeLegacyFromRegistry: includeLegacy);
                CngKeys.DeleteDeviceRegistryCaches(id);
                var regenerated = SystemProfile.Generate(deviceName, seed: null);
                SystemProfile.Save(id, regenerated);
                return (regenerated, removed);
            });
            if (includeLegacy)
            {
                if (_draft?.Id == id)
                {
                    _draft.CngLegacyFallback = false;
                    _draftKey = null;
                }
                Model.Store.Patch(id, cur => cur.CngLegacyFallback = false);
            }
            if (_draft?.Id == id)
            {
                _sysCache = (id, deviceName, DateTime.UtcNow, sp);
                _leaksKey = "";
                RefreshDraftDependent(draftChanged: false);
            }
            Model.Event($"Сгенерирована новая машина: {sp.Manufacturer} {sp.Model} ({sp.MachineGuid[..Math.Min(8, sp.MachineGuid.Length)]}…)" +
                        (removedCng > 0 ? $" · удалено CNG-ключей: {removedCng}" : ""));
        }
        finally
        {
            Model.Runtime.ExitMaintenance(id);
            _regeneratingMachine = false;
            if (!_closed)
            {
                RegenerateMachineButton.IsEnabled = true;
                MaxRegenerateMachineButton.IsEnabled = true;
            }
        }
    }

    private void OpenSystemJson_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        _ = SystemProfile.Ensure(_draft);
        var path = Paths.SystemProfileFile(_draft.Id);
        Process.Start(new ProcessStartInfo("notepad.exe", $"\"{path}\"") { UseShellExecute = true });
    }

    /// <summary>
    /// Запуск всегда через Model.RequestStart: без сторожа при блокировке прямых соединений (или до первого мастера)
    /// сначала откроется мастер защиты, и профиль запустится после «Готово». Runtime.Start напрямую не вызывается.
    /// </summary>
    private async void Run_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        var id = _draft.Id;
        var st = Model.Runtime.State(id);
        if (st.IsActive || Model.Runtime.IsRunning(id))
        {
            await Model.Runtime.Stop(id);
            return;
        }
        if (Model.Runtime.IsInMaintenance(id))
        {
            Model.Event($"Профиль «{_draft.Name}» сейчас обновляется или удаляется — подождите пару секунд.");
            return;
        }
        if (IsDirty && !Save(silent: true)) return;
        if (_draft == null || _draft.Id != id) return;
        _dismissedError = null;
        _restartPending.Remove(id);
        Model.RequestStart(Model.Store.Get(id) ?? _draft);
    }

    /// <summary>«Настроить защиту…» в шапке профиля: мастер, затем запуск этого профиля.</summary>
    private void PreLaunchSetup_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        if (IsDirty && !Save(silent: true)) return;
        if (_draft == null) return;
        Model.OpenSetup(Model.Store.Get(_draft.Id) ?? _draft);
    }

    private void DismissError_Click(object sender, RoutedEventArgs e)
    {
        _dismissedError = ErrorText.Text;
        RefreshDraftDependent(draftChanged: false);
    }

    private void DismissStoreError_Click(object sender, RoutedEventArgs e)
    {
        _dismissedStoreError = StoreErrorText.Text;
        StoreErrorBanner.Visibility = Visibility.Collapsed;
    }

    private async void Detect_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null || _detecting) return;
        var d = _draft;
        _detecting = true;
        foreach (var b in _detectButtons) { b.IsEnabled = false; b.Content = "Определяю…"; }
        try
        {
            var info = await Model.Autodetect(d.Proxy);
            var applied = CountryMap.Apply(info, d);   // режим (в т.ч. «Минимальный») не меняется
            if (ReferenceEquals(d, _draft)) Rebind();
            Model.Event($"По IP прокси ({info.Ip}): {d.DetectedPlace} → {string.Join(", ", applied)}");
        }
        catch (Exception ex) { Model.Event("Не удалось определить регион: " + ex.Message); }
        finally
        {
            _detecting = false;
            foreach (var b in _detectButtons) b.Content = "Определить сейчас";
            RefreshDraftDependent(draftChanged: true);
        }
    }

    /// <summary>
    /// «Проверить IP»: сразу Model.CheckIP (работающая сессия на этом же прокси или живая проверка) — она же обновляет
    /// ProxyChecks. Ожидающая автопроверка этих же параметров отменяется, а если её начал пользователь (правка прокси),
    /// результат так же применяется к черновику.
    /// </summary>
    private async void CheckIp_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        var d = _draft;
        var key = d.Proxy.IsComplete ? ProxyCheckRecord.Key(d.Proxy) : "";
        var applyToDraft = key.Length > 0 && ProxyVerifyPendingFor(d, key) && _proxyVerifyUserInitiated;
        CancelProxyVerify();
        _ipMemo = null;
        _previewSig = null;
        await Model.CheckIP(d.Clone());
        if (_closed || _draft is not { } cur || cur.Id != d.Id) return;
        if (applyToDraft && cur.Proxy.IsComplete && ProxyCheckRecord.Key(cur.Proxy) == key
            && Model.ProxyChecks.TryGetValue(cur.Id, out var rec) && rec.ConfigKey == key && rec.State.Verification is { } ver)
        {
            ApplyVerificationToDraft(cur, ver, schemeExplicit: true, userInitiated: true);
        }
        _ipMemo = null;
        _previewSig = null;
        RefreshDraftDependent(draftChanged: false);
    }

    private void BrowseBrowser_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "Браузер (*.exe)|*.exe", Title = "Chrome, Edge, Brave…" };
        if (dlg.ShowDialog(this) == true) { _draft.BrowserPath = dlg.FileName; Rebind(); }
    }

    /// <summary>«Настроить защиту» в боковой панели — мастер защиты (без профиля для запуска).</summary>
    private void FirewallSetup_Click(object sender, RoutedEventArgs e) => Model.OpenSetup(null);

    private void GuardMore_Click(object sender, RoutedEventArgs e)
    {
        GuardMoreMenu.PlacementTarget = GuardMoreButton;
        GuardMoreMenu.Placement = PlacementMode.Top;
        GuardMoreMenu.IsOpen = true;
    }

    private async void FirewallReinstall_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("Переустановить сторож Брандмауэра Windows (PersonaGuard) заново?",
                "Persona", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        await Model.SetupFirewall(force: true);
    }

    private async void FirewallRemove_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("Удалить правила брандмауэра и сторожа Persona? Копии профилей снова смогут выходить в интернет напрямую.",
                "Persona", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK) return;
        // Запущенные защищённые профили: отдельный вопрос и остановка до удаления сторожа (иначе сработал бы kill switch).
        await Model.ConfirmAndRemoveFirewall(this);
    }

    private void More_Click(object sender, RoutedEventArgs e)
    {
        if (_draft != null) ShortcutItem.Header = Shortcut.Exists(_draft.Id) ? "Обновить ярлык" : "Создать ярлык (Пуск и рабочий стол)";
        MoreMenu.PlacementTarget = MoreButton;
        MoreMenu.Placement = PlacementMode.Bottom;
        MoreMenu.IsOpen = true;
    }

    private void Shortcut_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        try
        {
            if (IsDirty && !Save()) return;
            if (_draft == null || Model.Store.Get(_draft.Id) is not { } saved) return;
            var path = Shortcut.Create(saved);
            Model.Event("Ярлык создан: " + path + " (и в меню «Пуск» → Persona). Его можно закрепить на панели задач.");
        }
        catch (Exception ex) { Model.Event("Ярлык не создан: " + ex.Message); }
    }

    private async void Browser_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        try
        {
            var p = Model.Store.Get(_draft.Id) ?? _draft;
            // Стартовая страница — вход в приложение профиля (claude.ai, chatgpt.com, accounts.google.com…).
            var app = AppInfo.TryLoad(p.AppPath);
            var url = app != null ? LaunchSpec.DefaultBrowserUrl(app) : "https://claude.ai";
            await Model.Runtime.OpenInProfileBrowser(url, p);
        }
        catch (Exception ex) { Model.Event("Браузер профиля: " + ex.Message); }
    }

    private void Front_Click(object sender, RoutedEventArgs e)
    {
        if (_draft != null && !Model.Runtime.BringToFront(_draft.Id)) Model.Event("Окно профиля не найдено (профиль не запущен или свёрнут в трей)");
    }

    private void Duplicate_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        if ((IsDirty || Model.Store.LoadFailed) && !Save()) return;
        if (_draft != null && Model.Store.Duplicate(_draft.Id) is { } copy) Select(copy.Id);
    }

    private void OpenData_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        Directory.CreateDirectory(_draft.DataDirectory);
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_draft.DataDirectory}\"") { UseShellExecute = true });
    }

    private void OpenLog_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null) return;
        var name = _draft.Id.ToString().ToUpperInvariant();
        var appLog = Paths.AppLog(name);
        var proxyLog = Paths.ProxyLog(name);
        var target = File.Exists(appLog) ? appLog : proxyLog;
        if (!File.Exists(target)) { Model.Event("Логов пока нет — профиль ещё не запускался"); return; }
        Process.Start(new ProcessStartInfo("notepad.exe", $"\"{target}\"") { UseShellExecute = true });
    }

    private async void Delete_Click(object sender, RoutedEventArgs e)
    {
        if (_draft == null || _deletingProfile) return;
        var d = _draft;
        var r = MessageBox.Show($"Удалить профиль «{d.Name}»?\n\nДа — вместе с данными (вход в аккаунт, cookies, ключи устройства CNG/TPM, копия приложения).\nНет — удалить профиль, данные оставить:\n{d.DataDirectory}",
            "Удалить профиль", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning);
        if (r == MessageBoxResult.Cancel) return;
        bool confirmCorrupt = Model.Store.LoadFailed;
        if (confirmCorrupt && !ConfirmOverwriteCorruptIfNeeded()) return;

        _deletingProfile = true;
        DeleteProfileMenuItem.IsEnabled = false;
        var enteredMaintenance = false;
        try
        {
            if (Model.Runtime.State(d.Id).IsActive)
            {
                await Model.Runtime.Stop(d.Id);
                for (int i = 0; i < 60 && (Model.Runtime.State(d.Id).IsActive || ProcessRegistry.Entry(d.Id) != null); i++)
                    await Task.Delay(100);
                if (Model.Runtime.State(d.Id).IsActive || ProcessRegistry.Entry(d.Id) != null)
                {
                    Model.Event($"Не удалось дождаться остановки профиля «{d.Name}» — удаление отменено.");
                    return;
                }
            }
            enteredMaintenance = Model.Runtime.TryEnterMaintenance(d.Id);
            if (!enteredMaintenance)
            {
                Model.Event($"Профиль «{d.Name}» сейчас запущен или занят — удаление отменено.");
                return;
            }
            var removeData = r == MessageBoxResult.Yes;
            var deleted = await Task.Run(() => Model.Store.Delete(d.Id, removeData: removeData, confirmOverwriteCorrupt: confirmCorrupt));
            if (!deleted) return;
            CancelProxyVerify();
            Model.ProxyChecks.Remove(d.Id);
            Model.IpResults.Remove(d.Id);
            _restartPending.Remove(d.Id);
            _draft = null;
            var next = Model.Store.Summaries().FirstOrDefault();
            if (next != null) Select(next.Id); else { Detail.Visibility = Visibility.Collapsed; RefreshList(); }
        }
        finally
        {
            if (enteredMaintenance) Model.Runtime.ExitMaintenance(d.Id);
            _deletingProfile = false;
            if (!_closed) DeleteProfileMenuItem.IsEnabled = true;
        }
    }
}
