using Microsoft.Win32;
using Persona.Models;
using Persona.Net;
using Persona.Net.Proxy;
using WinForms = System.Windows.Forms;

namespace Persona.Runtime;

public enum ProfileStateKind { Stopped, Starting, Running, Stopping, Failed }

public sealed record ProfileState(ProfileStateKind Kind, string? Message = null)
{
    public static readonly ProfileState Stopped = new(ProfileStateKind.Stopped);
    public static readonly ProfileState Running = new(ProfileStateKind.Running);
    public static readonly ProfileState StoppingState = new(ProfileStateKind.Stopping);
    public static ProfileState Starting(string m) => new(ProfileStateKind.Starting, m);
    public static ProfileState Failed(string m) => new(ProfileStateKind.Failed, m);
    public bool IsActive => Kind is ProfileStateKind.Starting or ProfileStateKind.Running or ProfileStateKind.Stopping;
}

public enum ProxyHealthKind { Checking, Ok, Degraded, CountryChanged, Dead }

public sealed record ProxyHealth(
    ProxyHealthKind Kind,
    string? Ip = null,
    string? Country = null,
    int LatencyMs = 0,
    int Failures = 0,
    string? Expected = null,
    string? Actual = null,
    string? Error = null,
    DateTime CheckedAt = default)
{
    public static ProxyHealth Checking() => new(ProxyHealthKind.Checking, CheckedAt: DateTime.Now);
    public static ProxyHealth Ok(string? ip, string? country, int ms) =>
        new(ProxyHealthKind.Ok, Ip: ip, Country: country, LatencyMs: ms, CheckedAt: DateTime.Now);
    public static ProxyHealth Degraded(int failures, string error) =>
        new(ProxyHealthKind.Degraded, Failures: failures, Error: error, CheckedAt: DateTime.Now);
    public static ProxyHealth CountryChanged(string expected, string actual, string ip) =>
        new(ProxyHealthKind.CountryChanged, Ip: ip, Expected: expected, Actual: actual, CheckedAt: DateTime.Now);
    public static ProxyHealth Dead(string error) =>
        new(ProxyHealthKind.Dead, Error: error, CheckedAt: DateTime.Now);
}

internal sealed class Session(Profile profile, Tunnel tunnel, string userDataDir, string tunnelPassword)
{
    private int _stopping;

    public Profile Profile { get; set; } = profile;
    public Tunnel Tunnel { get; } = tunnel;
    public string UserDataDir { get; } = userDataDir;
    /// <summary>Пароль, с которым поднят туннель (для временных туннелей монитора и сравнения прокси).</summary>
    public string TunnelPassword { get; } = tunnelPassword;
    public AppInfo? App { get; set; }
    public JobProcess? AppProcess { get; set; }
    public JobProcess? Browser { get; set; }
    public string? ExpectedCountry { get; set; }
    public string? BaselineIp { get; set; }
    public string? BaselineSource { get; set; }
    public CancellationTokenSource MonitorCts { get; } = new();
    public Task? MonitorTask { get; set; }
    /// <summary>Цикл монитора прокси работает (меняется только под RuntimeManager._gate).</summary>
    public bool MonitorRunning { get; set; }
    public TaskCompletionSource TeardownDone { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _restartingTunnel;
    public bool IsRestartingTunnel => Volatile.Read(ref _restartingTunnel) != 0;
    public bool TryBeginTunnelRestart() => Interlocked.CompareExchange(ref _restartingTunnel, 1, 0) == 0;
    public void EndTunnelRestart() => Volatile.Write(ref _restartingTunnel, 0);
    public bool SkipIndividualTzRelease { get; set; }
    public bool Stopping => Volatile.Read(ref _stopping) != 0;
    public bool TryBeginStop() => Interlocked.CompareExchange(ref _stopping, 1, 0) == 0;
}

/// <summary>Запуск/остановка профилей: копия → защита → локальный прокси → регион → часовой пояс → DLL-перехват → приложение; kill switch.</summary>
public sealed class RuntimeManager
{
    private readonly object _gate = new();
    private readonly object _linksGate = new();
    private readonly Dictionary<Guid, ProfileState> _states = new();
    private readonly Dictionary<Guid, Session> _sessions = new();
    private readonly Dictionary<Guid, JobProcess> _externalBrowsers = new();
    private readonly Dictionary<Guid, CancellationTokenSource> _startCts = new();
    private readonly Dictionary<Guid, ProxyHealth> _proxyHealth = new();
    private readonly HashSet<Guid> _startingCancelled = new();
    private readonly HashSet<Guid> _maintenanceBusy = new();
    private Dictionary<Guid, RegistryEntry> _external = new();
    private Firewall.ProbeResult? _lastFirewallProbe;
    private DateTime _lastWakeAt = DateTime.MinValue;
    private bool _powerSubscribed;
    private Timer? _monitor;
    // Проверка брандмауэра во время работы (только для профилей с блокировкой): одна за раз, раз в 30 с.
    private int _fwCheckBusy;
    private int _fwStatusFailCount;
    private DateTime _nextFwCheckUtc = DateTime.MinValue;
    // Смена сети: сигнатура активных адресов и отложенная (debounce) проверка.
    private string _lastNetSignature = "";
    private int _netChangePending;

    public string Kind { get; }
    /// <summary>Любое изменение состояния (вызывается из любого потока).</summary>
    public event Action? Changed;
    /// <summary>Событие для пользователя (строка состояния / уведомление).</summary>
    public event Action<string, bool>? Event;   // текст, важное (показать уведомление)
    /// <summary>Автоподбор региона / проверка IPv6 изменили профиль — сохранить.</summary>
    public event Action<Profile>? ProfileAutoUpdated;
    /// <summary>Монитор прокси получил свежие GeoIP-данные.</summary>
    public event Action<Guid, IPCheckResult>? LiveIpUpdated;

    public RuntimeManager(string kind) => Kind = kind;

    // ---------- состояние ----------

    public ProfileState State(Guid id)
    {
        lock (_gate)
        {
            if (_external.ContainsKey(id)) return ProfileState.Running;
            return _states.TryGetValue(id, out var s) ? s : ProfileState.Stopped;
        }
    }

    public ProxyHealth? Health(Guid id)
    {
        lock (_gate) return _proxyHealth.TryGetValue(id, out var h) ? h : null;
    }

    public Firewall.ProbeResult? LastFirewallProbe
    {
        get { lock (_gate) return _lastFirewallProbe; }
    }

    public bool IsRunning(Guid id) => State(id).Kind == ProfileStateKind.Running;
    public int RunningCount { get { lock (_gate) return _sessions.Keys.Union(_external.Keys).Count(); } }
    public bool HasLocalSessions { get { lock (_gate) return _sessions.Count > 0; } }
    /// <summary>Локальные сессии с блокировкой брандмауэра (не останавливаются).</summary>
    public int LockedSessionCount { get { lock (_gate) return _sessions.Values.Count(s => !s.Stopping && s.Profile.FirewallLock); } }

    /// <summary>Работающая локальная сессия профиля поднята на этом же прокси (тип, адрес, порт, логин, пароль)?</summary>
    public bool SessionMatchesProxy(Guid id, ProxyConfig proxy, string password)
    {
        lock (_gate)
            return _sessions.TryGetValue(id, out var s) && !s.Stopping && s.Tunnel.Matches(proxy, password);
    }

    /// <summary>exe приложения запущенного профиля (локальная сессия или реестр) — для проверки клиента канала.</summary>
    public string? AppExecutable(Guid id)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(id, out var s) && s.App != null) return s.App.Executable;
            return _external.TryGetValue(id, out var e) ? e.AppExecutable : null;
        }
    }

    public int? ActivePort(Guid id)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(id, out var s) && s.AppProcess != null && !s.Stopping) return s.Tunnel.Port;
            return _external.TryGetValue(id, out var e) ? e.Port : null;
        }
    }

    private void SetState(Guid id, ProfileState s)
    {
        lock (_gate) _states[id] = s;
        Changed?.Invoke();
    }

    private bool TrySetRunning(Guid id, Session s)
    {
        lock (_gate)
        {
            if (s.Stopping || _startingCancelled.Contains(id) || !_sessions.TryGetValue(id, out var cur) || !ReferenceEquals(cur, s))
                return false;
            _states[id] = ProfileState.Running;
        }
        Changed?.Invoke();
        return true;
    }

    private void SetHealth(Guid id, ProxyHealth? h)
    {
        lock (_gate)
        {
            if (h == null) _proxyHealth.Remove(id);
            else _proxyHealth[id] = h;
        }
        Changed?.Invoke();
    }

    private void Emit(string text, bool important = false) => Event?.Invoke(text, important);

    private bool IsStartCancelled(Guid id, Session? s, CancellationToken ct = default)
    {
        if (ct.IsCancellationRequested || s is { Stopping: true }) return true;
        lock (_gate) return _startingCancelled.Contains(id);
    }

    private void ThrowIfCancelled(Guid id, Session? s, CancellationToken ct = default)
    {
        if (IsStartCancelled(id, s, ct)) throw new OperationCanceledException(ct);
    }

    // ---------- мониторинг ----------

    public void StartMonitoring()
    {
        lock (_gate)
        {
            if (!_powerSubscribed)
            {
                _powerSubscribed = true;
                // Выделенный STA-поток с message loop нужен, чтобы SystemEvents работал и в headless/CLI режиме.
                var t = new Thread(() =>
                {
                    try
                    {
                        SystemEvents.PowerModeChanged += (_, e) =>
                        {
                            if (e.Mode == PowerModes.Resume) OnResume();
                        };
                        WinForms.Application.Run();
                    }
                    catch { }
                }) { IsBackground = true, Name = "Persona power events" };
                try { t.SetApartmentState(ApartmentState.STA); } catch { }
                t.Start();

                // Смена сети (Wi-Fi ↔ Ethernet, VPN, новый адрес DHCP): старые DoH-соединения к прокси больше не живы.
                try
                {
                    _lastNetSignature = NetworkSignature();
                    System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += (_, _) => OnNetworkAddressChanged();
                }
                catch { }
            }
        }
        _monitor ??= new Timer(_ => Tick(), null, 1000, 1000);
    }

    /// <summary>Выход из сна: пауза для монитора, сброс DoH-соединений, повторная проверка брандмауэра через 5 с.</summary>
    private void OnResume()
    {
        lock (_gate) { _lastWakeAt = DateTime.UtcNow; }
        ResetAllTransports();
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                if (LockedSessionCount > 0) TryStartFirewallCheck();
            }
            catch { }
        });
    }

    private void OnNetworkAddressChanged()
    {
        // Событие приходит пачкой (по одному на интерфейс/адрес) — проверяем один раз через 2 с.
        if (Interlocked.Exchange(ref _netChangePending, 1) == 1) return;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                Volatile.Write(ref _netChangePending, 0);
                var sig = NetworkSignature();
                bool changed;
                lock (_gate)
                {
                    changed = !string.Equals(sig, _lastNetSignature, StringComparison.Ordinal);
                    _lastNetSignature = sig;
                }
                if (changed) ResetAllTransports();
            }
            catch { Volatile.Write(ref _netChangePending, 0); }
        });
    }

    /// <summary>Отсортированный список адресов работающих не-loopback интерфейсов («» — не удалось прочитать).</summary>
    private static string NetworkSignature()
    {
        try
        {
            var parts = new List<string>();
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    parts.Add(ni.Id + "=" + ua.Address);
            }
            parts.Sort(StringComparer.Ordinal);
            return string.Join(",", parts);
        }
        catch { return ""; }
    }

    /// <summary>Сбросить DoH-соединения всех локальных туннелей (после сна или смены сети).</summary>
    private void ResetAllTransports()
    {
        List<Session> list;
        lock (_gate) list = _sessions.Values.Where(s => !s.Stopping).ToList();
        foreach (var s in list)
        {
            try { s.Tunnel.ResetTransport(); } catch { }
        }
    }

    // ---------- обработчики ссылок приложений (claude://, codex://, antigravity://) ----------

    /// <summary>Схемы, которые сейчас должны вести в Persona (работающие локальные сессии с «Ссылки в окно профиля»). Под _gate.</summary>
    private HashSet<string> ActiveLinkSchemesLocked()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in _sessions.Values)
        {
            if (s.AppProcess == null || s.Stopping || !s.Profile.RouteClaudeLinks || s.App == null) continue;
            if (ClaudeLinks.SchemeFor(s.App) is { } scheme) set.Add(scheme);
        }
        return set;
    }

    /// <summary>Держать за Persona обработчики схем активных сессий. Порядок блокировок: _linksGate → _gate.</summary>
    private void AssertActiveLinks()
    {
        lock (_linksGate)
        {
            HashSet<string> active;
            lock (_gate) active = ActiveLinkSchemesLocked();
            foreach (var scheme in active) ClaudeLinks.AssertScheme(scheme);
        }
    }

    /// <summary>
    /// Вернуть исходные обработчики схем, которые больше никому не нужны: нет локальной сессии с перехватом и нет
    /// живых сессий этой схемы у других супервизоров (CLI, другой экземпляр Persona).
    /// </summary>
    private void RestoreLinksIfIdle()
    {
        lock (_linksGate)
        {
            HashSet<string> active;
            lock (_gate) active = ActiveLinkSchemesLocked();
            foreach (var scheme in ClaudeLinks.Schemes)
            {
                if (active.Contains(scheme)) continue;
                if (ClaudeLinks.RunningForScheme(scheme).Any(e => e.SupervisorPid != Environment.ProcessId)) continue;
                ClaudeLinks.RestoreScheme(scheme);
            }
        }
    }

    // ---------- брандмауэр во время работы ----------

    /// <summary>Запустить фоновую проверку сторожа и пробника, если она ещё не идёт.</summary>
    private void TryStartFirewallCheck()
    {
        if (Interlocked.CompareExchange(ref _fwCheckBusy, 1, 0) != 0) return;
        _ = Task.Run(async () =>
        {
            try { await CheckRuntimeFirewallHealthAsync().ConfigureAwait(false); }
            catch { }
            finally { Volatile.Write(ref _fwCheckBusy, 0); }
        });
    }

    /// <summary>
    /// Сторож жив и не устарел, пробник под правилом не выходит в интернет. Сторож удалён — kill switch сразу;
    /// остановился/устарел — после двух проверок подряд (после сна 2 минуты не считается). Открытая утечка — kill switch
    /// всех профилей с блокировкой; нет сети (проверить нельзя) — ничего не делаем.
    /// </summary>
    private async Task CheckRuntimeFirewallHealthAsync()
    {
        if (LockedSessionCount == 0) { Interlocked.Exchange(ref _fwStatusFailCount, 0); return; }
        var st = await Task.Run(Firewall.Status).ConfigureAwait(false);
        if (!st.Installed || !st.Alive || st.Version < Firewall.GuardVersion)
        {
            if (st.Installed && !st.Alive && InWakeGrace(TimeSpan.FromMinutes(2))) return;   // пульс сторожа после сна
            if (!st.Installed || Interlocked.Increment(ref _fwStatusFailCount) >= 2)
            {
                Interlocked.Exchange(ref _fwStatusFailCount, 0);
                KillAllLocked("Сторож брандмауэра Windows остановился или удалён — защищённый профиль остановлен (kill switch).");
            }
            return;
        }
        Interlocked.Exchange(ref _fwStatusFailCount, 0);

        Firewall.ProbeResult pr;
        try { pr = await Task.Run(() => Firewall.Probe()).ConfigureAwait(false); }
        catch { return; }   // пробник не выполнился — проверить нельзя, работающие профили не трогаем
        bool changed;
        lock (_gate)
        {
            changed = _lastFirewallProbe == null || _lastFirewallProbe.Raw != pr.Raw;
            _lastFirewallProbe = pr;
        }
        if (changed) Changed?.Invoke();
        if (!pr.Verifiable) return;   // нет сети: утечку не проверить, профили не останавливаем
        if (pr.HasOpenLeak)
        {
            static string Open(bool open) => open ? "ОТКРЫТ" : "закрыт";
            KillAllLocked($"Блокировка прямых соединений перестала действовать (TCP {Open(pr.Raw.Contains("tcp=open"))}, " +
                          $"UDP {Open(pr.Raw.Contains("udp=open"))}, IPv6 {Open(pr.Raw.Contains("tcp6=open"))}" +
                          (pr.LoopbackOpen ? "" : ", 127.0.0.1 закрыт") +
                          ") — защищённый профиль остановлен (kill switch). Проверьте, что Брандмауэр Windows включён.");
        }
    }

    private bool InWakeGrace(TimeSpan window)
    {
        lock (_gate) return DateTime.UtcNow - _lastWakeAt < window;
    }

    /// <summary>Kill switch всех локальных сессий с блокировкой брандмауэра.</summary>
    private void KillAllLocked(string reason)
    {
        List<(Guid Id, Session Session)> locked;
        lock (_gate)
            locked = _sessions.Where(kv => !kv.Value.Stopping && kv.Value.Profile.FirewallLock)
                              .Select(kv => (kv.Key, kv.Value)).ToList();
        foreach (var (id, s) in locked) TriggerKillSwitch(id, s, reason);
    }

    private int _tickBusy;
    private void Tick()
    {
        if (Interlocked.Exchange(ref _tickBusy, 1) == 1) return;
        try
        {
            List<Guid> mine;
            bool routeLinks;
            int lockedCount;
            lock (_gate)
            {
                mine = _sessions.Keys.ToList();
                routeLinks = ActiveLinkSchemesLocked().Count > 0;
                lockedCount = _sessions.Values.Count(s => !s.Stopping && s.Profile.FirewallLock);
            }
            foreach (var id in mine)
            {
                if (File.Exists(Paths.StopRequest(id)))
                {
                    Paths.TryDelete(Paths.StopRequest(id));
                    _ = Task.Run(() => Stop(id));
                }
            }
            if (routeLinks) AssertActiveLinks();

            // Брандмауэр во время работы: раз в 30 с, пока есть профили с блокировкой (первая — через 30 с после старта).
            var nowUtc = DateTime.UtcNow;
            if (lockedCount == 0)
            {
                _nextFwCheckUtc = nowUtc.AddSeconds(30);
                Interlocked.Exchange(ref _fwStatusFailCount, 0);
            }
            else if (nowUtc >= _nextFwCheckUtc)
            {
                _nextFwCheckUtc = nowUtc.AddSeconds(30);
                TryStartFirewallCheck();
            }

            var ext = new Dictionary<Guid, RegistryEntry>();
            foreach (var e in ProcessRegistry.All())
                if (e.SupervisorPid != Environment.ProcessId && ProcessRegistry.IsSupervisorAlive(e)) ext[e.ProfileId] = e;
            bool changed;
            var staleBrowsers = new List<JobProcess>();
            lock (_gate)
            {
                changed = !ext.Keys.ToHashSet().SetEquals(_external.Keys);
                _external = ext;
                foreach (var kv in _externalBrowsers.ToList())
                {
                    if ((!ext.ContainsKey(kv.Key) && !_sessions.ContainsKey(kv.Key)) || !kv.Value.IsRunning)
                    {
                        staleBrowsers.Add(kv.Value);
                        _externalBrowsers.Remove(kv.Key);
                    }
                }
            }
            foreach (var jb in staleBrowsers) { try { jb.KillAll(); jb.Dispose(); } catch { } }
            if (changed) Changed?.Invoke();
        }
        catch { }
        finally { Interlocked.Exchange(ref _tickBusy, 0); }
    }

    // ---------- запуск ----------

    public bool IsInMaintenance(Guid id) { lock (_gate) return _maintenanceBusy.Contains(id); }

    /// <summary>
    /// Атомарно переводит профиль в режим обслуживания («Новая машина» или удаление) —
    /// пока он активен, повторный или параллельный запуск из ярлыка, трея или окна отклоняется.
    /// </summary>
    public bool TryEnterMaintenance(Guid id)
    {
        bool entered;
        lock (_gate)
        {
            if (_sessions.ContainsKey(id) || _external.ContainsKey(id)) return false;
            if (_states.TryGetValue(id, out var st) && st.IsActive) return false;
            if (ProcessRegistry.Entry(id) != null) return false;
            entered = _maintenanceBusy.Add(id);
        }
        if (entered) Changed?.Invoke();
        return entered;
    }

    public void ExitMaintenance(Guid id)
    {
        bool exited;
        lock (_gate) exited = _maintenanceBusy.Remove(id);
        if (exited) Changed?.Invoke();
    }

    public async Task Start(Profile profile, string? passwordOverride = null)
    {
        profile = profile.Clone();
        var id = profile.Id;
        var startCts = new CancellationTokenSource();
        var ct = startCts.Token;
        lock (_gate)
        {
            if (_maintenanceBusy.Contains(id) || _sessions.ContainsKey(id) || _external.ContainsKey(id)) { startCts.Dispose(); return; }
            if (_states.TryGetValue(id, out var st) && st.IsActive) { startCts.Dispose(); return; }
            _startingCancelled.Remove(id);
            _startCts[id] = startCts;
        }
        SetState(id, ProfileState.Starting("Подготовка…"));
        Session? session = null;
        try
        {
            Paths.TryDelete(Paths.StopRequest(id));
            var source = await Task.Run(() => AppInfo.Load(profile.AppPath), ct);
            ThrowIfCancelled(id, null, ct);
            var app = source;
            if (profile.IsolatedCopy || profile.FirewallLock)
            {
                SetState(id, ProfileState.Starting("Подготовка копии приложения…"));
                app = await Task.Run(() => AppCopy.Ensure(id, source, m => SetState(id, ProfileState.Starting(m))), ct);
                ThrowIfCancelled(id, null, ct);
            }

            if (!profile.Proxy.IsComplete) throw new PersonaException("Не заполнен адрес/порт прокси");
            if (!CountryMap.IsKnownTimeZone(profile.Timezone) && !profile.AutoFromProxy)
                throw new PersonaException("Неизвестная таймзона: " + profile.Timezone);
            var password = passwordOverride ?? profile.Proxy.Password;
            if (profile.Proxy.Username.Length > 0 && password.Length == 0)
                throw new PersonaException("Не указан пароль прокси — впишите его в профиле и сохраните.");

            Paths.EnsureDirectories();
            string udd;
            if (app.Engine == Engine.Claude)
            {
                Paths.MigrateClaudeDataDirIfNeeded(id);
                udd = Paths.ClaudeDataDir(id);
            }
            else
            {
                udd = profile.DataDirectory;
            }
            Directory.CreateDirectory(udd);

            if (profile.FirewallLock)
            {
                SetState(id, ProfileState.Starting("Проверка блокировки прямых соединений…"));
                var pr = await EnsureFirewall(app, udd, ct);
                lock (_gate) { _lastFirewallProbe = pr; }
                ThrowIfCancelled(id, null, ct);
            }

            var tunnel = new Tunnel(id.ToString().ToUpperInvariant(), profile.Proxy, password);
            session = new Session(profile, tunnel, udd, password) { App = app };
            lock (_gate) _sessions[id] = session;
            var s = session;
            tunnel.UnexpectedExit += code => TunnelDied(id, code);

            SetState(id, ProfileState.Starting("Запуск локального прокси и проверка прокси…"));
            // Авто: сначала без ограничений (так проверка IPv6 видит настоящие возможности прокси), потом политика
            // меняется на лету, без перезапуска и смены порта.
            tunnel.Ipv6Policy = profile.Ipv6Mode == IPv6Mode.Block ? Ipv6Policy.DohStrict : Ipv6Policy.Allow;
            tunnel.EnableDnsResolve = true;
            await tunnel.Start();
            ThrowIfCancelled(id, s, ct);

            if (profile.Ipv6Mode == IPv6Mode.Auto)
            {
                SetState(id, ProfileState.Starting("Проверяю IPv6 у прокси…"));
                var has = await NetCheck.HasIPv6(tunnel.Port, ct);
                ThrowIfCancelled(id, s, ct);
                // Есть IPv6 (или неизвестно) — имена через DoH в A-записи; нет IPv6 — только запрет IPv6-литералов.
                bool? detectedUpdate = null;
                lock (_gate)
                {
                    if (s.Profile.Ipv6Mode == IPv6Mode.Auto)
                        s.Tunnel.SetIpv6Policy(Ipv6PolicyForAuto(has));
                    if (has.HasValue && profile.Ipv6Detected != has)
                    {
                        profile.Ipv6Detected = has;
                        s.Profile.Ipv6Detected = has;
                        detectedUpdate = has;
                    }
                }
                if (detectedUpdate.HasValue) ProfileAutoUpdated?.Invoke(profile.Clone());
            }

            IPInfo? initialIpInfo = null;
            if (profile.AutoFromProxy)
            {
                SetState(id, ProfileState.Starting("Определяю регион по IP прокси…"));
                try
                {
                    var info = await NetCheck.IpInfo(tunnel.Port);
                    initialIpInfo = info;
                    var before = profile.Clone();
                    var applied = CountryMap.Apply(info, profile);
                    if (!profile.SameAs(before)) ProfileAutoUpdated?.Invoke(profile.Clone());
                    LiveIpUpdated?.Invoke(id, IPCheckResult.Evaluate(info, profile));
                    Emit($"Профиль «{profile.Name}»: регион {profile.DetectedPlace ?? "?"} → {string.Join(", ", applied)}");
                }
                catch (Exception e)
                {
                    Emit($"Профиль «{profile.Name}»: регион по IP не определён ({e.Message}), использую сохранённые {profile.Timezone}, {profile.Locale}");
                }
                ThrowIfCancelled(id, s, ct);
            }
            if (!CountryMap.IsKnownTimeZone(profile.Timezone)) throw new PersonaException("Неизвестная таймзона: " + profile.Timezone);
            s.Profile = profile;
            if (initialIpInfo?.Country is { } ic && Profile.IsValidCountryCode(ic))
            {
                s.ExpectedCountry = ic.Trim().ToUpperInvariant();
                s.BaselineIp = initialIpInfo.Ip;
                s.BaselineSource = initialIpInfo.Source;
            }
            else if (!string.IsNullOrEmpty(profile.ProxyKey) && profile.DetectedProxyKey == profile.ProxyKey)
            {
                s.ExpectedCountry = profile.ResolvedCountry;
            }

            string? systemTz = profile.TimeZoneMode == TimeZoneMode.System ? profile.Timezone : null;
            // Записываем держателя пояса в реестр ДО Apply, чтобы параллельный Stop/Start видел его сразу.
            await Task.Run(() => ProcessRegistry.Upsert(new RegistryEntry
            {
                ProfileId = id, ProfileName = profile.Name, SupervisorPid = Environment.ProcessId, SupervisorKind = Kind,
                SingboxPid = tunnel.ProcessId, AppExecutable = app.Executable, Port = tunnel.Port, UserDataDir = udd,
                ConfigPath = tunnel.ConfigPath, StartedAt = DateTime.UtcNow, SystemTimeZone = systemTz,
                IsClaude = app.Engine == Engine.Claude,
                AppScheme = ClaudeLinks.SchemeFor(app),
            }), ct);
            ThrowIfCancelled(id, s, ct);

            if (systemTz != null)
            {
                SetState(id, ProfileState.Starting("Часовой пояс Windows → " + profile.Timezone + "…"));
                await Task.Run(() => SystemTimeZone.Apply(profile.Timezone), ct);
                ThrowIfCancelled(id, s, ct);
                var others = await Task.Run(() => ProcessRegistry.All()
                    .Where(e => e.SystemTimeZone != null && e.SystemTimeZone != profile.Timezone
                                && ProcessRegistry.IsSupervisorAlive(e)).ToList(), ct);
                if (others.Count > 0)
                    Emit($"Внимание: профили {string.Join(", ", others.Select(o => "«" + o.ProfileName + "»"))} работают в другом часовом поясе — " +
                         $"у Windows один пояс на всех, теперь он {profile.Timezone}.", important: true);
                if (SystemTimeZone.AutoTimeZoneEnabled)
                    Emit("Включено «Устанавливать часовой пояс автоматически» — Windows может вернуть пояс обратно. Выключите в Параметрах → Время и язык.", important: true);
            }

            SetState(id, ProfileState.Starting("Запуск приложения…"));
            var versions = profile.UserAgent.Mode == UAMode.Preset
                ? await Task.Run(() => EngineVersionDetector.Versions(app), ct) : new EngineVersions(null, null);
            ThrowIfCancelled(id, s, ct);

            SystemProfile? sysProfile = null;
            string? hookDll = null;
            var needHook = LaunchSpec.NeedsHook(profile, app.Engine);
            if (needHook)
            {
                var route = AuthRouteFor(profile, app);
                // Порт и токен /_persona_dns: только при включённом FirewallLock (иначе разрешение имён могло бы помочь прямому обходу прокси).
                var dnsPort = profile.FirewallLock ? tunnel.Port : 0;
                var dnsToken = profile.FirewallLock ? tunnel.DnsResolveToken : null;
                (sysProfile, hookDll) = await Task.Run(() => (SystemProfile.PrepareForLaunch(
                    profile, app.Executable, LaunchRole.App, route, dnsPort, dnsToken,
                    localProxyPort: tunnel.Port, appEngine: app.Engine), HookInjector.Locate()), ct);
                ThrowIfCancelled(id, s, ct);
            }

            var ua = LaunchSpec.ResolveUserAgent(profile, app, versions);
            var spec = LaunchSpec.Make(profile, tunnel.Port, udd, app, ua, systemProfile: sysProfile);
            await Task.Run(() => LaunchSpec.SeedProfile(app, udd, profile, tunnel.Port), ct);
            ThrowIfCancelled(id, s, ct);

            Action<IntPtr>? beforeResume = null;
            if (needHook && sysProfile != null)
            {
                if (hookDll != null)
                {
                    var jsonPath = Paths.SystemProfileFile(id);
                    beforeResume = hProc => HookInjector.Inject(hProc, hookDll, jsonPath);
                }
                else
                {
                    var missingParts = new List<string>();
                    if (profile.TimeZoneMode == TimeZoneMode.PerProcess) missingParts.Add("часового пояса");
                    if (profile.StrictDns) missingParts.Add("локального DNS");
                    if (profile.SpoofLocaleDll && !string.IsNullOrWhiteSpace(profile.Locale)) missingParts.Add("системного языка");
                    if (profile.SpoofSystemIdentity) missingParts.Add("MachineGuid/SMBIOS/MAC");
                    if (app.Engine == Engine.Claude && profile.IsolateCngKeys) missingParts.Add("ключей CNG/TPM");
                    if (profile.HideRemoteSession) missingParts.Add("RDP-сессии");
                    if (profile.RouteAuthLinks && LaunchSpec.SupportsAuthLinks(app)) missingParts.Add("ссылок входа");
                    Emit($"Внимание: {HookInjector.DllName} не найден — перехват {string.Join(", ", missingParts)} не применён.", important: true);
                }
            }

            var log = Paths.AppLog(id.ToString().ToUpperInvariant());
            int earlyExit = int.MinValue;
            var proc = await Task.Run(() =>
            {
                File.WriteAllText(log, "");
                return JobProcess.Start(
                    spec.Executable, spec.Arguments, new Dictionary<string, string>(spec.Environment),
                    Paths.Home, log, killOnClose: true, beforeResume: beforeResume,
                    onExited: code =>
                    {
                        Interlocked.Exchange(ref earlyExit, code);
                        AppExited(id, code);
                    });
            }, ct);

            bool aborted;
            lock (_gate)
            {
                aborted = s.Stopping || _startingCancelled.Contains(id) || !_sessions.TryGetValue(id, out var cur) || !ReferenceEquals(cur, s);
                if (!aborted) s.AppProcess = proc;
            }
            if (aborted)
            {
                proc.KillAll();
                proc.Dispose();
                throw new OperationCanceledException(ct);
            }
            if (!proc.IsRunning)
            {
                var code = Volatile.Read(ref earlyExit);
                AppExited(id, code == int.MinValue ? 0 : code);
                return;
            }

            if (!tunnel.IsRunning)
            {
                if (profile.FirewallLock && profile.ProxyGuard != ProxyGuardMode.StopOnDropOrCountryChange)
                {
                    if (s.TryBeginTunnelRestart())
                    {
                        try
                        {
                            await tunnel.RestartSamePort();
                            ThrowIfCancelled(id, s, ct);
                        }
                        finally { s.EndTunnelRestart(); }
                    }
                }
                else
                {
                    throw new PersonaException("Локальный прокси остановился до запуска приложения");
                }
            }

            await Task.Run(() => ProcessRegistry.Modify(id, e =>
            {
                e.AppPid = proc.Pid;
                e.SingboxPid = tunnel.ProcessId;
                e.LaunchArgs = spec.Arguments.ToList();
                var regEnv = new Dictionary<string, string>(spec.Environment, StringComparer.OrdinalIgnoreCase);
                regEnv.Remove("PERSONA_SYSTEM_CFG");
                e.LaunchEnv = regEnv;
            }), ct);
            if (profile.RouteClaudeLinks && ClaudeLinks.SchemeFor(app) != null) AssertActiveLinks();
            lock (_gate)
            {
                _startingCancelled.Remove(id);
                _startCts.Remove(id);
                startCts.Dispose();
            }
            if (!TrySetRunning(id, s)) return;
            if (profile.MonitorProxy) StartProxyMonitor(id, s, initialIpInfo);
        }
        catch (OperationCanceledException)
        {
            lock (_gate)
            {
                _startingCancelled.Remove(id);
                if (_startCts.TryGetValue(id, out var curCts) && ReferenceEquals(curCts, startCts)) _startCts.Remove(id);
            }
            startCts.Dispose();
            if (session != null)
            {
                if (session.TryBeginStop())
                {
                    await Teardown(id, session);
                    SetState(id, ProfileState.Stopped);
                }
            }
            else
            {
                SetState(id, ProfileState.Stopped);
            }
        }
        catch (Exception e)
        {
            lock (_gate)
            {
                _startingCancelled.Remove(id);
                if (_startCts.TryGetValue(id, out var curCts) && ReferenceEquals(curCts, startCts)) _startCts.Remove(id);
            }
            startCts.Dispose();
            if (session != null && session.Stopping)
            {
                if (session.TryBeginStop())
                {
                    await Teardown(id, session);
                    SetState(id, ProfileState.Stopped);
                }
                return;
            }
            var message = e.Message;
            if (session != null && session.TryBeginStop()) await Teardown(id, session);
            SetState(id, ProfileState.Failed(message));
            Emit($"Профиль «{profile.Name}»: {message}");
        }
    }

    /// <summary>Сторож жив, правила на всех exe копии стоят, пробник реально не выходит в интернет.</summary>
    private static async Task<Firewall.ProbeResult> EnsureFirewall(AppInfo app, string udd, CancellationToken ct)
    {
        var st = await Task.Run(Firewall.Status, ct);
        if (st.Installed && !st.Alive)
        {
            for (int i = 0; i < 35 && !ct.IsCancellationRequested; i++)
            {
                await Task.Delay(1000, ct);
                st = await Task.Run(Firewall.Status, ct);
                if (st.Alive) break;
            }
        }
        if (!st.Installed || !st.Alive) throw new PersonaException(Firewall.NotConfigured);
        if (st.Version < Firewall.GuardVersion)
            throw new PersonaException("Защита устарела после обновления Persona. Нажмите «Настроить защиту» ещё раз.");

        await Task.Run(() => AppCopy.EnsureProbe(), ct);
        var exes = await Task.Run(() => Firewall.ExesUnder(app.InstallDir).Concat(Firewall.ExesUnder(udd)).Append(Paths.ProbeExe).ToList(), ct);
        var missing = await Firewall.WaitForRules(exes, TimeSpan.FromSeconds(40), ct);
        if (missing.Count > 0)
            throw new PersonaException($"Сторож защиты не поставил правила брандмауэра ({missing.Count} файлов, например {Path.GetFileName(missing[0])}). " +
                                       "Приложение не запущено. Нажмите «Настроить защиту» ещё раз.");
        var pr = await Task.Run(() => Firewall.Probe(ct), ct);
        if (!pr.LoopbackOpen)
            throw new PersonaException("Правило защиты закрывает 127.0.0.1 — прокси профиля будет недоступен. Нажмите «Удалить защиту», затем «Настроить защиту».");
        if (!pr.TcpBlocked || !pr.UdpBlocked || !pr.Tcp6Blocked)
        {
            var offlineNote = !pr.TcpBlocked && pr.Raw.Contains("tcp=unreachable") ? " (нет сети — проверьте интернет и повторите)" : "";
            throw new PersonaException($"Блокировка прямых соединений не действует{offlineNote} (TCP {(pr.TcpBlocked ? "закрыт" : "ОТКРЫТ")}, UDP {(pr.UdpBlocked ? "закрыт" : "ОТКРЫТ")}, IPv6 {(pr.Tcp6Blocked ? "закрыт" : "ОТКРЫТ")}). " +
                                       "Проверьте, что Брандмауэр Windows включён (сторонний антивирус может его отключать). Приложение не запущено.");
        }
        return pr;
    }

    private static Guid BrowserAppId(Guid profileId)
    {
        var bytes = profileId.ToByteArray();
        bytes[0] ^= 0x42;
        return new Guid(bytes);
    }

    /// <summary>
    /// Маршрут ссылок входа для DLL главного процесса Claude / Codex / Antigravity / ChatGPT: только если браузер
    /// профиля — Chromium и DLL есть. Канал — владельца сессии (этот GUI или CLI-супервизор), exe — этот Persona.exe.
    /// </summary>
    private AuthRoute? AuthRouteFor(Profile profile, AppInfo app)
    {
        if (profile.IsolationMode == IsolationPreset.Minimal || !profile.RouteAuthLinks || !LaunchSpec.SupportsAuthLinks(app)) return null;
        if (AppInfo.TryLoad(profile.LinkBrowserPath)?.Engine != Engine.ChromeBrowser) return null;
        if (HookInjector.Locate() == null) return null;
        var personaExe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(personaExe)) return null;
        var pipe = CommandPipe.FullPath(Kind == "cli" ? CommandPipe.CliName(profile.Id) : CommandPipe.GuiName());
        return new AuthRoute(Path.GetFileName(app.Executable), app.InstallDir, AuthLinks.HostsCsv, profile.Id, pipe, personaExe);
    }

    /// <summary>
    /// Команда «open-browser» (уже разобранная AuthLinks): открыть ссылку входа в браузере профиля.
    /// Берётся действующий профиль сессии (с автоподбором пояса/языка); fallbackProfile — для чужой сессии.
    /// Повторы и флуд отсекаются AuthLinks.CheckRateLimit. Общая точка для GUI (AppModel) и CLI.
    /// </summary>
    public async Task HandleOpenBrowserAsync(Guid profileId, string url, Profile? fallbackProfile = null)
    {
        if (!AuthLinks.TryNormalize(url, out var canonical)) throw new PersonaException("адрес не из списка сайтов входа");
        Profile? profile;
        lock (_gate) profile = _sessions.TryGetValue(profileId, out var s) ? s.Profile : null;
        profile ??= fallbackProfile;
        if (profile == null || profile.Id != profileId) throw new PersonaException("профиль не найден");
        if (ActivePort(profileId) == null) throw new PersonaException($"профиль «{profile.Name}» не запущен");
        if (!AuthLinks.CheckRateLimit(profileId, canonical)) return;   // дубль или слишком часто
        await OpenInProfileBrowser(canonical, profile);
    }

    /// <summary>Браузер профиля (Chromium) через тот же локальный прокси: отдельная папка данных «&lt;id&gt;-browser».</summary>
    public async Task OpenInProfileBrowser(string url, Profile profile)
    {
        Session? s;
        JobProcess? existingBrowser;
        // Профиль работающей сессии: автоподбор мог сменить пояс/язык после старта — браузер должен совпадать с приложением.
        Profile baseProfile;
        lock (_gate)
        {
            _sessions.TryGetValue(profile.Id, out s);
            existingBrowser = s?.Browser ?? (_externalBrowsers.TryGetValue(profile.Id, out var eb) ? eb : null);
            baseProfile = (s?.Profile ?? profile).Clone();
        }
        var port = ActivePort(profile.Id) ?? throw new PersonaException("Сначала запустите профиль");
        var loaded = await Task.Run(() => AppInfo.Load(baseProfile.LinkBrowserPath));
        if (loaded.Engine != Engine.ChromeBrowser) throw new PersonaException("Браузер для ссылок должен быть на Chromium (Chrome, Edge, Brave…)");
        if (!await LocalProxy.CanConnectAsync(port)) throw new PersonaException("Локальный прокси профиля не отвечает");

        var udd = Paths.BrowserDir(profile.Id);
        Directory.CreateDirectory(udd);

        var app = loaded;
        if (baseProfile.FirewallLock)
        {
            var st = await Task.Run(Firewall.Status);
            if (!st.Installed || !st.Alive) throw new PersonaException(Firewall.NotConfigured);
            app = await Task.Run(() => AppCopy.Ensure(BrowserAppId(profile.Id), loaded));
            var browserExes = await Task.Run(() => Firewall.ExesUnder(app.InstallDir).Concat(Firewall.ExesUnder(udd)).ToList());
            var missing = await Firewall.WaitForRules(browserExes, TimeSpan.FromSeconds(40));
            if (missing.Count > 0)
                throw new PersonaException($"Сторож защиты не успел закрыть копию браузера ({Path.GetFileName(missing[0])}). Попробуйте ещё раз через пару секунд.");
        }

        var bp = baseProfile.Clone();
        bp.UserAgent = new UserAgentSetting();
        bp.RouteAuthLinks = false;   // браузер сам ссылки входа не перехватывает (защита от рекурсии)
        var needHook = LaunchSpec.NeedsHook(bp, app.Engine);
        var browserJson = Paths.SystemBrowserProfileFile(bp.Id);
        // Только system-browser.json: system.json работающего приложения не переписывается.
        // DNS браузера — через тот же туннель (только при FirewallLock и в локальной сессии).
        var browserDnsPort = bp.FirewallLock && s != null ? port : 0;
        var browserDnsToken = bp.FirewallLock ? s?.Tunnel.DnsResolveToken : null;
        SystemProfile? sp = needHook ? await Task.Run(() => SystemProfile.PrepareForBrowser(
            bp, app.Executable, browserDnsPort, browserDnsToken, localProxyPort: port)) : null;
        string? hookDll = needHook ? HookInjector.Locate() : null;
        await Task.Run(() => LaunchSpec.SeedProfile(app, udd, bp, port));
        var spec = LaunchSpec.Make(bp, port, udd, app, null, systemProfile: sp, systemJsonPath: browserJson);
        // Persona получила право на передний план от DLL (AllowSetForegroundWindow) — передаём его браузеру.
        try { Native.AllowSetForegroundWindow(-1 /* ASFW_ANY */); } catch { }
        if (existingBrowser is { IsRunning: true })
        {
            // уже открыт: повторный запуск с тем же --user-data-dir передаёт ссылку открытому окну
            var psi = new System.Diagnostics.ProcessStartInfo(spec.Executable) { UseShellExecute = false };
            foreach (var a in spec.Arguments.Append(url)) psi.ArgumentList.Add(a);
            psi.Environment.Clear();
            foreach (var kv in spec.Environment) psi.Environment[kv.Key] = kv.Value;
            using var _ = System.Diagnostics.Process.Start(psi);
        }
        else
        {
            Action<IntPtr>? beforeResume = (needHook && sp != null && hookDll != null)
                ? hProc => HookInjector.Inject(hProc, hookDll, browserJson)
                : null;
            var job = await Task.Run(() => JobProcess.Start(spec.Executable, spec.Arguments.Append(url).ToList(),
                new Dictionary<string, string>(spec.Environment), Paths.Home, null, killOnClose: true, beforeResume: beforeResume));
            lock (_gate)
            {
                if (s != null)
                {
                    if (s.Stopping) { job.KillAll(); job.Dispose(); return; }
                    s.Browser?.Dispose();
                    s.Browser = job;
                }
                else
                {
                    if (_externalBrowsers.TryGetValue(profile.Id, out var prev)) prev.Dispose();
                    _externalBrowsers[profile.Id] = job;
                }
            }
        }
        Emit($"Браузер профиля «{baseProfile.Name}» открыт через его прокси");
    }

    // ---------- фоновый мониторинг прокси и страны ----------

    /// <summary>Политика IPv6 режима «Авто»: нет IPv6 у прокси — только запрет литералов, иначе (есть или неизвестно) — DoH.</summary>
    private static Ipv6Policy Ipv6PolicyForAuto(bool? hasIpv6) =>
        hasIpv6 == false ? Ipv6Policy.LiteralsOnly : Ipv6Policy.DohStrict;

    private static Ipv6Policy Ipv6PolicyFor(IPv6Mode mode, bool? detected) => mode switch
    {
        IPv6Mode.Block => Ipv6Policy.DohStrict,
        IPv6Mode.Allow => Ipv6Policy.Allow,
        _ => Ipv6PolicyForAuto(detected),
    };

    /// <summary>
    /// Изменения профиля, которые можно применить к работающей сессии без перезапуска: имя, реакция монитора, сам монитор,
    /// перехват ссылок, пояс/язык/регион (для браузера профиля и проверок), режим IPv6 (политика туннеля на лету).
    /// Прокси (адрес, логин, пароль) не меняется: для него нужен перезапуск профиля (см. SessionMatchesProxy).
    /// </summary>
    public void ApplyLiveProfileUpdate(Profile updated)
    {
        if (updated == null) return;
        var id = updated.Id;
        Session? s;
        bool nameChanged, linksChanged, startMonitor, healthCleared = false;
        Ipv6Policy? newPolicy = null;
        lock (_gate)
        {
            if (!_sessions.TryGetValue(id, out s) || s.Stopping) return;
            var p = s.Profile;
            nameChanged = !string.Equals(p.Name, updated.Name, StringComparison.Ordinal);
            linksChanged = p.RouteClaudeLinks != updated.RouteClaudeLinks;
            p.Name = updated.Name;
            p.ProxyGuard = updated.ProxyGuard;
            p.MonitorProxy = updated.MonitorProxy;
            p.RouteClaudeLinks = updated.RouteClaudeLinks;
            p.Timezone = updated.Timezone;
            p.Locale = updated.Locale;
            p.DetectedPlace = updated.DetectedPlace;
            p.DetectedCountry = updated.DetectedCountry;
            if (p.Ipv6Mode != updated.Ipv6Mode)
            {
                p.Ipv6Mode = updated.Ipv6Mode;
                // Живой результат проверки этой сессии важнее сохранённого.
                newPolicy = Ipv6PolicyFor(updated.Ipv6Mode, p.Ipv6Detected ?? updated.Ipv6Detected);
            }
            var running = _states.TryGetValue(id, out var st) && st.Kind == ProfileStateKind.Running;
            startMonitor = updated.MonitorProxy && !s.MonitorRunning && s.AppProcess != null && running;
            if (!updated.MonitorProxy && !s.MonitorRunning && _proxyHealth.Remove(id)) healthCleared = true;
        }
        if (newPolicy is { } policy)
        {
            try { s.Tunnel.SetIpv6Policy(policy); } catch { }
        }
        if (startMonitor) StartProxyMonitor(id, s, null);
        if (nameChanged)
        {
            var name = updated.Name;
            try { ProcessRegistry.Modify(id, e => e.ProfileName = name); } catch { }
        }
        if (linksChanged)
        {
            try { AssertActiveLinks(); } catch { }
            try { RestoreLinksIfIdle(); } catch { }
        }
        if (healthCleared || nameChanged || newPolicy != null) Changed?.Invoke();
    }

    private void StartProxyMonitor(Guid id, Session s, IPInfo? initialIpInfo)
    {
        // Один цикл на сессию: повторный вызов (Start + ApplyLiveProfileUpdate) ничего не делает.
        lock (_gate)
        {
            if (s.MonitorRunning || s.Stopping) return;
            s.MonitorRunning = true;
        }
        if (initialIpInfo != null)
        {
            var cc = Profile.IsValidCountryCode(initialIpInfo.Country) ? initialIpInfo.Country!.Trim().ToUpperInvariant() : null;
            SetHealth(id, ProxyHealth.Ok(initialIpInfo.Ip, cc, initialIpInfo.LatencyMs ?? 0));
        }
        else
        {
            SetHealth(id, ProxyHealth.Checking());
        }

        var token = s.MonitorCts.Token;
        s.MonitorTask = Task.Run(async () =>
        {
          bool handedOff = false;   // флаг MonitorRunning уже сброшен при выключении монитора — не трогать в finally
          try
          {
            int tickIndex = 0;
            int consecutiveFailures = 0;
            string? alertedCountry = null;
            bool alertedDead = false;
            var lastKnownIp = initialIpInfo?.Ip;
            var lastKnownCountry = initialIpInfo?.Country is { } c && Profile.IsValidCountryCode(c)
                ? c.Trim().ToUpperInvariant() : null;
            var prevUtc = DateTime.UtcNow;

            while (!token.IsCancellationRequested)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(30), token); }
                catch { break; }
                if (token.IsCancellationRequested || s.Stopping) break;

                // Монитор выключили в настройках работающего профиля (ApplyLiveProfileUpdate) — выходим.
                bool disabled = false;
                lock (_gate)
                {
                    if (!s.Profile.MonitorProxy)
                    {
                        s.MonitorRunning = false;
                        handedOff = true;
                        _proxyHealth.Remove(id);
                        disabled = true;
                    }
                }
                if (disabled) { Changed?.Invoke(); break; }

                var nowUtc = DateTime.UtcNow;
                if (nowUtc - prevUtc > TimeSpan.FromSeconds(45))
                    lock (_gate) { _lastWakeAt = nowUtc; }
                prevUtc = nowUtc;

                DateTime wake;
                lock (_gate) wake = _lastWakeAt;
                if (DateTime.UtcNow - wake < TimeSpan.FromSeconds(20))
                {
                    consecutiveFailures = 0;
                    continue;
                }

                if (!s.Tunnel.IsRunning && !s.IsRestartingTunnel)
                {
                    if (s.Profile.FirewallLock && s.Profile.ProxyGuard != ProxyGuardMode.StopOnDropOrCountryChange)
                    {
                        if (s.TryBeginTunnelRestart())
                        {
                            try
                            {
                                await s.Tunnel.RestartSamePort();
                                if (!s.Stopping)
                                    ProcessRegistry.Modify(id, e => e.SingboxPid = s.Tunnel.ProcessId);
                            }
                            catch (Exception ex)
                            {
                                if (!s.Stopping)
                                {
                                    TriggerKillSwitch(id, s, $"Локальный прокси не отвечает ({ex.Message}). Приложение «{s.Profile.Name}» остановлено (kill switch).");
                                    break;
                                }
                            }
                            finally { s.EndTunnelRestart(); }
                        }
                    }
                    else
                    {
                        TriggerKillSwitch(id, s, $"Локальный прокси остановился. Приложение «{s.Profile.Name}» остановлено (kill switch).");
                        break;
                    }
                }

                tickIndex++;
                var port = s.Tunnel.Port;
                var recovered = consecutiveFailures > 0;
                int ms;
                try
                {
                    ms = await NetCheck.HealthLatency(port);
                }
                catch (Exception ex)
                {
                    if (token.IsCancellationRequested || s.Stopping) break;
                    lock (_gate) wake = _lastWakeAt;
                    if (DateTime.UtcNow - wake < TimeSpan.FromSeconds(20))
                    {
                        consecutiveFailures = 0;
                        continue;
                    }
                    consecutiveFailures++;
                    var err = ex.Message;
                    if (consecutiveFailures < 3)
                    {
                        SetHealth(id, ProxyHealth.Degraded(consecutiveFailures, err));
                        if (consecutiveFailures == 1)
                            Emit($"Прокси профиля «{s.Profile.Name}» не отвечает: {err}");
                    }
                    else
                    {
                        SetHealth(id, ProxyHealth.Dead(err));
                        if (s.Profile.ProxyGuard == ProxyGuardMode.StopOnDropOrCountryChange)
                        {
                            TriggerKillSwitch(id, s, $"Прокси профиля «{s.Profile.Name}» недоступен ({err}). Приложение остановлено (kill switch).");
                            break;
                        }
                        if (!alertedDead)
                        {
                            alertedDead = true;
                            Emit($"Прокси профиля «{s.Profile.Name}» недоступен ({err}). Прямой трафик заблокирован брандмауэром.", important: true);
                        }
                    }
                    continue;
                }

                if (token.IsCancellationRequested || s.Stopping) break;
                consecutiveFailures = 0;
                alertedDead = false;

                // Раз в 15 минут (30 тиков): у прокси могли включить/выключить IPv6. Проверка — через временный
                // туннель без ограничений IPv6 (туннель сессии в DohStrict не пустил бы api6.ipify.org).
                if (tickIndex % 30 == 0 && s.Profile.Ipv6Mode == IPv6Mode.Auto)
                {
                    bool probed = false;
                    bool? has = null;
                    try
                    {
                        has = await Tunnel.WithEphemeral(s.Profile.Proxy, s.TunnelPassword, probePort => NetCheck.HasIPv6(probePort, token), token);
                        probed = true;
                    }
                    catch { }
                    if (token.IsCancellationRequested || s.Stopping) break;
                    if (probed)
                    {
                        Profile? snapshot = null;
                        lock (_gate)
                        {
                            if (s.Profile.Ipv6Mode == IPv6Mode.Auto)
                            {
                                try { s.Tunnel.SetIpv6Policy(Ipv6PolicyForAuto(has)); } catch { }
                                if (has.HasValue && s.Profile.Ipv6Detected != has)
                                {
                                    s.Profile.Ipv6Detected = has;
                                    snapshot = s.Profile.Clone();
                                }
                            }
                        }
                        if (snapshot != null) ProfileAutoUpdated?.Invoke(snapshot);
                    }
                }

                var needIpCheck = (tickIndex == 1 && lastKnownIp == null) || (tickIndex % 6 == 0) || recovered;
                if (needIpCheck)
                {
                    try
                    {
                        var info = await NetCheck.IpInfo(port, preferredSource: s.BaselineSource);
                        if (token.IsCancellationRequested || s.Stopping) break;
                        lastKnownIp = info.Ip;
                        var actual = info.Country is { } ic && Profile.IsValidCountryCode(ic)
                            ? ic.Trim().ToUpperInvariant() : null;
                        LiveIpUpdated?.Invoke(id, IPCheckResult.Evaluate(info, s.Profile));

                        var ipChanged = s.BaselineIp == null || string.IsNullOrEmpty(info.Ip)
                            || !string.Equals(info.Ip, s.BaselineIp, StringComparison.OrdinalIgnoreCase);

                        if (s.ExpectedCountry is { } expected && actual != null && actual != expected && ipChanged)
                        {
                            bool confirmed = false;
                            var confirmIp = info.Ip ?? "?";
                            var confirmCountry = actual;

                            if ((s.BaselineSource != null && info.Source != s.BaselineSource) || s.BaselineIp == null)
                            {
                                try
                                {
                                    var exSet = info.Source != null ? new HashSet<string> { info.Source } : null;
                                    var second = await NetCheck.IpInfo(port, excludingSources: exSet);
                                    if (second.Country is { } sc && Profile.IsValidCountryCode(sc))
                                    {
                                        var scc = sc.Trim().ToUpperInvariant();
                                        if (scc != expected)
                                        {
                                            confirmed = true;
                                            confirmCountry = scc;
                                            confirmIp = second.Ip ?? confirmIp;
                                        }
                                    }
                                }
                                catch { }
                            }
                            else
                            {
                                try { await Task.Delay(TimeSpan.FromSeconds(5), token); }
                                catch { break; }
                                if (token.IsCancellationRequested || s.Stopping) break;
                                try
                                {
                                    var second = await NetCheck.IpInfo(port, preferredSource: s.BaselineSource ?? info.Source);
                                    if (second.Country is { } sc && Profile.IsValidCountryCode(sc))
                                    {
                                        var scc = sc.Trim().ToUpperInvariant();
                                        if (scc != expected)
                                        {
                                            confirmed = true;
                                            confirmCountry = scc;
                                            confirmIp = second.Ip ?? confirmIp;
                                        }
                                    }
                                }
                                catch { }
                            }

                            if (confirmed)
                            {
                                SetHealth(id, ProxyHealth.CountryChanged(expected, confirmCountry, confirmIp));
                                if (s.Profile.ProxyGuard is ProxyGuardMode.StopOnCountryChange or ProxyGuardMode.StopOnDropOrCountryChange)
                                {
                                    TriggerKillSwitch(id, s, $"Страна IP прокси сменилась ({expected} → {confirmCountry}, IP {confirmIp}). Приложение «{s.Profile.Name}» остановлено (kill switch).");
                                    break;
                                }
                                if (alertedCountry != confirmCountry)
                                {
                                    alertedCountry = confirmCountry;
                                    Emit($"У профиля «{s.Profile.Name}» сменилась страна IP ({expected} → {confirmCountry}, IP {confirmIp}).", important: true);
                                }
                            }
                            else
                            {
                                lastKnownCountry = expected;
                                SetHealth(id, ProxyHealth.Ok(info.Ip, expected, ms));
                            }
                        }
                        else if (s.ExpectedCountry is { } exp && actual != null && actual != exp && !ipChanged)
                        {
                            // Выходной IP не изменился: другой GeoIP-провайдер расходится в базе — не срабатываем ложный kill switch.
                            alertedCountry = null;
                            lastKnownCountry = exp;
                            SetHealth(id, ProxyHealth.Ok(info.Ip, exp, ms));
                        }
                        else
                        {
                            alertedCountry = null;
                            if (actual != null) lastKnownCountry = actual;
                            if (s.ExpectedCountry == null && actual != null)
                            {
                                s.ExpectedCountry = actual;
                                s.BaselineIp = info.Ip;
                                s.BaselineSource = info.Source;
                            }
                            else if (s.BaselineIp == null && !string.IsNullOrEmpty(info.Ip))
                            {
                                s.BaselineIp = info.Ip;
                            }
                            SetHealth(id, ProxyHealth.Ok(info.Ip, actual ?? s.ExpectedCountry, ms));
                        }
                    }
                    catch
                    {
                        if (Health(id)?.Kind != ProxyHealthKind.CountryChanged)
                            SetHealth(id, ProxyHealth.Ok(lastKnownIp, lastKnownCountry ?? s.ExpectedCountry, ms));
                    }
                }
                else
                {
                    if (Health(id)?.Kind != ProxyHealthKind.CountryChanged)
                        SetHealth(id, ProxyHealth.Ok(lastKnownIp, lastKnownCountry ?? s.ExpectedCountry, ms));
                }
            }
          }
          finally
          {
            if (!handedOff) lock (_gate) s.MonitorRunning = false;
          }
        }, token);
    }

    // ---------- события ----------

    private void ObserveBackgroundTeardown(Guid id, Session s, Task t)
    {
        t.ContinueWith(done =>
        {
            if (done.IsFaulted)
                Emit($"Ошибка остановки профиля «{s.Profile.Name}»: {done.Exception?.GetBaseException().Message}");
        }, TaskScheduler.Default);
    }

    private void TriggerKillSwitch(Guid id, Session s, string reason)
    {
        if (!s.TryBeginStop()) return;
        try { s.MonitorCts.Cancel(); } catch { }
        JobProcess? appProc, browserProc;
        lock (_gate) { appProc = s.AppProcess; browserProc = s.Browser; }
        appProc?.KillAll();
        browserProc?.KillAll();
        SetState(id, ProfileState.StoppingState);
        Emit(reason, important: true);
        ObserveBackgroundTeardown(id, s, Task.Run(async () =>
        {
            await Teardown(id, s);
            SetState(id, ProfileState.Failed(reason));
        }));
    }

    /// <summary>Перезапуск локального прокси при сбое (если включён брандмауэр), иначе kill switch.</summary>
    private void TunnelDied(Guid id, int code)
    {
        Session? s;
        lock (_gate) _sessions.TryGetValue(id, out s);
        if (s == null || s.Stopping || s.AppProcess == null || s.IsRestartingTunnel) return;

        if (s.Profile.FirewallLock && s.Profile.ProxyGuard != ProxyGuardMode.StopOnDropOrCountryChange)
        {
            if (!s.TryBeginTunnelRestart()) return;
            Emit($"Локальный прокси профиля «{s.Profile.Name}» остановился (код {code}), перезапускаю…");
            _ = Task.Run(async () =>
            {
                try
                {
                    await s.Tunnel.RestartSamePort();
                    if (s.Stopping) return;
                    ProcessRegistry.Modify(id, e => e.SingboxPid = s.Tunnel.ProcessId);
                    Emit($"Локальный прокси профиля «{s.Profile.Name}» перезапущен (порт {s.Tunnel.Port})");
                }
                catch (Exception ex)
                {
                    if (!s.Stopping)
                        TriggerKillSwitch(id, s, $"Локальный прокси остановился (код {code}), перезапуск не удался ({ex.Message}). Приложение «{s.Profile.Name}» остановлено (kill switch).");
                }
                finally { s.EndTunnelRestart(); }
            });
            return;
        }

        TriggerKillSwitch(id, s, $"Локальный прокси остановился (код {code}). Приложение «{s.Profile.Name}» остановлено (kill switch).");
    }

    private void AppExited(Guid id, int code)
    {
        Session? s;
        JobProcess? proc;
        lock (_gate)
        {
            _sessions.TryGetValue(id, out s);
            proc = s?.AppProcess;
        }
        if (s == null || proc == null || !s.TryBeginStop()) return;
        var quick = DateTime.Now - proc.StartedAt < TimeSpan.FromSeconds(5);
        SetState(id, ProfileState.StoppingState);
        ObserveBackgroundTeardown(id, s, Task.Run(async () =>
        {
            await Teardown(id, s);
            if (quick && code != 0)
            {
                var msg = $"Приложение завершилось сразу после запуска (код {code}). Лог: {Paths.AppLog(id.ToString().ToUpperInvariant())}";
                SetState(id, ProfileState.Failed(msg));
                Emit(msg);
            }
            else SetState(id, ProfileState.Stopped);
        }));
    }

    // ---------- остановка ----------

    public Task Stop(Guid id) => StopInternal(id, releaseTimeZone: true);

    private async Task StopInternal(Guid id, bool releaseTimeZone)
    {
        RegistryEntry? ext;
        Session? s;
        ProfileState? cur;
        CancellationTokenSource? startCts;
        lock (_gate)
        {
            _external.TryGetValue(id, out ext);
            _sessions.TryGetValue(id, out s);
            _states.TryGetValue(id, out cur);
            _startCts.TryGetValue(id, out startCts);
        }
        if (ext != null)
        {
            File.WriteAllText(Paths.StopRequest(id), "");     // просим владельца сессии
            return;
        }
        if (s != null)
        {
            if (!s.TryBeginStop()) return;
            s.SkipIndividualTzRelease = !releaseTimeZone;
            lock (_gate) _startingCancelled.Add(id);
            try { startCts?.Cancel(); } catch { }
            try { s.MonitorCts.Cancel(); } catch { }
            SetState(id, ProfileState.StoppingState);
            JobProcess? app;
            lock (_gate) app = s.AppProcess;
            if (app is { IsRunning: true })
            {
                app.RequestClose();
                for (int i = 0; i < 50 && app.IsRunning; i++) await Task.Delay(100);
            }
            await Teardown(id, s);
            SetState(id, ProfileState.Stopped);
            return;
        }
        if (cur?.Kind == ProfileStateKind.Starting)
        {
            lock (_gate) _startingCancelled.Add(id);
            try { startCts?.Cancel(); } catch { }
            SetState(id, ProfileState.StoppingState);
        }
    }

    public async Task StopAll()
    {
        List<(Guid Id, Session Session)> sessions;
        bool hadAnyTz;
        lock (_gate)
        {
            sessions = _sessions.Select(kv => (kv.Key, kv.Value)).ToList();
            hadAnyTz = _sessions.Values.Any(s => s.Profile.TimeZoneMode == TimeZoneMode.System);
        }
        var tasks = new List<Task>(sessions.Count);
        foreach (var (id, s) in sessions)
        {
            if (!s.Stopping)
                tasks.Add(StopInternal(id, releaseTimeZone: false));
            else
                tasks.Add(s.TeardownDone.Task);
        }
        await Task.WhenAll(tasks);
        if (hadAnyTz) await Task.Run(() => SystemTimeZone.Release(Guid.Empty));
    }

    /// <summary>Экстренная синхронная остановка при завершении сеанса Windows.</summary>
    public void ForceStopAllSynchronous()
    {
        List<(Guid Id, Session Session)> list;
        List<JobProcess> extBrowsers;
        lock (_gate)
        {
            list = _sessions.Select(kv => (kv.Key, kv.Value)).ToList();
            extBrowsers = _externalBrowsers.Values.ToList();
            _externalBrowsers.Clear();
            foreach (var cts in _startCts.Values) try { cts.Cancel(); } catch { }
        }
        foreach (var (_, b) in list.Select(x => (x.Id, x.Session)))
        {
            b.TryBeginStop();
            try { b.MonitorCts.Cancel(); } catch { }
            try { b.AppProcess?.KillAll(); } catch { }
            try { b.Browser?.KillAll(); } catch { }
            try { b.Tunnel.KillSynchronously(); } catch { }
        }
        foreach (var jb in extBrowsers) try { jb.KillAll(); jb.Dispose(); } catch { }
        foreach (var (id, s) in list)
        {
            try { ProcessRegistry.Remove(id); } catch { }
            try { Paths.TryDelete(Paths.ConfigFile(id.ToString().ToUpperInvariant())); } catch { }
            try { Paths.TryDelete(Paths.StopRequest(id)); } catch { }
            try { s.AppProcess?.Dispose(); s.Browser?.Dispose(); } catch { }
        }
        try { SystemTimeZone.RestoreOriginal(); } catch { }
        // Обработчики claude:// / codex:// / antigravity:// — исходным приложениям, если схему не держит другой супервизор.
        foreach (var scheme in ClaudeLinks.Schemes)
        {
            try { if (!ClaudeLinks.RunningForScheme(scheme).Any()) ClaudeLinks.RestoreScheme(scheme); } catch { }
        }
    }

    public bool BringToFront(Guid id)
    {
        Session? s;
        lock (_gate) _sessions.TryGetValue(id, out s);
        if (s?.AppProcess is { IsRunning: true } p) return p.BringToFront();
        if (ProcessRegistry.Entry(id) is { AppPid: { } pid })
        {
            var wins = Native.TopWindows(new HashSet<int> { pid });
            if (wins.Count > 0) { Native.ShowWindow(wins[0], Native.SW_RESTORE); return Native.SetForegroundWindow(wins[0]); }
        }
        return false;
    }

    /// <summary>Добивает процессы профиля (весь job), останавливает локальный прокси, возвращает пояс и обработчик ссылок.</summary>
    private async Task Teardown(Guid id, Session s)
    {
        bool hadTz = false;
        try
        {
            try { s.MonitorCts.Cancel(); } catch { }
            SetHealth(id, null);
            JobProcess? appProc, browserProc, extBrowser = null;
            lock (_gate)
            {
                appProc = s.AppProcess;
                browserProc = s.Browser;
                s.Browser = null;
                if (_externalBrowsers.TryGetValue(id, out extBrowser)) _externalBrowsers.Remove(id);
            }
            try { appProc?.KillAll(); } catch { }
            try { browserProc?.KillAll(); } catch { }
            try { extBrowser?.KillAll(); } catch { }
            try { await s.Tunnel.Stop(); } catch { }
            try { appProc?.Dispose(); } catch { }
            try { browserProc?.Dispose(); } catch { }
            try { extBrowser?.Dispose(); } catch { }
            Paths.TryDelete(Paths.ConfigFile(id.ToString().ToUpperInvariant()));
            Paths.TryDelete(Paths.StopRequest(id));
            try
            {
                hadTz = ProcessRegistry.Entry(id)?.SystemTimeZone != null;
                ProcessRegistry.Remove(id);
            }
            catch { }
        }
        finally
        {
            lock (_gate)
            {
                if (_sessions.TryGetValue(id, out var cur) && ReferenceEquals(cur, s))
                    _sessions.Remove(id);
                if (_startCts.TryGetValue(id, out var cts))
                {
                    _startCts.Remove(id);
                    try { cts.Cancel(); cts.Dispose(); } catch { }
                }
            }
            if (hadTz && !s.SkipIndividualTzRelease)
            {
                try { await Task.Run(() => SystemTimeZone.Release(id)); } catch { }
            }
            try { RestoreLinksIfIdle(); } catch { }
            Changed?.Invoke();
            s.TeardownDone.TrySetResult();
        }
    }

    public List<string> CleanupOrphans() => ProcessRegistry.CleanupOrphans();
}
