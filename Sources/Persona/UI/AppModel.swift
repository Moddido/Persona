import AppKit
import Observation
import PersonaProxy
import ServiceManagement
import UserNotifications

enum DetailTab: String, CaseIterable, Identifiable {
    case settings = "Настройки"
    case leaks = "Проверка и утечки"
    var id: String { rawValue }
}

@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()

    let store = ProfileStore()
    let runtime = RuntimeManager(kind: "gui")

    var selection: UUID?
    var tab: DetailTab = .settings
    var themeMode: AppThemeMode = ThemeManager.loadMode()
    var showNewProfileSheet: Bool = false
    var showSetupSheet: Bool = false
    var pendingLaunchProfileID: UUID?
    var setupCompleted: Bool = UserDefaults.standard.bool(forKey: "persona.setupCompleted.v1")
    @ObservationIgnored private var initialSetupPrompted = false
    @ObservationIgnored private var pendingStartChecks: Set<UUID> = []

    var ipResults: [UUID: IPCheckResult] = [:]
    var checking: Set<UUID> = []
    /// Живые проверки прокси (протокол, задержка, IP, регион) — привязаны к параметрам, с которыми проверяли.
    var proxyChecks: [UUID: ProxyCheckRecord] = [:]
    @ObservationIgnored private var proxyCheckGeneration: [UUID: Int] = [:]
    var loginItemEnabled = false
    /// Перехват https работает прямо сейчас (Persona — посредник для ссылок).
    var linkRouting = false
    var linkRoutingBusy = false
    /// Перехват включали, но ссылки забрал другой браузер.
    var linkRoutingLost = false
    var fallbackBrowser: URL = LinkRouter.fallbackBrowser
    var browserCandidates: [URL] = []
    @ObservationIgnored private var linkRoutingTarget: Bool?
    @ObservationIgnored private var linkRoutingFailure: String?
    @ObservationIgnored private var linkWatchTask: Task<Void, Never>?
    var firewallConfigured = Firewall.isConfigured
    var firewallHealth: FirewallHealth = Firewall.inspectHealth(lastProbe: nil)
    var firewallBusy = false
    var firewallBusyLabel: String?
    var macHostName: String = SystemHostName.currentOsHostname()
    var macHostNameIsNeutral: Bool = SystemHostName.isNeutral(SystemHostName.currentOsHostname())
    var hasSavedMacHostName: Bool = SystemHostName.savedOriginal != nil
    var hostNameBusy = false

    @ObservationIgnored var hasUnsavedChanges = false
    @ObservationIgnored var dirtyProfileName = ""
    @ObservationIgnored var activeEditorID: UUID?
    @ObservationIgnored var saveCurrentDraft: (() -> Void)?

    func cycleThemeMode() {
        let next: AppThemeMode
        switch themeMode {
        case .system: next = .dark
        case .dark: next = .light
        case .light: next = .system
        }
        setThemeMode(next)
    }

    func setThemeMode(_ mode: AppThemeMode, persist: Bool = true) {
        themeMode = mode
        if persist { ThemeManager.saveMode(mode) }
        ThemeManager.applyAppAppearance(mode)
    }

    func refreshFirewallStatus() {
        firewallConfigured = Firewall.isConfigured
        firewallHealth = Firewall.inspectHealth(lastProbe: runtime.lastFirewallProbe)
    }

    func setupFirewall() async {
        guard !firewallBusy else { return }
        firewallBusy = true
        firewallBusyLabel = "Применяем правила pf и persona-gate…"
        runtime.recordFirewallProbe(nil)
        defer { firewallBusy = false; firewallBusyLabel = nil; refreshFirewallStatus() }
        do {
            try await Firewall.install()
            runtime.lastEvent = "Защита настроена: копии приложений ходят только через прокси"
            let pr = try await Task.detached { try Firewall.probe() }.value
            runtime.recordFirewallProbe(pr)
        } catch {
            runtime.lastEvent = "Защита: \(error.localizedDescription)"
        }
    }

    func removeFirewall() async {
        guard !firewallBusy else { return }
        let locked = runtime.lockedSessionCount
        if locked > 0 {
            let alert = NSAlert()
            alert.messageText = "Остановить защищённые профили и удалить защиту (pf)?"
            alert.informativeText = "Сейчас запущено профилей с блокировкой pf: \(locked). Без правил pf они смогут выходить в сеть мимо прокси, поэтому Persona остановит их перед удалением."
            alert.addButton(withTitle: "Остановить и удалить")
            alert.addButton(withTitle: "Отмена")
            NSApp.activate(ignoringOtherApps: true)
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            await runtime.stopAll()
        }
        firewallBusy = true
        firewallBusyLabel = "Удаляем правила pf…"
        defer { firewallBusy = false; firewallBusyLabel = nil; refreshFirewallStatus() }
        do {
            try await Firewall.uninstall()
            runtime.recordFirewallProbe(nil)
            runtime.lastEvent = "Защита (pf) удалена"
        } catch {
            runtime.lastEvent = "Защита: \(error.localizedDescription)"
        }
    }

    func probeFirewall(silent: Bool = false) async {
        guard !firewallBusy else { return }
        firewallBusy = true
        firewallBusyLabel = "Проверяем правила pf…"
        defer { firewallBusy = false; firewallBusyLabel = nil; refreshFirewallStatus() }
        guard Firewall.isConfigured else {
            runtime.recordFirewallProbe(nil)
            return
        }
        do {
            let pr = try await Task.detached { try Firewall.probe() }.value
            runtime.recordFirewallProbe(pr)
            if !silent {
                if !pr.loopbackOpen || !pr.udpBlocked || !pr.tcpBlocked || !pr.tcp6Blocked {
                    runtime.lastEvent = "Проверка pf: прямые соединения не блокируются — переустановите защиту"
                } else if !pr.verifiable {
                    runtime.lastEvent = "Проверка pf: 1.1.1.1 недоступен в сети для контрольной проверки"
                } else {
                    runtime.lastEvent = "Проверка pf: защита активна (TCP/UDP/IPv6 закрыты, loopback открыт)"
                }
            }
        } catch {
            runtime.recordFirewallProbe(nil)
            if !silent {
                runtime.lastEvent = "Проверка pf: \(error.localizedDescription)"
            }
        }
    }

    func refreshHostName() {
        let host = SystemHostName.currentOsHostname()
        macHostName = host
        macHostNameIsNeutral = SystemHostName.isNeutral(host)
        hasSavedMacHostName = SystemHostName.savedOriginal != nil
    }

    private func awaitUpdatedHostName(previous: String) async {
        for _ in 0..<12 {
            let current = SystemHostName.currentOsHostname()
            if current != previous { break }
            try? await Task.sleep(for: .milliseconds(200))
        }
        refreshHostName()
    }

    func setNeutralMacHostName() async {
        let before = macHostName
        hostNameBusy = true
        defer { hostNameBusy = false; refreshHostName() }
        do {
            try await SystemHostName.applyNeutral()
            await awaitUpdatedHostName(previous: before)
            runtime.lastEvent = "Имя Mac изменено на \(macHostName)"
        } catch {
            runtime.lastEvent = "Имя Mac: \(error.localizedDescription)"
        }
    }

    func restoreMacHostName() async {
        let before = macHostName
        hostNameBusy = true
        defer { hostNameBusy = false; refreshHostName() }
        do {
            try await SystemHostName.restoreOriginal()
            await awaitUpdatedHostName(previous: before)
            runtime.lastEvent = "Исходное имя Mac восстановлено (\(macHostName))"
        } catch {
            runtime.lastEvent = "Имя Mac: \(error.localizedDescription)"
        }
    }

    private init() {
        runtime.notify = { title, body in AppModel.postNotification(title: title, body: body) }
        runtime.onProfileAutoUpdated = { [weak self] p in
            guard let self, var cur = self.store.profile(id: p.id) else { return }
            cur.timezone = p.timezone
            cur.locale = p.locale
            cur.detectedPlace = p.detectedPlace
            cur.ipv6Detected = p.ipv6Detected
            self.store.upsert(cur)
        }
        runtime.onProfileIPv6Detected = { [weak self] id, detected in
            guard let self, var cur = self.store.profile(id: id), cur.ipv6Detected != detected else { return }
            cur.ipv6Detected = detected
            self.store.upsert(cur)
        }
        runtime.onLiveIPUpdated = { [weak self] id, result in self?.ipResults[id] = result }
        runtime.onFirewallStateUpdated = { [weak self] in self?.refreshFirewallStatus() }
        loginItemEnabled = SMAppService.mainApp.status == .enabled
    }

    func bootstrap() {
        _ = SystemLimits.raiseFileDescriptorLimit()
        SystemLimits.ignoreSIGPIPE()
        ThemeManager.applyAppAppearance(themeMode)

        let cleaned = runtime.cleanupOrphans()
        if !cleaned.isEmpty {
            Self.postNotification(title: "Persona", body: "Остановлены «осиротевшие» процессы: \(cleaned.joined(separator: ", "))")
        }
        runtime.startMonitoring()
        if runtime.activeLinkBundleIDs.isEmpty {
            AppLinkRouter.syncAll(activeBundleIDs: [])
        }
        if Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
        if selection == nil { selection = store.profiles.first?.id }
        refreshLinkRouting()
        browserCandidates = LinkRouter.browserCandidates()
        startLinkWatch()
        AppUpdates.shared.startAutoCheck()
        refreshFirewallStatus()
        refreshHostName()
        if Firewall.isConfigured && ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT"] == nil {
            if !Firewall.gateReady || !setupCompleted {
                evaluateStartupSetupPrompt()
            }
            Task {
                await probeFirewall(silent: true)
                evaluateStartupSetupPrompt()
            }
        } else if ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT"] == nil {
            evaluateStartupSetupPrompt()
        }
    }

    // MARK: - Предзапусковая настройка защиты

    func markSetupCompleted() {
        setupCompleted = true
        UserDefaults.standard.set(true, forKey: "persona.setupCompleted.v1")
    }

    func needsFirewallSetup(for profile: Profile) -> Bool {
        guard profile.useFirewallLock else { return false }
        switch firewallHealth {
        case .active:
            return false
        case .notInstalled, .degraded:
            return true
        case .unverifiable:
            if let pr = runtime.lastFirewallProbe,
               pr.loopbackOpen && pr.udpBlocked && pr.tcpBlocked && pr.tcp6Blocked {
                return false
            }
            return true
        }
    }

    func canLaunchNow(_ profile: Profile) -> Bool {
        !needsFirewallSetup(for: profile) && setupCompleted
    }

    func openSetup(forPending profileID: UUID? = nil) {
        pendingLaunchProfileID = profileID
        refreshFirewallStatus()
        refreshHostName()
        refreshLinkRouting()
        browserCandidates = LinkRouter.browserCandidates()
        showSetupSheet = true
        WindowOpener.showProfiles()
    }

    func evaluateStartupSetupPrompt() {
        guard ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT"] == nil else { return }
        guard !LinkRouter.launchedForURL else { return }
        guard !initialSetupPrompted else { return }
        let isDegraded: Bool = {
            if case .degraded = firewallHealth { return true }
            return false
        }()
        if !setupCompleted || firewallHealth == .notInstalled || isDegraded {
            initialSetupPrompted = true
            showSetupSheet = true
        } else if firewallHealth == .active {
            initialSetupPrompted = true
        }
    }

    func requestStart(_ profile: Profile) {
        guard !pendingStartChecks.contains(profile.id) else { return }
        pendingStartChecks.insert(profile.id)
        Task {
            defer { pendingStartChecks.remove(profile.id) }
            if runtime.state(for: profile.id).isActive || runtime.isRunning(profile.id) { return }
            refreshFirewallStatus()
            refreshHostName()
            refreshLinkRouting()
            if profile.useFirewallLock && firewallConfigured && runtime.lastFirewallProbe == nil {
                await probeFirewall(silent: true)
            }
            if !canLaunchNow(profile) {
                openSetup(forPending: profile.id)
                return
            }
            guard await confirmLinkRouting(for: profile) else { return }
            // Пока ждали ответа, профиль могли изменить, удалить или запустить: берём свежую версию.
            guard let fresh = store.profile(id: profile.id), !runtime.state(for: fresh.id).isActive else { return }
            guard canLaunchNow(fresh) else {
                openSetup(forPending: fresh.id)
                return
            }
            await runtime.start(fresh)
        }
    }

    func completeSetupAndLaunchPending() {
        markSetupCompleted()
        let pendingID = pendingLaunchProfileID
        pendingLaunchProfileID = nil
        showSetupSheet = false
        if let pendingID, let p = store.profile(id: pendingID), !needsFirewallSetup(for: p) {
            requestStart(p)
        }
    }

    func saveAndApplyLive(_ profile: Profile) {
        store.upsert(profile)
        Task { await runtime.applyLiveProfileUpdate(profile) }
    }

    // MARK: - Перехват ссылок (http/https)

    /// Возвращает текст ошибки или nil, если всё получилось.
    @discardableResult
    func setLinkRouting(_ on: Bool) async -> String? {
        if linkRoutingBusy {
            let sameRequest = linkRoutingTarget == on
            while linkRoutingBusy { try? await Task.sleep(for: .milliseconds(200)) }
            // Тот же запрос уже выполнен: берём его итог, чтобы после отказа не открыть второе окно macOS подряд.
            if sameRequest { return linkRoutingFailure }
        }
        if LinkRouter.wanted == on, LinkRouter.isDefaultBrowser == on {
            syncLinkRoutingState()
            return nil
        }
        var failure: String?
        linkRoutingBusy = true
        linkRoutingTarget = on
        runtime.lastEvent = "Подтвердите смену браузера по умолчанию в окне macOS."
        defer { linkRoutingBusy = false }
        do {
            try await LinkRouter.setEnabled(on)
            if on { UserDefaults.standard.removeObject(forKey: Self.skipLinkWarningKey) }
            runtime.lastEvent = on
                ? "Перехват ссылок включён. Обычные ссылки открываются в «\(LinkRouter.browserName(LinkRouter.fallbackBrowser))»."
                : "Перехват ссылок выключен. Браузер по умолчанию: «\(LinkRouter.currentDefaultBrowserName)»."
        } catch {
            failure = (on ? "Перехват ссылок не включён: " : "Перехват ссылок не выключен: ") + error.localizedDescription
            runtime.lastEvent = failure
        }
        linkRoutingFailure = failure
        syncLinkRoutingState()
        return failure
    }

    func chooseFallbackBrowser(_ url: URL) {
        LinkRouter.chooseFallbackBrowser(url)
        fallbackBrowser = LinkRouter.fallbackBrowser
    }

    private static let linkWasActiveKey = "linkRoutingWasActive"

    /// Сверяет состояние с macOS и один раз предупреждает, если перехват работал и пропал
    /// (в том числе пока Persona была закрыта).
    func refreshLinkRouting() {
        guard !linkRoutingBusy else { return }
        LinkRouter.adoptIfDefault()
        syncLinkRoutingState()
    }

    private func syncLinkRoutingState() {
        let now = LinkRouter.enabled
        let lost = LinkRouter.wanted && !now
        if linkRouting != now { linkRouting = now }
        if linkRoutingLost != lost { linkRoutingLost = lost }
        let browser = LinkRouter.fallbackBrowser
        if fallbackBrowser != browser { fallbackBrowser = browser }

        let d = UserDefaults.standard
        let wasActive = d.bool(forKey: Self.linkWasActiveKey)
        if wasActive != now { d.set(now, forKey: Self.linkWasActiveKey) }
        guard wasActive, lost else { return }
        let msg = "Браузером по умолчанию стал «\(LinkRouter.currentDefaultBrowserName)». Ссылки входа из профилей откроются в нём без прокси. Включите перехват снова в меню Persona."
        runtime.lastEvent = msg
        Self.postNotification(title: "Persona: перехват ссылок отключился", body: msg)
    }

    /// Другой браузер может забрать ссылки в любой момент (Safari предлагает это сам), поэтому следим постоянно.
    private func startLinkWatch() {
        guard linkWatchTask == nil, ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT"] == nil else { return }
        linkWatchTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard let self else { return }
                self.refreshLinkRouting()
            }
        }
    }

    private static let skipLinkWarningKey = "skipLinkRoutingWarning"

    /// Перед запуском профиля предупреждает, что ссылки входа уйдут мимо прокси. false = запуск отменён.
    private func confirmLinkRouting(for profile: Profile) async -> Bool {
        if let app = try? AppInfo.load(path: profile.appPath), LaunchSpec.engine(of: app) == .chromeBrowser { return true }
        var failure: String?
        while true {
            refreshLinkRouting()
            if linkRouting || UserDefaults.standard.bool(forKey: Self.skipLinkWarningKey) { return true }
            let browser = LinkRouter.currentDefaultBrowserName
            let regular = LinkRouter.browserName(LinkRouter.browserToRemember)
            let text = (failure.map { $0 + "\n\n" } ?? "")
                + "Сейчас ссылка входа из «\(profile.name)» откроется в «\(browser)» с вашим реальным IP.\n\n"
                + "Если включить перехват, macOS попросит подтвердить смену браузера по умолчанию на Persona. "
                + "Обычные ссылки по-прежнему будут открываться в «\(regular)», а ссылки из профилей — в браузере профиля через прокси."
            let (response, skip) = await Self.runAlert(
                title: "Перехват ссылок не работает", text: text,
                buttons: ["Включить перехват", "Запустить без перехвата", "Отмена"],
                suppression: "Больше не предупреждать")
            switch response {
            case .alertFirstButtonReturn:
                failure = await setLinkRouting(true)
            case .alertSecondButtonReturn:
                if skip { UserDefaults.standard.set(true, forKey: Self.skipLinkWarningKey) }
                return true
            default:
                return false
            }
        }
    }

    /// Модальное окно вне главной очереди dispatch: пока оно открыто, kill switch других профилей продолжает работать.
    static func runAlert(title: String, text: String, buttons: [String],
                         suppression: String? = nil) async -> (NSApplication.ModalResponse, Bool) {
        await withCheckedContinuation { cont in
            RunLoop.main.perform(inModes: [.common]) {
                MainActor.assumeIsolated {
                    NSApp.activate(ignoringOtherApps: true)
                    let alert = NSAlert()
                    alert.messageText = title
                    alert.informativeText = text
                    for b in buttons { alert.addButton(withTitle: b) }
                    if let suppression {
                        alert.showsSuppressionButton = true
                        alert.suppressionButton?.title = suppression
                    }
                    let r = alert.runModal()
                    cont.resume(returning: (r, alert.suppressionButton?.state == .on))
                }
            }
        }
    }

    // MARK: - действия

    func launchFromShortcut(_ id: UUID) {
        guard let profile = store.profile(id: id) else {
            runtime.lastEvent = "Ярлык ссылается на удалённый профиль"
            Self.postNotification(title: "Persona", body: "Профиль этого ярлыка удалён. Удалите ярлык.")
            return
        }
        if runtime.bringToFront(id) { return }
        guard !runtime.state(for: id).isActive else { return }
        requestStart(profile)
    }

    func createShortcut(_ profile: Profile) {
        do {
            let url = try Shortcut.create(for: profile)
            NSWorkspace.shared.activateFileViewerSelecting([url])
            runtime.lastEvent = "Ярлык создан: \(url.path). Его можно перетащить в Dock."
        } catch {
            runtime.lastEvent = "Ярлык не создан: \(error.localizedDescription)"
        }
    }

    func toggle(_ profile: Profile) {
        if runtime.state(for: profile.id).isActive || runtime.isRunning(profile.id) {
            Task { await runtime.stop(profile.id) }
        } else {
            requestStart(profile)
        }
    }

    func openProfileBrowser(_ profile: Profile) {
        guard let port = runtime.activePort(for: profile.id) else {
            runtime.lastEvent = "Сначала запустите профиль"
            return
        }
        Task {
            do {
                let targetURL: URL
                if let app = try? AppInfo.load(path: profile.appPath) {
                    targetURL = LaunchSpec.defaultBrowserURL(for: app)
                } else {
                    targetURL = URL(string: "https://ipinfo.io")!
                }
                try await runtime.openInProfileBrowser(targetURL, profile: profile, port: port)
            } catch {
                runtime.lastEvent = "Браузер профиля: \(error.localizedDescription)"
            }
        }
    }

    func openProfileLog(_ profile: Profile) {
        let appLog = Paths.appLog(profile.id.uuidString)
        let proxyLog = Paths.proxyLog(profile.id.uuidString)
        let fm = FileManager.default
        let target = fm.fileExists(atPath: appLog.path) ? appLog : proxyLog
        guard fm.fileExists(atPath: target.path) else {
            runtime.lastEvent = "Логов пока нет — профиль ещё не запускался"
            return
        }
        NSWorkspace.shared.open(target)
    }

    func checkIP(_ profile: Profile, password: String? = nil) async {
        let id = profile.id
        guard !checking.contains(id) else { return }
        checking.insert(id)
        defer { checking.remove(id) }
        do {
            let info: IPInfo
            let pw = password ?? profile.proxy.password
            if let port = runtime.activePort(for: id),
               runtime.sessionMatchesProxy(id: id, proxy: profile.proxy, password: pw) {
                info = try await NetCheck.ipInfo(port: port)
            } else {
                info = try await Tunnel.withEphemeralAbortable(proxy: profile.proxy, password: pw) { port, shouldAbort in
                    try await NetCheck.ipInfo(port: port, shouldAbort: shouldAbort)
                }
            }
            ipResults[id] = IPCheckResult.evaluate(info: info, profile: profile)
        } catch {
            ipResults[id] = IPCheckResult(info: nil, error: error.localizedDescription, warnings: [])
        }
    }

    /// Живая проверка прокси (с автоопределением SOCKS5/HTTP, если тип не был указан явно).
    /// Возвращает nil, если за время проверки для этого профиля запустили новую (результат устарел).
    @discardableResult
    func verifyProxy(for id: UUID, proxy: ProxyConfig, password: String, schemeExplicit: Bool) async -> Result<ProxyVerification, ProxyVerifyFailure>? {
        let gen = (proxyCheckGeneration[id] ?? 0) + 1
        proxyCheckGeneration[id] = gen
        var keyed = proxy
        keyed.host = keyed.host.trimmingCharacters(in: .whitespacesAndNewlines)
        keyed.username = keyed.username.trimmingCharacters(in: .whitespacesAndNewlines)
        keyed.password = password
        proxyChecks[id] = ProxyCheckRecord(state: .checking, configKey: ProxyCheckRecord.key(keyed))
        checking.insert(id)
        let result = await ProxyVerifier.verify(proxy: keyed, password: password, schemeExplicit: schemeExplicit)
        guard proxyCheckGeneration[id] == gen else { return nil }
        checking.remove(id)
        switch result {
        case .success(let v):
            var adopted = keyed
            adopted.type = v.type
            proxyChecks[id] = ProxyCheckRecord(state: .success(v), configKey: ProxyCheckRecord.key(adopted))
        case .failure(let f):
            if f.code == .cancelled {
                proxyChecks.removeValue(forKey: id)
            } else {
                proxyChecks[id] = ProxyCheckRecord(state: .failure(f), configKey: ProxyCheckRecord.key(keyed))
                ipResults[id] = IPCheckResult(info: nil, error: [f.message, f.hint].compactMap { $0 }.joined(separator: " "), warnings: [])
            }
        }
        return result
    }

    /// Применяет успешную проверку к сохранённому профилю (рабочий протокол, IPv6, регион при авто-режиме).
    func adoptVerification(_ v: ProxyVerification, forStoredProfile id: UUID) {
        guard var p = store.profile(id: id) else { return }
        // Пока шла фоновая проверка, прокси профиля могли поменять — тогда результат уже не про него.
        var probe = p.proxy
        probe.type = v.type
        guard proxyChecks[id]?.configKey == ProxyCheckRecord.key(probe) else { return }
        p.proxy.type = v.type
        if p.autoFromProxy { _ = CountryMap.apply(v.info, to: &p) }
        if let v6 = v.ipv6 { p.ipv6Detected = v6 }
        store.upsert(p)
        ipResults[id] = IPCheckResult.evaluate(info: v.info, profile: p)
    }

    func forgetProxyCheck(_ id: UUID) {
        proxyCheckGeneration[id] = (proxyCheckGeneration[id] ?? 0) + 1
        proxyChecks.removeValue(forKey: id)
        checking.remove(id)
    }

    func autodetect(proxy: ProxyConfig, password: String) async throws -> (info: IPInfo, timezone: String?, locale: String?) {
        let info = try await Tunnel.withEphemeralAbortable(proxy: proxy, password: password) { port, shouldAbort in
            try await NetCheck.ipInfo(port: port, shouldAbort: shouldAbort)
        }
        let tz = info.timezone.flatMap { TimeZone(identifier: $0) != nil ? $0 : nil }
        let loc = info.country.flatMap { CountryMap.locale(forCountry: $0) }
        return (info, tz, loc)
    }

    func setLoginItem(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            runtime.lastEvent = "Автозапуск: \(error.localizedDescription)"
        }
        loginItemEnabled = SMAppService.mainApp.status == .enabled
    }

    func confirmTerminate() -> NSApplication.TerminateReply {
        var proceed = false
        ProfilesWindow.confirmUnsavedIfNeeded { proceed = true }
        guard proceed else { return .terminateCancel }
        guard runtime.hasLocalSessions else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = "Остановить запущенные профили?"
        alert.informativeText = "Запущено профилей: \(runtime.runningCount). Без Persona kill switch не работает, поэтому приложения и прокси-мосты будут остановлены."
        alert.addButton(withTitle: "Остановить и выйти")
        alert.addButton(withTitle: "Отмена")
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return .terminateCancel }
        Task {
            await runtime.stopAll()
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    nonisolated static func postNotification(title: String, body: String) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req)
    }
}
