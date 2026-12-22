import AppKit
import Darwin
import Foundation
import Observation
import PersonaProxy

enum ProfileState: Equatable, Sendable {
    case stopped
    case starting(String)
    case running
    case stopping
    case failed(String)

    var isActive: Bool {
        switch self {
        case .starting, .running, .stopping: return true
        default: return false
        }
    }
}

enum ProxyHealth: Equatable, Sendable {
    case checking
    case ok(ip: String?, country: String?, latencyMs: Int, checkedAt: Date)
    case degraded(failures: Int, error: String, checkedAt: Date)
    case countryChanged(expected: String, actual: String, ip: String, checkedAt: Date)
    case dead(error: String, checkedAt: Date)
}

struct UpstreamRouteInfo: Equatable, Sendable {
    var interfaceName: String?
    var localIP: String?
    var isVPN: Bool {
        guard let name = interfaceName?.lowercased() else { return false }
        return name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp")
    }
}

@MainActor
final class Session {
    var profile: Profile
    let tunnel: Tunnel
    let appExecutable: URL
    let appBundleURL: URL
    let appBundleID: String
    let userDataDir: URL
    let isClaude: Bool
    var expectedCountry: String?
    var baselineSource: String?
    var appProcess: Process?
    var appStartedAt: Date?
    var processGroupID: pid_t?
    var monitorTask: Task<Void, Never>?
    var restartingTunnel = false
    var stopping = false

    init(profile: Profile, tunnel: Tunnel, appExecutable: URL, appBundleURL: URL, appBundleID: String, userDataDir: URL, isClaude: Bool) {
        self.profile = profile
        self.tunnel = tunnel
        self.appExecutable = appExecutable
        self.appBundleURL = appBundleURL
        self.appBundleID = appBundleID
        self.userDataDir = userDataDir
        self.isClaude = isClaude
    }
}

/// Запускает/останавливает профили: копия -> pf -> persona-proxy -> регион -> приложение; kill switch и мониторинг.
@MainActor
@Observable
final class RuntimeManager {
    private(set) var states: [UUID: ProfileState] = [:]
    private(set) var external: [UUID: RegistryEntry] = [:]
    private(set) var proxyHealth: [UUID: ProxyHealth] = [:]
    private(set) var upstreamRoutes: [UUID: UpstreamRouteInfo] = [:]
    private(set) var lastFirewallProbe: Firewall.ProbeResult?
    var lastEvent: String?

    private var sessions: [UUID: Session] = [:]
    @ObservationIgnored private var monitorTask: Task<Void, Never>?
    @ObservationIgnored private var startingCancelled: Set<UUID> = []
    @ObservationIgnored private var lastWakeAt: Date = .distantPast
    @ObservationIgnored private var lastPfCheckAt: Date = .distantPast
    @ObservationIgnored private var pfCheckInFlight = false
    @ObservationIgnored private var orphanCheckTick = 0
    @ObservationIgnored private var wakeObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var activityAssertion: NSObjectProtocol?
    @ObservationIgnored let kind: String
    @ObservationIgnored var notify: (@MainActor (String, String) -> Void)?
    @ObservationIgnored var onLiveIPUpdated: (@MainActor (UUID, IPCheckResult) -> Void)?
    @ObservationIgnored var onProfileIPv6Detected: (@MainActor (UUID, Bool) -> Void)?
    @ObservationIgnored var onFirewallStateUpdated: (@MainActor () -> Void)?

    private struct StartCancelledError: Error {}

    init(kind: String) { self.kind = kind }

    // MARK: - состояние

    func state(for id: UUID) -> ProfileState {
        if external[id] != nil { return .running }
        return states[id] ?? .stopped
    }

    func isRunning(_ id: UUID) -> Bool { state(for: id) == .running }
    var runningCount: Int { Set(sessions.keys).union(external.keys).count }
    var hasLocalSessions: Bool { !sessions.isEmpty }
    var lockedSessionCount: Int { sessions.values.filter { !$0.stopping && $0.profile.useFirewallLock }.count }

    func recordFirewallProbe(_ pr: Firewall.ProbeResult?) {
        lastFirewallProbe = pr
        onFirewallStateUpdated?()
    }

    func sessionMatchesProxy(id: UUID, proxy: ProxyConfig, password: String) -> Bool {
        guard let s = sessions[id], !s.stopping else { return false }
        return s.tunnel.matches(proxy: proxy, password: password)
    }

    func runningProfileTargets() -> [(profileID: UUID, name: String, port: Int, profile: Profile)] {
        var out: [(profileID: UUID, name: String, port: Int, profile: Profile)] = []
        for (id, s) in sessions where !s.stopping && s.appProcess != nil {
            out.append((id, s.profile.name, s.tunnel.port, s.profile))
        }
        return out.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    var activeLinkBundleIDs: Set<String> {
        var ids: Set<String> = []
        for s in sessions.values where !s.stopping && s.appProcess != nil && s.profile.useClaudeLinkRouting {
            if !s.appBundleID.isEmpty { ids.insert(s.appBundleID) }
        }
        for e in external.values where (e.routeLinks ?? true) {
            if let bid = e.appBundleID, !bid.isEmpty { ids.insert(bid) }
            else if e.isClaude == true { ids.insert("com.anthropic.claudefordesktop") }
        }
        return ids
    }

    func runningTargets(forBundleID bundleID: String) -> [(profileID: UUID, name: String, pid: pid_t, bundleURL: URL, startedAt: Date)] {
        var list: [(profileID: UUID, name: String, pid: pid_t, bundleURL: URL, startedAt: Date)] = []
        for (id, s) in sessions where !s.stopping && s.profile.useClaudeLinkRouting && s.appBundleID == bundleID {
            if let proc = s.appProcess, proc.isRunning {
                list.append((id, s.profile.name, proc.processIdentifier, s.appBundleURL, s.appStartedAt ?? Date()))
            }
        }
        for (id, e) in external where (e.routeLinks ?? true) {
            let match = (e.appBundleID == bundleID) || (e.appBundleID == nil && e.isClaude == true && bundleID == "com.anthropic.claudefordesktop")
            guard match, let pid = e.appPID, ProcInfo.isAlive(pid) else { continue }
            let bundle = e.appBundlePath.map { URL(fileURLWithPath: $0, isDirectory: true) }
                ?? URL(fileURLWithPath: e.appExecutable).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            list.append((id, e.profileName, pid, bundle, e.startedAt))
        }
        return list.sorted { $0.startedAt > $1.startedAt }
    }

    func activePort(for id: UUID) -> Int? {
        if let s = sessions[id], s.appProcess != nil, !s.stopping { return s.tunnel.port }
        return external[id]?.port
    }

    private func setState(_ s: ProfileState, _ id: UUID) { states[id] = s }

    private func updateActivityAssertion() {
        if sessions.isEmpty {
            if let act = activityAssertion {
                ProcessInfo.processInfo.endActivity(act)
                activityAssertion = nil
            }
        } else if activityAssertion == nil {
            activityAssertion = ProcessInfo.processInfo.beginActivity(
                options: [.userInitiatedAllowingIdleSystemSleep],
                reason: "Supervising running Persona proxy sessions"
            )
        }
    }

    // MARK: - мониторинг (стоп-запросы, чужие сессии, wake, pf)

    func startMonitoring() {
        if wakeObserver == nil {
            wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
                forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.lastWakeAt = Date()
                    for s in self.sessions.values { s.tunnel.pruneDeadUpstreamSockets() }
                    await self.verifyFirewallIfNeeded(force: true)
                }
            }
        }
        guard monitorTask == nil else { return }
        tick()
        monitorTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                self?.tick()
            }
        }
    }

    private func tick() {
        for id in Array(sessions.keys) where FileManager.default.fileExists(atPath: Paths.stopRequest(id).path) {
            try? FileManager.default.removeItem(at: Paths.stopRequest(id))
            Task { await self.stop(id) }
        }
        for (id, s) in sessions where s.processGroupID == nil {
            if let pid = s.appProcess?.processIdentifier {
                let pg = getpgid(pid)
                if pg == pid && pg != getpgrp() {
                    s.processGroupID = pg
                    ProcessRegistry.modify(id) { $0.processGroupID = pg }
                }
            }
        }
        var ext: [UUID: RegistryEntry] = [:]
        for e in ProcessRegistry.all() where e.supervisorPID != getpid() && ProcessRegistry.isSupervisorAlive(e) {
            ext[e.profileID] = e
        }
        if ext != external { external = ext }
        AppLinkRouter.syncAll(activeBundleIDs: activeLinkBundleIDs)

        orphanCheckTick += 1
        if orphanCheckTick % 30 == 0 {
            _ = ProcessRegistry.cleanupOrphans()
        }

        if sessions.values.contains(where: { !$0.stopping && $0.profile.useFirewallLock && $0.appProcess != nil }),
           Date().timeIntervalSince(lastPfCheckAt) >= 15 {
            Task { await self.verifyFirewallIfNeeded(force: false) }
        }
    }

    private func verifyFirewallIfNeeded(force: Bool) async {
        guard !pfCheckInFlight else { return }
        let protected = sessions.filter { !$0.value.stopping && $0.value.profile.useFirewallLock && $0.value.appProcess != nil }
        guard !protected.isEmpty else { return }
        if !force && Date().timeIntervalSince(lastPfCheckAt) < 15 { return }
        pfCheckInFlight = true
        defer {
            pfCheckInFlight = false
            lastPfCheckAt = Date()
        }
        guard Firewall.isConfigured else {
            recordFirewallProbe(nil)
            let reason = "Защита (pf) была отключена или удалена во время работы. Приложения остановлены (kill switch)."
            for (id, s) in protected {
                triggerKillSwitch(id, session: s, reason: reason)
            }
            return
        }
        do {
            let pr = try await Task.detached(operation: { try Firewall.probe() }).value
            recordFirewallProbe(pr)
            if !pr.loopbackOpen || !pr.udpBlocked || !pr.tcpBlocked || !pr.tcp6Blocked {
                let reason = "Правило pf перестало блокировать прямой трафик во время работы (возможно, VPN перезаписал pfctl). Приложения остановлены (kill switch)."
                for (id, s) in protected {
                    triggerKillSwitch(id, session: s, reason: reason)
                }
            }
        } catch {
            recordFirewallProbe(nil)
            let reason = "Не удалось проверить защиту pf во время работы: \(error.localizedDescription)"
            lastEvent = reason
            notify?("Persona: ошибка проверки pf", reason)
        }
    }

    func applyLiveProfileUpdate(_ updated: Profile) async {
        guard let s = sessions[updated.id], !s.stopping else { return }
        let oldMode = s.profile.ipv6Mode
        s.profile.name = updated.name
        s.profile.proxyGuard = updated.proxyGuard
        s.profile.monitorProxy = updated.monitorProxy
        s.profile.routeClaudeLinks = updated.routeClaudeLinks
        s.profile.ipv6 = updated.ipv6
        s.profile.timezone = updated.timezone
        s.profile.locale = updated.locale
        s.profile.detectedPlace = updated.detectedPlace

        ProcessRegistry.modify(updated.id) {
            $0.profileName = updated.name
            $0.routeLinks = updated.useClaudeLinkRouting
        }
        AppLinkRouter.syncAll(activeBundleIDs: activeLinkBundleIDs, force: true)

        guard updated.ipv6Mode != oldMode else { return }
        switch updated.ipv6Mode {
        case .allow:
            try? await s.tunnel.setIPv6Policy(.allow)
        case .block:
            try? await s.tunnel.setIPv6Policy(.dohStrict)
        case .auto:
            let has = (try? await Tunnel.withEphemeral(proxy: s.tunnel.proxy, password: s.tunnel.proxyPassword) { epPort in
                await NetCheck.hasIPv6(port: epPort)
            }) ?? nil
            guard self.sessions[updated.id] === s, !s.stopping else { return }
            let policy: Ipv6Policy = (has == false) ? .literalsOnly : .dohStrict
            try? await s.tunnel.setIPv6Policy(policy)
            if let has, s.profile.ipv6Detected != has {
                s.profile.ipv6Detected = has
                onProfileIPv6Detected?(updated.id, has)
            }
        }
    }

    // MARK: - запуск

    var onProfileAutoUpdated: ((Profile) -> Void)?

    func start(_ profile: Profile, password override: String? = nil) async {
        var profile = profile
        let id = profile.id
        guard sessions[id] == nil, external[id] == nil, !state(for: id).isBusy else { return }
        startingCancelled.remove(id)
        setState(.starting("Подготовка…"), id)
        var session: Session?
        do {
            let sourceApp = try AppInfo.load(path: profile.appPath)
            let engine = LaunchSpec.engine(of: sourceApp)
            if engine == .nativeUnsupported {
                throw PersonaError("«\(sourceApp.displayName)» — нативное Swift-приложение без поддержки --proxy-server и --user-data-dir. Используйте Electron-приложение (Claude, Codex, Antigravity или Chromium).")
            }
            let isClaude = (engine == .claude)
            var app = sourceApp
            let lock = profile.useFirewallLock
            if (profile.useIsolatedCopy || lock) && engine != .chromeBrowser {
                setState(.starting("Подготовка копии приложения…"), id)
                app = try await Task.detached { try AppCopy.ensure(for: id, source: sourceApp) }.value
                if startingCancelled.contains(id) { throw StartCancelledError() }
            }
            if lock {
                setState(.starting("Проверка защиты pf…"), id)
                try await Firewall.ensureGate()
                if startingCancelled.contains(id) { throw StartCancelledError() }
                let pr = try await Task.detached { try Firewall.probe() }.value
                lastFirewallProbe = pr
                lastPfCheckAt = Date()
                onFirewallStateUpdated?()
                if startingCancelled.contains(id) { throw StartCancelledError() }
                guard pr.loopbackOpen else {
                    throw PersonaError("Правило защиты устарело и закрывает 127.0.0.1 (прокси профиля не будет доступен). Нажмите «Переустановить защиту…».")
                }
                guard pr.udpBlocked && pr.tcpBlocked && pr.tcp6Blocked else {
                    throw PersonaError("Блокировка прямых соединений не действует (UDP \(pr.udpBlocked ? "закрыт" : "ОТКРЫТ"), TCP \(pr.tcpBlocked ? "закрыт" : "ОТКРЫТ"), IPv6 \(pr.tcp6Blocked ? "закрыт" : "ОТКРЫТ")). Приложение не запущено. Переустановите защиту (блок «Защита» → «…»).")
                }
                if !pr.verifiable {
                    lastEvent = "Защита (pf): 1.1.1.1 недоступен в сети для контрольной проверки"
                }
            }
            guard profile.proxy.isComplete else { throw PersonaError("Не заполнен адрес/порт прокси") }
            guard TimeZone(identifier: profile.timezone) != nil else { throw PersonaError("Неизвестная таймзона: \(profile.timezone)") }
            let password = override ?? profile.proxy.password
            if !profile.proxy.username.isEmpty && password.isEmpty {
                throw PersonaError("Не указан пароль прокси — впишите его в профиле и сохраните.")
            }
            if startingCancelled.contains(id) { throw StartCancelledError() }
            try Paths.ensureDirectories()
            let udd: URL
            if isClaude {
                try Paths.migrateClaudeDataDirIfNeeded(id)
                udd = Paths.claudeDataDir(id)
            } else {
                udd = profile.dataDirectory
            }
            try FileManager.default.createDirectory(at: udd, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])

            let tunnel = Tunnel(name: id.uuidString, proxy: profile.proxy, password: password)
            let s = Session(
                profile: profile,
                tunnel: tunnel,
                appExecutable: app.executable,
                appBundleURL: app.bundleURL,
                appBundleID: sourceApp.bundleID,
                userDataDir: udd,
                isClaude: isClaude
            )
            session = s
            sessions[id] = s
            updateActivityAssertion()

            tunnel.onUnexpectedExit = { [weak self] status in self?.tunnelDied(id, status: status) }
            tunnel.onUpstreamChanged = { [weak self] iface, ip in
                self?.upstreamRoutes[id] = UpstreamRouteInfo(interfaceName: iface, localIP: ip)
            }

            setState(.starting("Запуск прокси-моста и проверка соединения…"), id)
            let initialPolicy: Ipv6Policy = (profile.ipv6Mode == .block) ? .dohStrict : .allow
            try await tunnel.start(ipv6Policy: initialPolicy)
            if s.stopping || startingCancelled.contains(id) { throw StartCancelledError() }

            if profile.ipv6Mode == .auto {
                setState(.starting("Проверяю IPv6 у прокси…"), id)
                let has = await NetCheck.hasIPv6(port: tunnel.port)
                if s.stopping || startingCancelled.contains(id) { throw StartCancelledError() }
                // Умный Auto (Opus 5.5): если у прокси нет IPv6, режем IPv6-литералы без лишнего DoH,
                // а если IPv6 есть (или таймаут проверки) — просим DoH-резолв только в IPv4. Без перезапуска порта!
                let autoPolicy: Ipv6Policy = (has == false) ? .literalsOnly : .dohStrict
                try await tunnel.setIPv6Policy(autoPolicy)
                if let has, profile.ipv6Detected != has {
                    profile.ipv6Detected = has
                    onProfileAutoUpdated?(profile)
                }
            }

            var initialIPInfo: IPInfo?
            if profile.autoFromProxy {
                setState(.starting("Определяю регион по IP прокси…"), id)
                do {
                    let info = try await NetCheck.ipInfo(port: tunnel.port)
                    initialIPInfo = info
                    let before = profile
                    let applied = CountryMap.apply(info, to: &profile)
                    if profile != before { onProfileAutoUpdated?(profile) }
                    onLiveIPUpdated?(id, IPCheckResult.evaluate(info: info, profile: profile))
                    lastEvent = "Профиль «\(profile.name)»: регион \(profile.detectedPlace ?? "?") → \(applied.joined(separator: ", "))"
                } catch {
                    lastEvent = "Профиль «\(profile.name)»: регион по IP не определён (\(error.localizedDescription)), использую сохранённые \(profile.timezone), \(profile.locale)"
                }
                if s.stopping || startingCancelled.contains(id) { throw StartCancelledError() }
            }
            s.profile = profile
            s.expectedCountry = initialIPInfo?.country?.uppercased() ?? profile.detectedCountry
            s.baselineSource = initialIPInfo?.source

            ProcessRegistry.upsert(RegistryEntry(
                profileID: id, profileName: profile.name, supervisorPID: getpid(), supervisorKind: kind,
                singboxPID: tunnel.processID, appPID: nil, processGroupID: nil,
                appExecutable: app.executable.path, appBundlePath: app.bundleURL.path,
                appBundleID: sourceApp.bundleID, isClaude: isClaude,
                routeLinks: profile.useClaudeLinkRouting,
                port: tunnel.port, userDataDir: udd.path, configPath: tunnel.configPath, startedAt: Date()))

            setState(.starting("Запуск приложения…"), id)
            let versions = profile.userAgent.mode == .preset
                ? await EngineVersionDetector.shared.versions(for: app) : EngineVersions()
            if s.stopping || startingCancelled.contains(id) { throw StartCancelledError() }
            guard tunnel.isRunning else {
                throw PersonaError("Прокси-мост завершился до запуска приложения")
            }
            let ua = LaunchSpec.resolveUserAgent(profile: profile, app: app, versions: versions)
            let spec = LaunchSpec.make(profile: profile, localPort: tunnel.port, userDataDir: udd, app: app, userAgent: ua)
            LaunchSpec.seedProfile(app: app, userDataDir: udd, profile: profile, localPort: tunnel.port)
            try launchApp(spec, session: s)
            if lock, let expectedGid = Firewall.groupID, let pid = s.appProcess?.processIdentifier {
                let actualGid = ProcInfo.effectiveGID(pid)
                if let actualGid, actualGid != expectedGid {
                    kill(pid, SIGKILL)
                    throw PersonaError("Шлюз persona-gate потерял права группы personanet (gid=\(actualGid) вместо \(expectedGid)). Переустановите защиту pf.")
                }
            }
            ProcessRegistry.modify(id) {
                $0.appPID = s.appProcess?.processIdentifier
                $0.processGroupID = s.processGroupID
            }
            startingCancelled.remove(id)
            setState(.running, id)
            if profile.useProxyMonitor {
                startProxyMonitor(id: id, session: s, initialIPInfo: initialIPInfo)
            }
            AppLinkRouter.syncAll(activeBundleIDs: activeLinkBundleIDs, force: true)
        } catch is StartCancelledError {
            startingCancelled.remove(id)
            if let s = session {
                await s.tunnel.stop()
                if !s.stopping {
                    s.stopping = true
                    await teardown(id, session: s, keepState: true)
                    setState(.stopped, id)
                }
            } else {
                setState(.stopped, id)
            }
        } catch is CancellationError {
            startingCancelled.remove(id)
            if let s = session {
                await s.tunnel.stop()
                if !s.stopping {
                    s.stopping = true
                    await teardown(id, session: s, keepState: true)
                    setState(.stopped, id)
                }
            } else {
                setState(.stopped, id)
            }
        } catch {
            startingCancelled.remove(id)
            if let s = session, s.stopping {
                await s.tunnel.stop()
                return
            }
            let message = error.localizedDescription
            if let s = session { s.stopping = true; await teardown(id, session: s, keepState: true) }
            setState(.failed(message), id)
            lastEvent = "Профиль «\(profile.name)»: \(message)"
        }
    }

    private func launchApp(_ spec: LaunchSpec, session: Session) throws {
        let id = session.profile.id
        let logURL = Paths.appLog(id.uuidString)
        try Paths.writePrivate(Data(), to: logURL)
        let p = Process()
        if session.profile.useFirewallLock {
            p.executableURL = Firewall.installedGate
            p.arguments = ["exec", spec.executable.path] + spec.arguments
        } else {
            p.executableURL = spec.executable
            p.arguments = spec.arguments
        }
        p.environment = spec.environment
        p.currentDirectoryURL = Paths.home
        p.standardInput = FileHandle.nullDevice
        if let h = try? FileHandle(forWritingTo: logURL) {
            p.standardOutput = h
            p.standardError = h
        } else {
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
        }
        p.terminationHandler = { [weak self] proc in
            let status = proc.terminationStatus
            let procID = ObjectIdentifier(proc)
            Task { @MainActor in self?.appExited(id, procID: procID, status: status) }
        }
        try p.run()
        session.appProcess = p
        session.appStartedAt = Date()
        let pg = getpgid(p.processIdentifier)
        if pg == p.processIdentifier && pg != getpgrp() {
            session.processGroupID = pg
        }
    }

    func openInProfileBrowser(_ url: URL, profile: Profile, port: Int) async throws {
        let app = try AppInfo.load(path: profile.linkBrowserPath)
        guard LaunchSpec.engine(of: app) == .chromeBrowser else {
            throw PersonaError("Браузер для ссылок должен быть на Chromium (Chrome, Brave, Edge…)")
        }
        guard ProcInfo.isPortOpen(port) else { throw PersonaError("Прокси профиля не запущен") }
        let udd = Paths.browserDir(profile.id)
        try FileManager.default.createDirectory(at: udd, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        var bp = profile
        bp.appPath = app.bundleURL.path
        bp.userAgent = UserAgentSetting()
        LaunchSpec.seedProfile(app: app, userDataDir: udd, profile: bp, localPort: port)
        let spec = LaunchSpec.make(profile: bp, localPort: port, userDataDir: udd, app: app, userAgent: nil)
        let p = Process()
        if profile.useFirewallLock {
            try await Firewall.ensureGate()
            p.executableURL = Firewall.installedGate
            p.arguments = ["exec", spec.executable.path] + spec.arguments + [url.absoluteString]
        } else {
            p.executableURL = spec.executable
            p.arguments = spec.arguments + [url.absoluteString]
        }
        p.environment = spec.environment
        p.currentDirectoryURL = Paths.home
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        lastEvent = "Ссылка из «\(profile.name)» открыта в браузере профиля"
    }

    // MARK: - фоновый мониторинг прокси и страны

    private func startProxyMonitor(id: UUID, session s: Session, initialIPInfo: IPInfo?) {
        if let info = initialIPInfo {
            proxyHealth[id] = .ok(ip: info.ip, country: info.country?.uppercased(),
                                  latencyMs: info.latencyMs ?? 0, checkedAt: Date())
        } else {
            proxyHealth[id] = .checking
        }
        s.monitorTask = Task { [weak self] in
            var tickIndex = 0
            var consecutiveFailures = 0
            var alertedCountry: String?
            var alertedDead = false
            var lastKnownIP = initialIPInfo?.ip
            var lastKnownCountry = initialIPInfo?.country?.uppercased()

            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard !Task.isCancelled, let self, self.sessions[id] === s, !s.stopping else { break }

                if Date().timeIntervalSince(self.lastWakeAt) < 20 {
                    consecutiveFailures = 0
                    continue
                }

                tickIndex += 1
                let port = s.tunnel.port
                let recoveredFromFailure = consecutiveFailures > 0
                let ms: Int
                do {
                    ms = try await NetCheck.healthLatency(port: port)
                } catch {
                    guard !Task.isCancelled, self.sessions[id] === s, !s.stopping else { break }
                    if Date().timeIntervalSince(self.lastWakeAt) < 20 {
                        consecutiveFailures = 0
                        continue
                    }
                    consecutiveFailures += 1
                    let err = error.localizedDescription
                    if consecutiveFailures < 3 {
                        self.proxyHealth[id] = .degraded(failures: consecutiveFailures, error: err, checkedAt: Date())
                        if consecutiveFailures == 1 {
                            self.lastEvent = "Прокси профиля «\(s.profile.name)» не отвечает: \(err)"
                        }
                    } else {
                        self.proxyHealth[id] = .dead(error: err, checkedAt: Date())
                        if s.profile.proxyGuardMode == .stopOnDropOrCountryChange {
                            let reason = "Прокси профиля «\(s.profile.name)» недоступен (\(err)). Приложение остановлено (kill switch)."
                            self.triggerKillSwitch(id, session: s, reason: reason)
                            break
                        } else if !alertedDead {
                            alertedDead = true
                            let msg = "Прокси профиля «\(s.profile.name)» недоступен (\(err))."
                            self.lastEvent = msg
                            self.notify?("Persona: прокси недоступен", msg)
                        }
                    }
                    continue
                }

                guard !Task.isCancelled, self.sessions[id] === s, !s.stopping else { break }
                consecutiveFailures = 0
                alertedDead = false

                // Периодическая перепроверка IPv6 в Auto (раз в ~15 минут = каждые 30 тиков по 30с)
                // Выполняется через временный ephemeral-порт с политикой `.allow`, чтобы `.dohStrict`
                // не заблокировал собственный проверочный запрос к AAAA-хосту `api6.ipify.org`.
                if s.profile.ipv6Mode == .auto && tickIndex % 30 == 0 {
                    let hasV6: Bool? = try? await Tunnel.withEphemeral(proxy: s.tunnel.proxy, password: s.tunnel.proxyPassword) { epPort in
                        await NetCheck.hasIPv6(port: epPort)
                    }
                    guard !Task.isCancelled, self.sessions[id] === s, !s.stopping else { break }
                    if let hasV6 {
                        let desired: Ipv6Policy = hasV6 ? .dohStrict : .literalsOnly
                        if s.tunnel.ipv6Policy != desired {
                            try? await s.tunnel.setIPv6Policy(desired)
                        }
                        if s.profile.ipv6Detected != hasV6 {
                            s.profile.ipv6Detected = hasV6
                            self.onProfileIPv6Detected?(id, hasV6)
                        }
                    }
                }

                let needIPCheck = (tickIndex == 1 && lastKnownIP == nil) || (tickIndex % 6 == 0) || recoveredFromFailure
                if needIPCheck {
                    do {
                        let info = try await NetCheck.ipInfo(port: port, preferredSource: s.baselineSource)
                        guard !Task.isCancelled, self.sessions[id] === s, !s.stopping else { break }
                        lastKnownIP = info.ip
                        let actual = info.country?.uppercased()
                        lastKnownCountry = actual
                        self.onLiveIPUpdated?(id, IPCheckResult.evaluate(info: info, profile: s.profile))

                        if let expected = s.expectedCountry, let actual, !actual.isEmpty, actual != expected {
                            var confirmed = false
                            var confirmIP = info.ip ?? "?"
                            var confirmCountry = actual
                            if let base = s.baselineSource, info.source != base {
                                if let second = try? await NetCheck.ipInfo(port: port, excludingSources: [info.source ?? ""]),
                                   let sc = second.country?.uppercased(), !sc.isEmpty, sc != expected {
                                    confirmed = true
                                    confirmCountry = sc
                                    confirmIP = second.ip ?? confirmIP
                                }
                            } else {
                                try? await Task.sleep(for: .seconds(5))
                                guard !Task.isCancelled, self.sessions[id] === s, !s.stopping else { break }
                                if let second = try? await NetCheck.ipInfo(port: port, preferredSource: s.baselineSource ?? info.source),
                                   let sc = second.country?.uppercased(), !sc.isEmpty, sc != expected {
                                    confirmed = true
                                    confirmCountry = sc
                                    confirmIP = second.ip ?? confirmIP
                                }
                            }

                            if confirmed {
                                self.proxyHealth[id] = .countryChanged(expected: expected, actual: confirmCountry, ip: confirmIP, checkedAt: Date())
                                if s.profile.proxyGuardMode == .stopOnCountryChange || s.profile.proxyGuardMode == .stopOnDropOrCountryChange {
                                    let reason = "Страна IP прокси сменилась (\(expected) → \(confirmCountry), IP \(confirmIP)). Приложение «\(s.profile.name)» остановлено (kill switch)."
                                    self.triggerKillSwitch(id, session: s, reason: reason)
                                    break
                                } else if alertedCountry != confirmCountry {
                                    alertedCountry = confirmCountry
                                    let msg = "У профиля «\(s.profile.name)» сменилась страна IP (\(expected) → \(confirmCountry), IP \(confirmIP))."
                                    self.lastEvent = msg
                                    self.notify?("Persona: смена страны IP", msg)
                                }
                            } else {
                                self.proxyHealth[id] = .ok(ip: info.ip, country: expected, latencyMs: ms, checkedAt: Date())
                            }
                        } else {
                            alertedCountry = nil
                            if s.expectedCountry == nil, let actual, !actual.isEmpty {
                                s.expectedCountry = actual
                                s.baselineSource = info.source
                            }
                            self.proxyHealth[id] = .ok(ip: info.ip, country: actual ?? s.expectedCountry,
                                                       latencyMs: ms, checkedAt: Date())
                        }
                    } catch {
                        if case .countryChanged = self.proxyHealth[id] {
                        } else {
                            self.proxyHealth[id] = .ok(ip: lastKnownIP, country: lastKnownCountry ?? s.expectedCountry,
                                                       latencyMs: ms, checkedAt: Date())
                        }
                    }
                } else {
                    if case .countryChanged = self.proxyHealth[id] {
                    } else {
                        self.proxyHealth[id] = .ok(ip: lastKnownIP, country: lastKnownCountry ?? s.expectedCountry,
                                                   latencyMs: ms, checkedAt: Date())
                    }
                }
            }
        }
    }

    // MARK: - события

    private func triggerKillSwitch(_ id: UUID, session s: Session, reason: String) {
        guard !s.stopping else { return }
        s.stopping = true
        s.monitorTask?.cancel()
        s.monitorTask = nil
        setState(.failed(reason), id)
        lastEvent = reason
        notify?("Persona: kill switch", reason)
        if let pid = s.appProcess?.processIdentifier {
            kill(pid, SIGKILL)
            ProcessRegistry.killProcessGroupIfLeader(pid, signal: SIGKILL)
        }
        if let pgid = s.processGroupID, pgid != getpgrp() { kill(-pgid, SIGKILL) }
        for pid in ProcInfo.pidsUsingDataDir(s.userDataDir.path) { kill(pid, SIGKILL) }
        for pid in ProcInfo.pidsUsingDataDir(Paths.browserDir(id).path) { kill(pid, SIGKILL) }
        Task { await self.teardown(id, session: s, keepState: true) }
    }

    private func tunnelDied(_ id: UUID, status: Int32) {
        guard let s = sessions[id], !s.stopping, s.appProcess != nil, !s.restartingTunnel else { return }
        if s.profile.useFirewallLock && s.profile.proxyGuardMode != .stopOnDropOrCountryChange {
            s.restartingTunnel = true
            lastEvent = "Прокси-мост профиля «\(s.profile.name)» завершился (код \(status)), перезапускаю…"
            Task { @MainActor [weak self] in
                guard let self else { return }
                defer { s.restartingTunnel = false }
                do {
                    try await s.tunnel.restartSamePort()
                    guard self.sessions[id] === s, !s.stopping else { return }
                    ProcessRegistry.modify(id) { $0.singboxPID = s.tunnel.processID }
                    self.lastEvent = "Прокси-мост профиля «\(s.profile.name)» перезапущен (порт \(s.tunnel.port))"
                } catch {
                    guard self.sessions[id] === s, !s.stopping else { return }
                    self.triggerKillSwitch(id, session: s, reason: "Прокси-мост завершился (код \(status)), перезапуск не удался (\(error.localizedDescription)). Приложение «\(s.profile.name)» остановлено (kill switch).")
                }
            }
            return
        }
        triggerKillSwitch(id, session: s, reason: "Прокси-мост завершился (код \(status)). Приложение «\(s.profile.name)» остановлено (kill switch).")
    }

    private func appExited(_ id: UUID, procID: ObjectIdentifier, status: Int32) {
        guard let s = sessions[id], let app = s.appProcess, ObjectIdentifier(app) == procID, !s.stopping else { return }
        let quick = s.appStartedAt.map { Date().timeIntervalSince($0) < 5 } ?? false
        s.stopping = true
        setState(.stopping, id)
        Task {
            await self.teardown(id, session: s, keepState: true)
            if quick && status != 0 {
                let msg = "Приложение завершилось сразу после запуска (код \(status)). Лог: \(Paths.appLog(id.uuidString).path)"
                self.setState(.failed(msg), id)
                self.lastEvent = msg
            } else {
                self.setState(.stopped, id)
            }
        }
    }

    // MARK: - остановка

    func stop(_ id: UUID) async {
        if let e = external[id] {
            try? Data().write(to: Paths.stopRequest(id))
            _ = e
            return
        }
        if let s = sessions[id] {
            if s.stopping { return }
            s.stopping = true
            startingCancelled.insert(id)
            setState(.stopping, id)
            if let app = s.appProcess, app.isRunning {
                let pid = app.processIdentifier
                let pg = getpgid(pid)
                if pg == pid && pg != getpgrp() { s.processGroupID = pg }
                kill(pid, SIGTERM)
                for _ in 0..<50 where app.isRunning { try? await Task.sleep(for: .milliseconds(100)) }
                if app.isRunning { kill(pid, SIGKILL) }
            }
            await teardown(id, session: s, keepState: false)
            setState(.stopped, id)
            return
        }
        if case .starting = state(for: id) {
            startingCancelled.insert(id)
            setState(.stopping, id)
        }
    }

    func bringToFront(_ id: UUID) -> Bool {
        let pid = sessions[id]?.appProcess?.processIdentifier ?? ProcessRegistry.all().first { $0.profileID == id }?.appPID
        guard let pid, let app = NSRunningApplication(processIdentifier: pid_t(pid)), !app.isTerminated else { return false }
        app.unhide()
        return app.activate(options: [.activateAllWindows])
    }

    func stopAll() async {
        for id in Array(sessions.keys) { await stop(id) }
        if activeLinkBundleIDs.isEmpty { await AppLinkRouter.restoreAllNow() }
    }

    private func teardown(_ id: UUID, session s: Session, keepState: Bool = false) async {
        s.monitorTask?.cancel()
        s.monitorTask = nil
        proxyHealth[id] = nil
        upstreamRoutes[id] = nil

        let appPID = s.appProcess?.processIdentifier
        if s.processGroupID == nil, let appPID {
            let pg = getpgid(appPID)
            if pg == appPID && pg != getpgrp() { s.processGroupID = pg }
        }

        var leftovers = ProcInfo.pidsUsingDataDir(s.userDataDir.path) + ProcInfo.pidsUsingDataDir(Paths.browserDir(id).path)
        if let pgid = s.processGroupID {
            leftovers += ProcInfo.pidsInProcessGroup(pgid)
        }
        leftovers = Array(Set(leftovers))
        for pid in leftovers { kill(pid, SIGTERM) }
        if let pgid = s.processGroupID, pgid != getpgrp() { kill(-pgid, SIGTERM) }

        if !(await ProcInfo.waitForExit(leftovers, timeout: 3)) {
            for pid in leftovers where ProcInfo.isAlive(pid) { kill(pid, SIGKILL) }
            if let pgid = s.processGroupID, pgid != getpgrp() { kill(-pgid, SIGKILL) }
        }
        await s.tunnel.stop()
        try? FileManager.default.removeItem(at: Paths.configFile(id.uuidString))
        ProcessRegistry.remove(id)
        sessions[id] = nil
        updateActivityAssertion()
        AppLinkRouter.syncAll(activeBundleIDs: activeLinkBundleIDs)
        if !keepState { /* состояние выставит вызывающий */ }
    }

    func cleanupOrphans() -> [String] { ProcessRegistry.cleanupOrphans() }
}
