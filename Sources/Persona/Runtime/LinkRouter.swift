import AppKit
import ApplicationServices
import Foundation
import UniformTypeIdentifiers

/// Маршрутизатор HTTP/HTTPS и OAuth deep-link ссылок (`claude://`, `msauth...`, `codex://`, `antigravity://`).
@MainActor
enum LinkRouter {
    private static let enabledKey = "linkRoutingEnabled"
    private static let fallbackKey = "fallbackBrowserPath"
    private static let fallbackChosenKey = "fallbackBrowserChosen"
    static let defaultChrome = "/Applications/Google Chrome.app"

    /// Запущено ли приложение ради открытия ссылки (тогда окно профилей не показываем).
    static var launchedForURL = false

    private static let handler = LinkEventHandler()

    static func install() {
        NSAppleEventManager.shared().setEventHandler(
            handler, andSelector: #selector(LinkEventHandler.handle(_:reply:)),
            forEventClass: AEEventClass(kInternetEventClass), andEventID: AEEventID(kAEGetURL))
    }

    // MARK: - браузер по умолчанию
    //
    // macOS отдаёт http/https только браузеру по умолчанию, поэтому Persona остаётся им постоянно и работает
    // посредником: ссылки из профилей идут в браузер профиля, все остальные — в обычный браузер пользователя.

    private static let probeSchemes = ["http", "https"]

    private static func handles(_ scheme: String) -> Bool {
        guard let u = NSWorkspace.shared.urlForApplication(toOpen: URL(string: "\(scheme)://example.com")!) else { return false }
        return u.standardizedFileURL.path == Bundle.main.bundleURL.standardizedFileURL.path
    }

    static var isDefaultBrowser: Bool { probeSchemes.allSatisfy(handles) }

    /// Пользователь включил перехват (даже если другой браузер потом забрал ссылки себе).
    static var wanted: Bool { UserDefaults.standard.bool(forKey: enabledKey) }

    /// Перехват включён и действительно работает.
    static var enabled: Bool { wanted && isDefaultBrowser }

    static var currentDefaultBrowserName: String {
        NSWorkspace.shared.urlForApplication(toOpen: URL(string: "https://example.com")!).map(browserName) ?? "другой браузер"
    }

    static func browserName(_ url: URL) -> String {
        url.deletingPathExtension().lastPathComponent
    }

    /// Любая копия Persona или копия приложения профиля: отдавать туда обычные ссылки нельзя (получится петля).
    private static func isPersona(_ url: URL) -> Bool {
        if AppLinkRouter.isPersonaOrCopyPath(url.path) { return true }
        guard let own = Bundle.main.bundleIdentifier else { return false }
        return Bundle(url: url)?.bundleIdentifier == own
    }

    private static var savedBrowser: URL? {
        guard let p = UserDefaults.standard.string(forKey: fallbackKey), FileManager.default.fileExists(atPath: p) else { return nil }
        let url = URL(fileURLWithPath: p)
        return isPersona(url) ? nil : url
    }

    /// Обычный браузер пользователя, куда уходят «чужие» ссылки.
    static var fallbackBrowser: URL { savedBrowser ?? URL(fileURLWithPath: "/Applications/Safari.app") }

    /// Какой браузер станет обычным при включении перехвата. Выбранный явно или запомненный раньше не меняем:
    /// если ссылки забрал Safari, это не значит, что пользователь теперь хочет Safari.
    static var browserToRemember: URL {
        if let saved = savedBrowser, wanted || UserDefaults.standard.bool(forKey: fallbackChosenKey) { return saved }
        if let cur = NSWorkspace.shared.urlForApplication(toOpen: URL(string: "https://example.com")!), !isPersona(cur) { return cur }
        return fallbackBrowser
    }

    /// Persona сделали браузером по умолчанию в обход тумблера (например, в Настройках macOS): перехват уже работает.
    static func adoptIfDefault() {
        if !wanted, isDefaultBrowser { UserDefaults.standard.set(true, forKey: enabledKey) }
    }

    static func chooseFallbackBrowser(_ url: URL) {
        guard !isPersona(url) else { return }
        UserDefaults.standard.set(url.path, forKey: fallbackKey)
        UserDefaults.standard.set(true, forKey: fallbackChosenKey)
    }

    /// Установленные браузеры: умеют и https, и HTML-файлы (без Persona и копий приложений профилей).
    static func browserCandidates() -> [URL] {
        let ws = NSWorkspace.shared
        let html = Set(ws.urlsForApplications(toOpen: UTType.html).map(\.standardizedFileURL.path))
        var seen: Set<String> = []
        var out: [URL] = []
        for url in [fallbackBrowser] + ws.urlsForApplications(toOpen: URL(string: "https://example.com")!) {
            guard !isPersona(url) else { continue }
            guard out.isEmpty || html.contains(url.standardizedFileURL.path) else { continue }
            guard seen.insert(Bundle(url: url)?.bundleIdentifier ?? url.path).inserted else { continue }
            out.append(url)
        }
        return out.sorted { browserName($0).localizedCaseInsensitiveCompare(browserName($1)) == .orderedAscending }
    }

    /// Launch Services обновляет обработчики с небольшой задержкой.
    private static func wait(_ condition: () -> Bool) async -> Bool {
        for _ in 0..<30 {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return condition()
    }

    /// macOS показывает своё окно подтверждения; отказ пользователя превращается в понятную ошибку.
    static func setEnabled(_ on: Bool) async throws {
        if on { UserDefaults.standard.set(browserToRemember.path, forKey: fallbackKey) }
        let target = on ? Bundle.main.bundleURL : fallbackBrowser
        for scheme in probeSchemes where handles(scheme) != on {
            do {
                try await NSWorkspace.shared.setDefaultApplication(at: target, toOpenURLsWithScheme: scheme)
            } catch {
                throw PersonaError("macOS не сменила браузер по умолчанию (\(error.localizedDescription))")
            }
            // Если отказали, второй раз не спрашиваем.
            guard await wait({ handles(scheme) == on }) else {
                throw PersonaError("браузером по умолчанию остался «\(currentDefaultBrowserName)»")
            }
            // Согласие для http обычно меняет и https: даём системе время, чтобы не показать второе окно зря.
            _ = await wait({ probeSchemes.allSatisfy { handles($0) == on } })
        }
        UserDefaults.standard.set(on, forKey: enabledKey)
    }

    // MARK: - маршрутизация HTTP/HTTPS

    static func route(_ url: URL, senderPID: pid_t?) {
        if let pid = senderPID, let match = profileOwning(pid: pid) {
            Task { @MainActor in
                do {
                    try await AppModel.shared.runtime.openInProfileBrowser(url, profile: match.profile, port: match.port)
                } catch {
                    AppModel.shared.runtime.lastEvent = "Ссылка из «\(match.profile.name)» не открыта в браузере профиля: \(error.localizedDescription)"
                    AppModel.postNotification(title: "Persona", body: "Ссылка не открыта: \(error.localizedDescription)")
                }
            }
            return
        }

        // Если процесс-отправитель уже завершился (например `/usr/bin/open` из `claude /login` или `codex login`)
        // и в Persona есть активные профили — спрашиваем у пользователя, чтобы не слить OAuth в обычный браузер.
        let senderUncertain = (senderPID == nil) || !ProcInfo.isAlive(senderPID!)
        let activeProfiles = AppModel.shared.runtime.runningProfileTargets()
        if senderUncertain, !activeProfiles.isEmpty {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "В каком браузере открыть ссылку?"
            alert.informativeText = url.host ?? url.absoluteString
            let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 320, height: 26), pullsDown: false)
            for item in activeProfiles { popup.addItem(withTitle: "Профиль «\(item.name)»") }
            popup.addItem(withTitle: "Обычный браузер (\(fallbackBrowser.deletingPathExtension().lastPathComponent))")
            popup.selectItem(at: 0)
            alert.accessoryView = popup
            alert.addButton(withTitle: "Открыть")
            alert.addButton(withTitle: "Отмена")
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            let idx = popup.indexOfSelectedItem
            if idx >= 0 && idx < activeProfiles.count {
                let chosen = activeProfiles[idx]
                Task { @MainActor in
                    try? await AppModel.shared.runtime.openInProfileBrowser(url, profile: chosen.profile, port: chosen.port)
                }
                return
            }
        }
        openInFallback(url)
    }

    static func openInFallback(_ url: URL) { open(url, in: fallbackBrowser) }

    /// Ссылка самой Persona: сразу в обычный браузер пользователя. Через системный обработчик нельзя,
    /// потому что браузером по умолчанию может быть сама Persona.
    static func openInRegularBrowser(_ url: URL) { open(url, in: browserToRemember) }

    private static func open(_ url: URL, in browser: URL) {
        let cfg = NSWorkspace.OpenConfiguration()
        // Обычный браузер и браузер профиля могут быть одним и тем же Chrome.app. Тогда macOS отдала бы личную ссылку
        // окну профиля (с его прокси и cookies). Запускаем новый экземпляр без --user-data-dir: Chromium сам передаёт
        // ссылку обычному окну или открывает его.
        if profileBrowserIsRunning(browser) {
            cfg.createsNewApplicationInstance = true
            cfg.arguments = [url.absoluteString]
            NSWorkspace.shared.openApplication(at: browser, configuration: cfg) { _, _ in }
            return
        }
        NSWorkspace.shared.open([url], withApplicationAt: browser, configuration: cfg) { _, _ in }
    }

    private static func profileBrowserIsRunning(_ browser: URL) -> Bool {
        guard let id = Bundle(url: browser)?.bundleIdentifier, LaunchSpec.chromeBundles.contains(id) else { return false }
        let prefix = "--user-data-dir=" + Paths.browserDir(UUID()).deletingLastPathComponent().path + "/"
        return NSRunningApplication.runningApplications(withBundleIdentifier: id).contains { app in
            (ProcInfo.arguments(app.processIdentifier) ?? []).contains { $0.hasPrefix(prefix) }
        }
    }

    /// Определяет профиль по senderPID (проверяет прямой PID, цепочку ppid, pgid и `--user-data-dir` / browserDir —
    /// чтобы ссылки от `claude /login`, `codex login` и браузера профиля попадали строго в свой профиль).
    static func profileOwning(pid: pid_t) -> (profile: Profile, port: Int)? {
        let entries = ProcessRegistry.all().filter { ProcessRegistry.isSupervisorAlive($0) }
        guard !entries.isEmpty else { return nil }

        var lineage: [pid_t] = []
        var cur: pid_t? = pid
        var seen: Set<pid_t> = []
        while let c = cur, c > 1, lineage.count < 14, !seen.contains(c) {
            lineage.append(c)
            seen.insert(c)
            cur = ProcInfo.parentPID(c)
        }
        let senderPgid = ProcInfo.processGroup(pid)

        for ancestor in lineage {
            let args = ProcInfo.arguments(ancestor) ?? []
            for entry in entries {
                let directMatch = (entry.appPID == ancestor)
                let pgidMatch = (senderPgid != nil && entry.processGroupID == senderPgid)
                let uddArg = "--user-data-dir=\(entry.userDataDir)"
                let browserArg = "--user-data-dir=\(Paths.browserDir(entry.profileID).path)"
                let uddMatch = args.contains(uddArg) || args.contains(browserArg)
                if directMatch || pgidMatch || uddMatch,
                   let profile = AppModel.shared.store.profile(id: entry.profileID) {
                    return (profile, entry.port)
                }
            }
        }
        return nil
    }
}

/// Приёмник Apple Event «GetURL» (так macOS передаёт ссылку приложению по умолчанию).
@MainActor
final class LinkEventHandler: NSObject {
    @objc func handle(_ event: NSAppleEventDescriptor, reply: NSAppleEventDescriptor) {
        guard let s = event.paramDescriptor(forKeyword: AEKeyword(keyDirectObject))?.stringValue,
              let url = URL(string: s) else { return }
        let pid = event.attributeDescriptor(forKeyword: AEKeyword(keySenderPIDAttr))?.int32Value
        LinkRouter.launchedForURL = true
        if url.scheme == Shortcut.scheme {
            if let id = Shortcut.profileID(from: url) { AppModel.shared.launchFromShortcut(id) }
            return
        }
        if let scheme = url.scheme?.lowercased(), AppLinkRouter.isManagedScheme(scheme) {
            let sender = pid.map { pid_t($0) }
            Task { @MainActor in AppLinkRouter.route(url, scheme: scheme, senderPID: sender) }
            return
        }
        LinkRouter.route(url, senderPID: pid.map { pid_t($0) })
    }
}

struct AppLinkTarget: Sendable {
    let profileID: UUID?
    let name: String
    let pid: pid_t
    let bundleURL: URL
    let isPersonaProfile: Bool
}

/// Обобщённый перехватчик OAuth deep-ссылок (`claude://`, `msauth...`, `codex://`, `antigravity://`).
/// Для каждой схемы динамически назначает Persona обработчиком только пока запущен профиль этого приложения,
/// а после остановки возвращает исходный обработчик.
@MainActor
enum AppLinkRouter {
    struct SchemeRule {
        let schemes: [String]
        let bundleID: String
        let defaultAppPath: String
        let defaultsKey: String
    }

    static let rules: [SchemeRule] = [
        SchemeRule(
            schemes: ["claude", "msauth.com.anthropic.claudefordesktop"],
            bundleID: "com.anthropic.claudefordesktop",
            defaultAppPath: "/Applications/Claude.app",
            defaultsKey: "originalClaudeHandlerPath"
        ),
        SchemeRule(
            schemes: ["codex"],
            bundleID: "com.openai.codex",
            defaultAppPath: "/Applications/Codex.app",
            defaultsKey: "originalCodexHandlerPath"
        ),
        SchemeRule(
            schemes: ["antigravity"],
            bundleID: "com.google.antigravity",
            defaultAppPath: "/Applications/Antigravity.app",
            defaultsKey: "originalAntigravityHandlerPath"
        ),
    ]

    private static var lastAssertByBundle: [String: Date] = [:]
    private static var previouslyActiveBundles: Set<String> = []

    static func isManagedScheme(_ scheme: String) -> Bool {
        let low = scheme.lowercased()
        return rules.contains { $0.schemes.contains(low) }
    }

    private static var isBundledApp: Bool {
        Bundle.main.bundleIdentifier != nil && Bundle.main.bundleURL.pathExtension == "app"
    }

    private static func rule(forScheme scheme: String) -> SchemeRule? {
        let low = scheme.lowercased()
        return rules.first { $0.schemes.contains(low) }
    }

    private static func originalURL(for rule: SchemeRule) -> URL {
        if let p = UserDefaults.standard.string(forKey: rule.defaultsKey),
           FileManager.default.fileExists(atPath: p),
           !isPersonaOrCopyPath(p) {
            return URL(fileURLWithPath: p)
        }
        let appName = URL(fileURLWithPath: rule.defaultAppPath).lastPathComponent
        let userApp = Paths.home.appendingPathComponent("Applications").appendingPathComponent(appName)
        if FileManager.default.fileExists(atPath: userApp.path) {
            return userApp
        }
        if let scheme = rule.schemes.first, let probe = URL(string: "\(scheme)://") {
            let candidates = NSWorkspace.shared.urlsForApplications(toOpen: probe)
            if let nonCopy = candidates.first(where: { !isPersonaOrCopyPath($0.path) }) {
                return nonCopy
            }
        }
        return URL(fileURLWithPath: rule.defaultAppPath)
    }

    private static func currentHandlerURL(forScheme scheme: String) -> URL? {
        guard let u = URL(string: "\(scheme)://") else { return nil }
        return NSWorkspace.shared.urlForApplication(toOpen: u)
    }

    private static func isDefaultHandler(forScheme scheme: String) -> Bool {
        currentHandlerURL(forScheme: scheme)?.standardizedFileURL.path == Bundle.main.bundleURL.standardizedFileURL.path
    }

    static func isPersonaOrCopyPath(_ path: String) -> Bool {
        let std = URL(fileURLWithPath: path).standardizedFileURL.path
        let selfPath = Bundle.main.bundleURL.standardizedFileURL.path
        let copiesPrefix = Paths.appCopiesDir.standardizedFileURL.path + "/"
        return std == selfPath || std.hasPrefix(copiesPrefix)
    }

    static func syncAll(activeBundleIDs: Set<String>, force: Bool = false) {
        guard isBundledApp else { return }
        let now = Date()
        for r in rules {
            let active = activeBundleIDs.contains(r.bundleID)
            if active {
                if !force, let last = lastAssertByBundle[r.bundleID], now.timeIntervalSince(last) < 5 {
                    continue
                }
                lastAssertByBundle[r.bundleID] = now
                for scheme in r.schemes {
                    if let cur = currentHandlerURL(forScheme: scheme), !isPersonaOrCopyPath(cur.path) {
                        UserDefaults.standard.set(cur.standardizedFileURL.path, forKey: r.defaultsKey)
                    }
                    guard !isDefaultHandler(forScheme: scheme) else { continue }
                    let bundle = Bundle.main.bundleURL
                    Task { @MainActor in
                        try? await NSWorkspace.shared.setDefaultApplication(at: bundle, toOpenURLsWithScheme: scheme)
                    }
                }
            } else {
                lastAssertByBundle.removeValue(forKey: r.bundleID)
                if force || previouslyActiveBundles.contains(r.bundleID) {
                    Task { @MainActor in await restoreRule(r) }
                }
            }
        }
        previouslyActiveBundles = activeBundleIDs
    }

    static func restoreAllNow() async {
        guard isBundledApp else { return }
        for r in rules {
            await restoreRule(r)
        }
    }

    private static func restoreRule(_ rule: SchemeRule) async {
        let target = originalURL(for: rule)
        guard FileManager.default.fileExists(atPath: target.path) else { return }
        for scheme in rule.schemes where isDefaultHandler(forScheme: scheme) {
            try? await NSWorkspace.shared.setDefaultApplication(at: target, toOpenURLsWithScheme: scheme)
        }
    }

    static func route(_ url: URL, scheme: String, senderPID: pid_t? = nil) {
        guard let rule = rule(forScheme: scheme) else { return }
        var targets = AppModel.shared.runtime.runningTargets(forBundleID: rule.bundleID).map {
            AppLinkTarget(profileID: $0.profileID, name: $0.name, pid: $0.pid, bundleURL: $0.bundleURL, isPersonaProfile: true)
        }
        let knownPIDs = Set(targets.map(\.pid))
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: rule.bundleID) {
            let pid = app.processIdentifier
            guard !app.isTerminated, !knownPIDs.contains(pid) else { continue }
            let bundle = app.bundleURL ?? originalURL(for: rule)
            let fallbackName = bundle.deletingPathExtension().lastPathComponent
            targets.append(AppLinkTarget(profileID: nil, name: "Обычный \(fallbackName)", pid: pid, bundleURL: bundle, isPersonaProfile: false))
        }

        if let pid = senderPID {
            if let owning = LinkRouter.profileOwning(pid: pid),
               let matched = targets.first(where: { $0.profileID == owning.profile.id }) {
                deliver(url, scheme: scheme, bundleID: rule.bundleID, to: matched)
                return
            }
            if let regularMatch = targets.first(where: { !$0.isPersonaProfile && $0.pid == pid }) {
                deliver(url, scheme: scheme, bundleID: rule.bundleID, to: regularMatch)
                return
            }
        }

        let orig = originalURL(for: rule)
        let hasOrigOnDisk = FileManager.default.fileExists(atPath: orig.path)
        let senderIsAliveNonPersona = (senderPID != nil && ProcInfo.isAlive(senderPID!) && LinkRouter.profileOwning(pid: senderPID!) == nil)

        if targets.isEmpty {
            if hasOrigOnDisk {
                let cfg = NSWorkspace.OpenConfiguration()
                NSWorkspace.shared.open([url], withApplicationAt: orig, configuration: cfg) { _, _ in }
            } else {
                AppModel.shared.runtime.lastEvent = "Ссылка \(scheme):// получена, но подходящие профили не запущены"
                AppModel.postNotification(title: "Persona", body: "Запустите нужный профиль и повторите вход по ссылке \(scheme)://.")
            }
            return
        }

        if targets.count == 1 && !(targets[0].isPersonaProfile && senderIsAliveNonPersona && hasOrigOnDisk) {
            deliver(url, scheme: scheme, bundleID: rule.bundleID, to: targets[0])
            return
        }

        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "В каком окне открыть ссылку \(scheme)://?"
        alert.informativeText = "Выберите, куда передать ссылку входа."
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 320, height: 26), pullsDown: false)
        for t in targets { popup.addItem(withTitle: t.name) }
        let hasExtraOrig = !targets.contains(where: { !$0.isPersonaProfile }) && hasOrigOnDisk
        if hasExtraOrig {
            popup.addItem(withTitle: "Обычный \(orig.deletingPathExtension().lastPathComponent)")
        }
        popup.selectItem(at: 0)
        alert.accessoryView = popup
        alert.addButton(withTitle: "Открыть")
        alert.addButton(withTitle: "Отмена")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let idx = popup.indexOfSelectedItem
        if idx >= 0 && idx < targets.count {
            deliver(url, scheme: scheme, bundleID: rule.bundleID, to: targets[idx])
        } else if hasExtraOrig && idx == targets.count {
            let cfg = NSWorkspace.OpenConfiguration()
            NSWorkspace.shared.open([url], withApplicationAt: orig, configuration: cfg) { _, _ in }
        }
    }

    static func deliver(_ url: URL, scheme: String, bundleID: String, to target: AppLinkTarget) {
        guard ProcInfo.isAlive(target.pid),
              let app = NSRunningApplication(processIdentifier: target.pid),
              !app.isTerminated else {
            let msg = "Окно «\(target.name)» уже закрыто — ссылка \(scheme):// не отправлена"
            AppModel.shared.runtime.lastEvent = msg
            AppModel.postNotification(title: "Persona", body: msg)
            return
        }
        app.unhide()
        app.activate(options: [.activateAllWindows])

        var pidValue = target.pid
        let targetDesc = NSAppleEventDescriptor(descriptorType: DescType(typeKernelProcessID),
                                                bytes: &pidValue,
                                                length: MemoryLayout<pid_t>.size)
        let event = NSAppleEventDescriptor(eventClass: AEEventClass(kInternetEventClass),
                                           eventID: AEEventID(kAEGetURL),
                                           targetDescriptor: targetDesc,
                                           returnID: AEReturnID(kAutoGenerateReturnID),
                                           transactionID: AETransactionID(kAnyTransactionID))
        event.setParam(NSAppleEventDescriptor(string: url.absoluteString), forKeyword: AEKeyword(keyDirectObject))
        var sendStatus: OSStatus = -1
        if let aeDesc = event.aeDesc {
            var reply = AppleEvent()
            sendStatus = AESendMessage(aeDesc, &reply, AESendMode(kAENoReply), Int(kAEDefaultTimeout))
            AEDisposeDesc(&reply)
            if sendStatus == noErr {
                AppModel.shared.runtime.lastEvent = "Ссылка \(scheme):// передана в «\(target.name)»"
                return
            }
        }

        guard ProcInfo.isAlive(target.pid), !app.isTerminated else {
            let msg = "Окно «\(target.name)» закрылось — ссылка \(scheme):// отменена"
            AppModel.shared.runtime.lastEvent = msg
            return
        }

        let matchingApps = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).filter {
            $0.bundleURL?.standardizedFileURL == target.bundleURL.standardizedFileURL
        }
        if matchingApps.count <= 1 {
            let cfg = NSWorkspace.OpenConfiguration()
            cfg.activates = true
            NSWorkspace.shared.open([url], withApplicationAt: target.bundleURL, configuration: cfg) { _, err in
                if let err {
                    Task { @MainActor in
                        AppModel.shared.runtime.lastEvent = "Не удалось передать \(scheme):// в «\(target.name)»: \(err.localizedDescription)"
                    }
                }
            }
        } else {
            let msg = "Нет доступа Автоматизации для прямой отправки \(scheme):// в «\(target.name)» (код \(sendStatus)). Разрешите Автоматизацию для Persona в Настройках macOS."
            AppModel.shared.runtime.lastEvent = msg
            AppModel.postNotification(title: "Persona", body: msg)
        }
    }
}
