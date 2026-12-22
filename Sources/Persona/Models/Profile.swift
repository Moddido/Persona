import Foundation
import PersonaProxy

enum AppThemeMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case system
    case dark
    case light

    var id: String { rawValue }
    var title: String {
        switch self {
        case .system: return "Системная тема"
        case .dark: return "Тёмная тема"
        case .light: return "Светлая тема"
        }
    }
}

enum IsolationPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case minimal
    case maximum
    case custom

    var id: String { rawValue }
    var title: String {
        switch self {
        case .minimal: return "Минимальный"
        case .maximum: return "Максимальный"
        case .custom: return "Кастомный"
        }
    }
}

enum WebRTCPolicy: String, Codable, CaseIterable, Identifiable, Sendable {
    case `default` = "default"
    case defaultPublicAndPrivateInterfaces = "default_public_and_private_interfaces"
    case defaultPublicInterfaceOnly = "default_public_interface_only"
    case disableNonProxiedUDP = "disable_non_proxied_udp"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .default: return "default (все интерфейсы)"
        case .defaultPublicAndPrivateInterfaces: return "public + private interfaces"
        case .defaultPublicInterfaceOnly: return "только public interface"
        case .disableNonProxiedUDP: return "disable_non_proxied_udp (рекомендуется)"
        }
    }
}

/// Ограничение IPv6 на выходе прокси.
enum IPv6Mode: String, Codable, CaseIterable, Identifiable, Sendable {
    case auto, block, allow
    var id: String { rawValue }
    var title: String {
        switch self {
        case .auto: return "Авто (резать литералы без IPv6; DoH если есть IPv6)"
        case .block: return "Всегда блокировать (строгий DoH IPv4)"
        case .allow: return "Не ограничивать"
        }
    }
}

/// Реакция монитора на смену страны IP или потерю связи с прокси во время работы.
enum ProxyGuardMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case notifyOnly
    case stopOnCountryChange
    case stopOnDropOrCountryChange

    var id: String { rawValue }
    var title: String {
        switch self {
        case .notifyOnly: return "Только предупреждать"
        case .stopOnCountryChange: return "Kill switch при смене страны IP (рекомендуется)"
        case .stopOnDropOrCountryChange: return "Kill switch при смене страны или потере прокси"
        }
    }
}

enum UAMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case appDefault
    case custom
    case preset
    var id: String { rawValue }
    var title: String {
        switch self {
        case .appDefault: return "По умолчанию (UA самого приложения)"
        case .custom: return "Своя строка"
        case .preset: return "Пресет (правит только выбранные части)"
        }
    }
}

enum UAPlatform: String, Codable, CaseIterable, Identifiable, Sendable {
    case keep, macOS, windows, linux
    var id: String { rawValue }
    var title: String {
        switch self {
        case .keep: return "Не менять (macOS)"
        case .macOS: return "macOS"
        case .windows: return "Windows 10/11"
        case .linux: return "Linux"
        }
    }
}

struct UAPreset: Codable, Equatable, Sendable {
    var platform: UAPlatform = .keep
    var removeAppToken: Bool = false
    var removeElectronToken: Bool = false
    /// Пусто = версия Chrome самого приложения.
    var chromeVersion: String = ""
}

struct UserAgentSetting: Codable, Equatable, Sendable {
    var mode: UAMode = .appDefault
    var custom: String = ""
    var preset: UAPreset = UAPreset()

    enum CodingKeys: String, CodingKey {
        case mode, custom, preset
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let rawMode = try? c.decodeIfPresent(String.self, forKey: .mode), let m = UAMode(rawValue: rawMode) {
            mode = m
        }
        custom = (try? c.decodeIfPresent(String.self, forKey: .custom)) ?? ""
        preset = (try? c.decodeIfPresent(UAPreset.self, forKey: .preset)) ?? UAPreset()
    }
}

struct Profile: Codable, Identifiable, Equatable, Sendable {
    var id: UUID = UUID()
    var name: String = "Новый профиль"
    var appPath: String = "/Applications/Claude.app"
    var proxy: ProxyConfig = ProxyConfig()
    var timezone: String = "America/New_York"
    var locale: String = "en-US"
    var userAgent: UserAgentSetting = UserAgentSetting()
    var webrtcPolicy: WebRTCPolicy = .disableNonProxiedUDP
    var strictDNS: Bool = true
    /// Режим защиты (минимальный / максимальный / кастомный). nil = автоопределение по firewallLock.
    var preset: IsolationPreset?
    /// Claude: пускать Cowork/Claude Code (встроенную VM) через прокси профиля. nil = по умолчанию (да).
    var coworkProxy: Bool?
    /// Выставлять таймзону/язык автоматически по IP прокси при каждом запуске. nil = да.
    var autoRegion: Bool?
    /// Что определилось при последнем автоподборе, например «GB, London».
    var detectedPlace: String?
    /// Браузер для ссылок из этого профиля (Chromium). nil = Google Chrome.
    var browserPath: String?
    /// Запускать отдельную копию приложения (APFS-клон) — чтобы файрвол отличал её от обычного. nil = да.
    var isolatedCopy: Bool?
    /// Блокировать прямые (мимо прокси) соединения копии через pf — в т.ч. UDP/WebRTC. nil = да.
    var firewallLock: Bool?
    /// Ограничение IPv6. nil = авто.
    var ipv6: IPv6Mode?
    /// Результат последней авто-проверки: есть ли у прокси IPv6-выход.
    var ipv6Detected: Bool?
    /// Имя устройства для Claude (remoteToolsDeviceName) и переменных HOST/HOSTNAME. nil = стабильное по ID.
    var deviceName: String?
    /// Отдельная папка временных файлов (TMPDIR). nil = да.
    var isolateTemp: Bool?
    /// Claude Code: свои настройки, история и вход (~/.claude) на профиль (CLAUDE_CONFIG_DIR). nil = да.
    var isolateClaudeCode: Bool?
    /// Codex / ChatGPT: изолированная папка CODEX_HOME (с config.toml и файловым хранилищем токенов). nil = да.
    var isolateCodexHome: Bool?
    /// Изолировать домашнюю папку (HOME) для фоновых процессов (например, Antigravity ~/.gemini). nil = нет.
    var isolateHome: Bool?
    /// Изолировать конфиги/кэш CLI-инструментов (XDG_*_HOME). nil = совпадает с firewallLock.
    var isolateXDG: Bool?
    /// Перехватывать deep-ссылки входа (claude://, codex://, antigravity://) в окно нужного профиля. nil = да.
    var routeClaudeLinks: Bool?
    /// Следить за прокси и страной IP во время работы. nil = да.
    var monitorProxy: Bool?
    /// Действие при смене страны IP или потере прокси. nil = stopOnCountryChange.
    var proxyGuard: ProxyGuardMode?

    enum CodingKeys: String, CodingKey {
        case id, name, appPath, proxy, timezone, locale, userAgent, webrtcPolicy, strictDNS
        case preset, coworkProxy, autoRegion, detectedPlace, browserPath, isolatedCopy
        case firewallLock, ipv6, ipv6Detected, deviceName, isolateTemp, isolateClaudeCode
        case isolateCodexHome, isolateHome, isolateXDG, routeClaudeLinks, monitorProxy, proxyGuard
    }

    init() {}

    private static func decodeEnum<T: RawRepresentable>(_ c: KeyedDecodingContainer<CodingKeys>, key: CodingKeys) -> T? where T.RawValue == String {
        guard let raw = try? c.decodeIfPresent(String.self, forKey: key) else { return nil }
        return T(rawValue: raw)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try? c.decodeIfPresent(UUID.self, forKey: .id)) ?? UUID()
        name = (try? c.decodeIfPresent(String.self, forKey: .name)) ?? "Профиль"
        appPath = (try? c.decodeIfPresent(String.self, forKey: .appPath)) ?? "/Applications/Claude.app"
        proxy = (try? c.decodeIfPresent(ProxyConfig.self, forKey: .proxy)) ?? ProxyConfig()
        timezone = (try? c.decodeIfPresent(String.self, forKey: .timezone)) ?? "America/New_York"
        locale = (try? c.decodeIfPresent(String.self, forKey: .locale)) ?? "en-US"
        userAgent = (try? c.decodeIfPresent(UserAgentSetting.self, forKey: .userAgent)) ?? UserAgentSetting()
        webrtcPolicy = Self.decodeEnum(c, key: .webrtcPolicy) ?? .disableNonProxiedUDP
        strictDNS = (try? c.decodeIfPresent(Bool.self, forKey: .strictDNS)) ?? true
        preset = Self.decodeEnum(c, key: .preset)
        coworkProxy = try? c.decodeIfPresent(Bool.self, forKey: .coworkProxy)
        autoRegion = try? c.decodeIfPresent(Bool.self, forKey: .autoRegion)
        detectedPlace = try? c.decodeIfPresent(String.self, forKey: .detectedPlace)
        browserPath = try? c.decodeIfPresent(String.self, forKey: .browserPath)
        isolatedCopy = try? c.decodeIfPresent(Bool.self, forKey: .isolatedCopy)
        firewallLock = try? c.decodeIfPresent(Bool.self, forKey: .firewallLock)
        ipv6 = Self.decodeEnum(c, key: .ipv6)
        ipv6Detected = try? c.decodeIfPresent(Bool.self, forKey: .ipv6Detected)
        deviceName = try? c.decodeIfPresent(String.self, forKey: .deviceName)
        isolateTemp = try? c.decodeIfPresent(Bool.self, forKey: .isolateTemp)
        isolateClaudeCode = try? c.decodeIfPresent(Bool.self, forKey: .isolateClaudeCode)
        isolateCodexHome = try? c.decodeIfPresent(Bool.self, forKey: .isolateCodexHome)
        isolateHome = try? c.decodeIfPresent(Bool.self, forKey: .isolateHome)
        isolateXDG = try? c.decodeIfPresent(Bool.self, forKey: .isolateXDG)
        routeClaudeLinks = try? c.decodeIfPresent(Bool.self, forKey: .routeClaudeLinks)
        monitorProxy = try? c.decodeIfPresent(Bool.self, forKey: .monitorProxy)
        proxyGuard = Self.decodeEnum(c, key: .proxyGuard)
    }

    var effectivePreset: IsolationPreset {
        if let preset { return preset }
        return useFirewallLock ? .maximum : .minimal
    }

    mutating func applyPreset(_ p: IsolationPreset) {
        preset = p
        switch p {
        case .minimal:
            firewallLock = false
            isolatedCopy = false
            strictDNS = false
            ipv6 = .auto
            monitorProxy = true
            proxyGuard = .notifyOnly
            isolateTemp = true
            isolateXDG = false
            isolateClaudeCode = true
            isolateCodexHome = true
            isolateHome = false
            routeClaudeLinks = true
            coworkProxy = true
        case .maximum:
            firewallLock = true
            isolatedCopy = true
            strictDNS = true
            ipv6 = .auto
            monitorProxy = true
            proxyGuard = .stopOnCountryChange
            isolateTemp = true
            isolateXDG = true
            isolateClaudeCode = true
            isolateCodexHome = true
            isolateHome = false
            routeClaudeLinks = true
            coworkProxy = true
        case .custom:
            break
        }
    }

    var effectiveDeviceName: String {
        let trimmed = deviceName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? "macbook-pro-" + id.uuidString.prefix(4).lowercased() : trimmed
    }

    var deviceNameText: String {
        get { deviceName ?? "" }
        set { deviceName = newValue.isEmpty ? nil : newValue }
    }

    var useIsolatedTemp: Bool {
        get { isolateTemp ?? true }
        set { isolateTemp = newValue }
    }

    var useIsolatedClaudeCode: Bool {
        get { isolateClaudeCode ?? true }
        set { isolateClaudeCode = newValue }
    }

    var useIsolatedCodexHome: Bool {
        get { isolateCodexHome ?? true }
        set { isolateCodexHome = newValue }
    }

    var useIsolatedHome: Bool {
        get { isolateHome ?? false }
        set { isolateHome = newValue }
    }

    var useIsolatedXDG: Bool {
        get { isolateXDG ?? useFirewallLock }
        set { isolateXDG = newValue }
    }

    var useClaudeLinkRouting: Bool {
        get { routeClaudeLinks ?? true }
        set { routeClaudeLinks = newValue }
    }

    var useProxyMonitor: Bool {
        get { monitorProxy ?? true }
        set { monitorProxy = newValue }
    }

    var proxyGuardMode: ProxyGuardMode {
        get { proxyGuard ?? .stopOnCountryChange }
        set { proxyGuard = newValue }
    }

    var ipv6Mode: IPv6Mode {
        get { ipv6 ?? .auto }
        set { ipv6 = newValue }
    }

    var useFirewallLock: Bool {
        get { firewallLock ?? true }
        set { firewallLock = newValue }
    }

    var useIsolatedCopy: Bool {
        get { isolatedCopy ?? true }
        set { isolatedCopy = newValue }
    }

    var linkBrowserPath: String {
        get { browserPath ?? LinkRouterDefaults.chrome }
        set { browserPath = newValue }
    }

    var autoFromProxy: Bool {
        get { autoRegion ?? true }
        set { autoRegion = newValue }
    }

    var coworkViaProxy: Bool {
        get { coworkProxy ?? true }
        set { coworkProxy = newValue }
    }

    /// Нормализованная BCP-47 локаль (пробелы убраны, '_' -> '-', по умолчанию "en-US").
    var normalizedLocale: String {
        let cleaned = locale
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "_", with: "-")
        return cleaned.isEmpty ? "en-US" : cleaned
    }

    /// en-GB -> "en"
    var baseLanguage: String {
        normalizedLocale.split(separator: "-").first.map(String.init)?.lowercased() ?? "en"
    }

    /// en-GB -> "en_GB"
    var localeUnderscored: String {
        normalizedLocale.replacingOccurrences(of: "-", with: "_")
    }

    /// en-GB -> "en-GB,en;q=0.9" (HTTP-заголовок для отображения в UI)
    var acceptLanguage: String {
        baseLanguage.caseInsensitiveCompare(normalizedLocale) == .orderedSame
            ? normalizedLocale
            : "\(normalizedLocale),\(baseLanguage);q=0.9"
    }

    /// en-GB -> "en-GB,en" (формат для Chromium Preferences `intl.accept_languages` и `--accept-lang`, без `;q=`)
    var chromiumAcceptLanguages: String {
        baseLanguage.caseInsensitiveCompare(normalizedLocale) == .orderedSame
            ? normalizedLocale
            : "\(normalizedLocale),\(baseLanguage)"
    }

    /// en-GB -> "(en-GB, en)" для `-AppleLanguages`, чтобы macOS не падал в системный русский язык.
    var appleLanguagesArg: String {
        baseLanguage.caseInsensitiveCompare(normalizedLocale) == .orderedSame
            ? "(\(normalizedLocale))"
            : "(\(normalizedLocale), \(baseLanguage))"
    }

    /// en-GB -> "en_GB:en" для GNU `LANGUAGE`.
    var gnuLanguage: String {
        baseLanguage.caseInsensitiveCompare(localeUnderscored) == .orderedSame
            ? localeUnderscored
            : "\(localeUnderscored):\(baseLanguage)"
    }

    var dataDirectory: URL { Paths.dataDir(id) }
    var configDirectory: URL { Paths.configDir(id) }
    var envDirectory: URL { Paths.envDir(id) }
}

enum LinkRouterDefaults {
    static let chrome = "/Applications/Google Chrome.app"
}
