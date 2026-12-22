import Foundation

public enum ProxyType: String, Codable, CaseIterable, Identifiable, Sendable {
    case socks5
    case http

    public var id: String { rawValue }
    public var title: String { self == .socks5 ? "SOCKS5" : "HTTP" }
}

/// Параметры upstream-прокси (пароль хранится в profiles.json с правами 0600 и передаётся хелперу только через stdin).
public struct ProxyConfig: Codable, Equatable, Sendable {
    public var type: ProxyType
    public var host: String
    public var port: Int
    public var username: String
    public var secret: String?

    public var password: String {
        get { secret ?? "" }
        set { secret = newValue.isEmpty ? nil : newValue }
    }

    public init(type: ProxyType = .socks5, host: String = "", port: Int = 1080, username: String = "", secret: String? = nil) {
        self.type = type
        self.host = host
        self.port = port
        self.username = username
        self.secret = secret
    }

    enum CodingKeys: String, CodingKey {
        case type, host, port, username
        case secret = "password"
    }

    public var isComplete: Bool {
        !host.trimmingCharacters(in: .whitespaces).isEmpty && (1...65535).contains(port)
    }
}

/// Политика IPv6 внутри локального прокси-моста:
/// - allow: пропускает домены и IPv6 как есть;
/// - literalsOnly: отклоняет явные IPv6-литералы (используется в Auto, когда у upstream нет выхода в IPv6);
/// - dohStrict: отклоняет IPv6-литералы и резолвит домены только в IPv4 (A-запись) по DoH через сам upstream.
public enum Ipv6Policy: String, Codable, Equatable, Sendable {
    case allow
    case literalsOnly
    case dohStrict
}

public enum ProxyAddressKind: Equatable, Sendable {
    case ipv4(String)
    case ipv6(String)
    case domain(String)
}

public struct ProxyTarget: Equatable, Sendable {
    public var host: String
    public var port: UInt16
    public var kind: ProxyAddressKind

    public init(host: String, port: UInt16, kind: ProxyAddressKind) {
        self.host = host
        self.port = port
        self.kind = kind
    }

    public static func parse(host rawHost: String, port: UInt16) -> ProxyTarget {
        var clean = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("["), clean.hasSuffix("]"), clean.count >= 2 {
            clean = String(clean.dropFirst().dropLast())
        }
        if clean.hasSuffix("."), clean.count > 1, !clean.contains(":") {
            clean = String(clean.dropLast())
        }
        var addr4 = in_addr()
        if inet_pton(AF_INET, clean, &addr4) == 1 {
            return ProxyTarget(host: clean, port: port, kind: .ipv4(clean))
        }
        var addr6 = in6_addr()
        let zoneStripped = clean.split(separator: "%", maxSplits: 1).first.map(String.init) ?? clean
        if inet_pton(AF_INET6, zoneStripped, &addr6) == 1 {
            return ProxyTarget(host: zoneStripped, port: port, kind: .ipv6(zoneStripped))
        }
        return ProxyTarget(host: clean, port: port, kind: .domain(clean))
    }
}

/// Цели на этом же Mac (127.0.0.0/8, ::1, ::ffff:127.x, `localhost`, `*.localhost` по RFC 6761).
/// Их нельзя отдавать upstream-прокси: он подключится к СВОЕМУ loopback (не к вашему dev-серверу/MCP/OAuth-колбэку),
/// а адреса и пути локальных сервисов утекут продавцу прокси. Мост соединяет такие цели напрямую по lo0.
public enum LoopbackTarget {
    public static func isLoopback(_ target: ProxyTarget) -> Bool {
        switch target.kind {
        case .ipv4(let s):
            var a = in_addr()
            guard inet_pton(AF_INET, s, &a) == 1 else { return false }
            return UInt32(bigEndian: a.s_addr) >> 24 == 127
        case .ipv6(let s):
            var a = in6_addr()
            guard inet_pton(AF_INET6, s, &a) == 1 else { return false }
            let b = withUnsafeBytes(of: a) { Array($0) }
            if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return true }          // ::1
            return b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF && b[12] == 127   // ::ffff:127.x.x.x
        case .domain(let d):
            var h = d.lowercased()
            while h.hasSuffix(".") { h.removeLast() }
            return h == "localhost" || h.hasSuffix(".localhost")
        }
    }

    /// Адреса для прямого подключения: IP-литерал как есть, для имён — 127.0.0.1, затем ::1.
    public static func dialHosts(_ target: ProxyTarget) -> [String] {
        switch target.kind {
        case .ipv4(let s), .ipv6(let s): return [s]
        case .domain: return ["127.0.0.1", "::1"]
        }
    }
}

public enum ProxyErrorCode: String, Codable, Equatable, Sendable {
    case auth
    case refused
    case timeout
    case protocolMismatch
    case ipv6Blocked
    case upstreamRejectsIP
    case invalidCredentialsLength
    case dnsFailed
    case closed
    case cancelled
    case badRequest
    case other
}

public struct ProxyError: LocalizedError, Equatable, Sendable {
    public let code: ProxyErrorCode
    public let message: String

    public init(_ code: ProxyErrorCode, _ message: String) {
        self.code = code
        self.message = message
    }

    public var errorDescription: String? { message }

    public var isProxyLevel: Bool {
        switch code {
        case .auth, .refused, .timeout, .protocolMismatch, .invalidCredentialsLength:
            return true
        case .ipv6Blocked, .upstreamRejectsIP, .dnsFailed, .closed, .cancelled, .badRequest, .other:
            return false
        }
    }

    public var friendlyHint: String {
        switch code {
        case .auth:
            return "Похоже, неверный логин/пароль прокси или продавец пускает только с разрешённых IP."
        case .refused:
            return "Порт прокси закрыт: проверьте адрес и порт."
        case .timeout:
            return "Прокси не отвечает: проверьте адрес, порт и что прокси активирован."
        case .protocolMismatch:
            return "Похоже, не тот тип прокси: попробуйте переключить SOCKS5 ↔ HTTP."
        case .invalidCredentialsLength:
            return "Логин или пароль прокси длиннее 255 байт (ограничение SOCKS5). Используйте HTTP-тип прокси или более короткие учётные данные."
        case .upstreamRejectsIP:
            return "Прокси отклоняет прямое подключение к IP-адресу (разрешает только домены). Выберите режим IPv6 «Авто» или «Не ограничивать»."
        case .ipv6Blocked, .dnsFailed, .closed, .cancelled, .badRequest, .other:
            return message
        }
    }
}

/// JSON-команды от родителя (`Persona`) в stdin `persona-proxy`.
public struct ProxyStartCommand: Codable, Sendable {
    public var cmd: String
    public var proxy: ProxyConfig
    public var password: String
    public var listenPort: Int?
    public var ipv6Policy: Ipv6Policy
    public var debug: Bool?
    public var logPath: String?
    /// nil/true — loopback-цели соединяются напрямую по lo0 (см. `LoopbackTarget`); false — всё через upstream.
    public var directLoopback: Bool?

    public init(proxy: ProxyConfig, password: String, listenPort: Int? = nil, ipv6Policy: Ipv6Policy = .allow,
                debug: Bool = false, logPath: String? = nil, directLoopback: Bool? = nil) {
        self.cmd = "start"
        self.proxy = proxy
        self.password = password
        self.listenPort = listenPort
        self.ipv6Policy = ipv6Policy
        self.debug = debug
        self.logPath = logPath
        self.directLoopback = directLoopback
    }
}

public struct ProxyControlCommand: Codable, Sendable {
    public var cmd: String            // "set_ipv6" | "stop" | "prune"
    public var ipv6Policy: Ipv6Policy?

    public init(cmd: String, ipv6Policy: Ipv6Policy? = nil) {
        self.cmd = cmd
        self.ipv6Policy = ipv6Policy
    }
}

/// JSON-события из stdout `persona-proxy` к родителю (`Persona`).
public struct ProxyEvent: Codable, Sendable {
    public var event: String          // "ready" | "upstream" | "error" | "log" | "stopped"
    public var port: Int?
    public var pid: Int32?
    public var interfaceName: String?
    public var localIP: String?
    public var errorCode: ProxyErrorCode?
    public var message: String?

    public init(event: String, port: Int? = nil, pid: Int32? = nil, interfaceName: String? = nil,
                localIP: String? = nil, errorCode: ProxyErrorCode? = nil, message: String? = nil) {
        self.event = event
        self.port = port
        self.pid = pid
        self.interfaceName = interfaceName
        self.localIP = localIP
        self.errorCode = errorCode
        self.message = message
    }
}

/// Защита от случайного попадания пароля, percent-encoded пароля или Base64 Basic Auth в логи/ошибки.
public enum SecretRedactor {
    public static func redact(_ text: String, password: String, username: String = "") -> String {
        var s = text
        if !username.isEmpty && !password.isEmpty {
            let b64 = Data("\(username):\(password)".utf8).base64EncodedString()
            if !b64.isEmpty {
                s = s.replacingOccurrences(of: b64, with: "***")
            }
        }
        if !password.isEmpty {
            if !username.isEmpty || password.utf8.count >= 2 {
                let colonB64 = Data(":\(password)".utf8).base64EncodedString()
                if colonB64.count >= 6 {
                    s = s.replacingOccurrences(of: colonB64, with: "***")
                }
            }
            if let encoded = password.addingPercentEncoding(withAllowedCharacters: .alphanumerics),
               encoded != password {
                s = s.replacingOccurrences(of: encoded, with: "***")
            }
            s = s.replacingOccurrences(of: password, with: "***")
        }
        return s
    }
}
