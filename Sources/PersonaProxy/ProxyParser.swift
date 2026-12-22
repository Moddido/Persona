import Foundation

public struct ParsedProxy: Equatable, Sendable {
    public var type: ProxyType?
    public var host: String
    public var port: Int
    public var username: String
    public var password: String

    public init(type: ProxyType?, host: String, port: Int, username: String, password: String) {
        self.type = type
        self.host = host
        self.port = port
        self.username = username
        self.password = password
    }
}

/// Разбирает строки вида:
///   scheme://user:pass@host:port
///   scheme://host:port:user:pass
///   host:port:user:pass
///   user:pass@host:port
///   host:port
/// Поддерживает IPv6 [::1]:port и ':' внутри пароля.
public enum ProxyStringParser {
    public static func parse(_ raw: String) -> ParsedProxy? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }

        var type: ProxyType?
        var hadScheme = false
        if let r = s.range(of: "://") {
            hadScheme = true
            let scheme = s[s.startIndex..<r.lowerBound].lowercased()
            switch scheme {
            case "socks5", "socks5h", "socks", "socks4", "socks4a": type = .socks5
            case "http", "https": type = .http
            default: return nil
            }
            s = String(s[r.upperBound...])
        }
        if s.hasSuffix("/") { s.removeLast() }

        // [ipv6]:port:user:pass (4-part с IPv6 в скобках)
        if s.hasPrefix("["),
           let closeBracket = s.firstIndex(of: "]") {
            let ipv6Host = String(s[s.index(after: s.startIndex)..<closeBracket])
            let after = s[s.index(after: closeBracket)...]
            if after.hasPrefix(":") {
                let restParts = after.dropFirst().split(separator: ":", omittingEmptySubsequences: false).map(String.init)
                if restParts.count >= 3,
                   !ipv6Host.isEmpty,
                   let port = Int(restParts[0]), (1...65535).contains(port) {
                    return ParsedProxy(
                        type: type,
                        host: ipv6Host,
                        port: port,
                        username: restParts[1],
                        password: restParts[2...].joined(separator: ":")
                    )
                }
            }
        }

        // host:port:user:pass раньше разбора '@' (если пароль содержит '@', а host содержит '.' и не содержит '@')
        let colonParts = s.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        if colonParts.count >= 4,
           colonParts[0].contains("."), !colonParts[0].contains("@"),
           let port = Int(colonParts[1]), (1...65535).contains(port) {
            return ParsedProxy(
                type: type,
                host: colonParts[0],
                port: port,
                username: colonParts[2],
                password: colonParts[3...].joined(separator: ":")
            )
        }

        // [user:pass@]host:port
        if let at = s.lastIndex(of: "@") {
            let cred = String(s[s.startIndex..<at])
            let hp = String(s[s.index(after: at)...])
            if let (host, port) = splitHostPort(hp) {
                var user = cred
                var pass = ""
                if let c = cred.firstIndex(of: ":") {
                    user = String(cred[cred.startIndex..<c])
                    pass = String(cred[cred.index(after: c)...])
                }
                return ParsedProxy(
                    type: type,
                    host: host,
                    port: port,
                    username: hadScheme ? (user.removingPercentEncoding ?? user) : user,
                    password: hadScheme ? (pass.removingPercentEncoding ?? pass) : pass
                )
            }
        }

        // [ipv6]:port (без user:pass@ или уже без @)
        if s.hasPrefix("["), let (host, port) = splitHostPort(s) {
            return ParsedProxy(type: type, host: host, port: port, username: "", password: "")
        }

        // host:port:user:pass (резервный разбор для host без точки, пароль может содержать ':')
        if colonParts.count >= 4,
           let port = Int(colonParts[1]), (1...65535).contains(port), !colonParts[0].isEmpty {
            return ParsedProxy(
                type: type,
                host: colonParts[0],
                port: port,
                username: colonParts[2],
                password: colonParts[3...].joined(separator: ":")
            )
        }

        // host:port
        if let (host, port) = splitHostPort(s) {
            return ParsedProxy(type: type, host: host, port: port, username: "", password: "")
        }
        return nil
    }

    private static func splitHostPort(_ s: String) -> (String, Int)? {
        if s.hasPrefix("[") {
            guard let closeBracket = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<closeBracket])
            let after = s[s.index(after: closeBracket)...]
            guard after.hasPrefix(":"), !host.isEmpty else { return nil }
            let portStr = after.dropFirst()
            guard let port = Int(portStr), (1...65535).contains(port) else { return nil }
            return (host, port)
        }
        guard let c = s.lastIndex(of: ":"), !s[s.startIndex..<c].contains(":") else { return nil }
        let host = String(s[s.startIndex..<c])
        guard !host.isEmpty, let port = Int(s[s.index(after: c)...]), (1...65535).contains(port) else { return nil }
        return (host, port)
    }
}
