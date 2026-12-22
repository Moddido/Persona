import Foundation

public struct UpstreamLink: Sendable {
    public let socket: AsyncSocket
    public let leftover: Data

    public init(socket: AsyncSocket, leftover: Data = Data()) {
        self.socket = socket
        self.leftover = leftover
    }
}

/// Устанавливает исходящее TCP-соединение через upstream HTTP или SOCKS5 прокси напрямую по неблокирующим сокетам,
/// полностью игнорируя системный прокси macOS и переменные среды HTTP_PROXY.
public final class UpstreamConnector: Sendable {
    public let config: ProxyConfig
    public let password: String
    public let timeout: TimeInterval
    private let onUpstreamConnected: (@Sendable (String?, String?) -> Void)?

    public init(config: ProxyConfig, password: String, timeout: TimeInterval = 10,
                onUpstreamConnected: (@Sendable (String?, String?) -> Void)? = nil) {
        self.config = config
        self.password = password
        self.timeout = timeout
        self.onUpstreamConnected = onUpstreamConnected
    }

    public func validateCredentials() throws {
        guard let p = UInt16(exactly: config.port), p > 0 else {
            throw ProxyError(.badRequest, "Некорректный порт прокси: \(config.port)")
        }
        if config.type == .socks5 {
            if config.username.utf8.count > 255 || password.utf8.count > 255 {
                throw ProxyError(
                    .invalidCredentialsLength,
                    "Логин или пароль длиннее 255 байт (ограничение SOCKS5). Переключите тип на HTTP или сократите учётные данные."
                )
            }
            if config.username.isEmpty && !password.isEmpty {
                throw ProxyError(.auth, "SOCKS5 требует непустой логин при заданном пароле")
            }
        }
    }

    private func validatedPort() throws -> UInt16 {
        try validateCredentials()
        guard let p = UInt16(exactly: config.port), p > 0 else {
            throw ProxyError(.badRequest, "Некорректный порт прокси: \(config.port)")
        }
        return p
    }

    private static func isValidDomain(_ domain: String) -> Bool {
        let bytes = domain.utf8
        guard !bytes.isEmpty, bytes.count <= 253 else { return false }
        for b in bytes {
            let ok = (b >= 0x30 && b <= 0x39) // 0-9
                || (b >= 0x41 && b <= 0x5A)   // A-Z
                || (b >= 0x61 && b <= 0x7A)   // a-z
                || b == 0x2E                  // .
                || b == 0x2D                  // -
                || b == 0x5F                  // _
            if !ok { return false }
        }
        return true
    }

    public func connect(target: ProxyTarget) async throws -> UpstreamLink {
        let port = try validatedPort()
        if case .domain(let dom) = target.kind, !Self.isValidDomain(dom) {
            throw ProxyError(.badRequest, "Некорректное доменное имя")
        }
        let sock = try await AsyncSocket.connect(host: config.host, port: port, timeout: timeout)
        let info = sock.localEndpointInfo
        onUpstreamConnected?(info.interface, info.localIP)

        do {
            switch config.type {
            case .socks5:
                return try await handshakeSocks5(sock: sock, target: target)
            case .http:
                return try await handshakeHttpConnect(sock: sock, target: target)
            }
        } catch let pe as ProxyError where pe.code == .closed && !sock.isClosed {
            sock.close()
            throw ProxyError(.auth, "Прокси закрыл соединение во время рукопожатия")
        } catch {
            sock.close()
            throw error
        }
    }

    /// Открывает сырой сокет до HTTP-upstream для пересылки plain HTTP запроса (GET/POST и т.д. без CONNECT).
    public func openRawUpstream() async throws -> AsyncSocket {
        let port = try validatedPort()
        let sock = try await AsyncSocket.connect(host: config.host, port: port, timeout: timeout)
        let info = sock.localEndpointInfo
        onUpstreamConnected?(info.interface, info.localIP)
        return sock
    }

    public var proxyAuthorizationHeaderValue: String? {
        guard !config.username.isEmpty || !password.isEmpty else { return nil }
        let raw = "\(config.username):\(password)"
        return "Basic " + Data(raw.utf8).base64EncodedString()
    }

    // MARK: - SOCKS5

    private func handshakeSocks5(sock: AsyncSocket, target: ProxyTarget) async throws -> UpstreamLink {
        let hasAuth = !config.username.isEmpty
        let greeting: [UInt8] = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00]
        try await sock.writeAll(Data(greeting), timeout: timeout)

        let mReply = try await sock.readExact(2, timeout: timeout)
        let ver = mReply[mReply.startIndex]
        let method = mReply[mReply.index(after: mReply.startIndex)]

        if ver != 0x05 {
            if ver == UInt8(ascii: "H") || ver == UInt8(ascii: "<") || (ver >= 0x20 && ver <= 0x7E) {
                throw ProxyError(.protocolMismatch, "Прокси ответил HTTP-текстом вместо SOCKS5 (проверьте тип HTTP ↔ SOCKS5)")
            }
            throw ProxyError(.other, "Некорректный ответ SOCKS5 (версия \(ver))")
        }

        if method == 0x02 {
            guard hasAuth else {
                throw ProxyError(.auth, "Прокси требует логин и пароль")
            }
            let uBytes = [UInt8](config.username.utf8)
            let pBytes = [UInt8](password.utf8)
            guard uBytes.count <= 255, pBytes.count <= 255 else {
                throw ProxyError(.invalidCredentialsLength, "Логин или пароль длиннее 255 байт")
            }
            var auth = [UInt8]()
            auth.reserveCapacity(3 + uBytes.count + pBytes.count)
            auth.append(0x01)
            auth.append(UInt8(uBytes.count))
            auth.append(contentsOf: uBytes)
            auth.append(UInt8(pBytes.count))
            auth.append(contentsOf: pBytes)
            try await sock.writeAll(Data(auth), timeout: timeout)

            let aReply = try await sock.readExact(2, timeout: timeout)
            let status = aReply[aReply.index(after: aReply.startIndex)]
            if status != 0x00 {
                throw ProxyError(.auth, "Неверный логин или пароль SOCKS5 (код \(status))")
            }
        } else if method == 0xFF {
            throw ProxyError(.auth, "SOCKS5 прокси отклонил предложенные методы авторизации")
        } else if method != 0x00 {
            throw ProxyError(.auth, "SOCKS5 прокси выбрал неподдерживаемый метод авторизации (\(method))")
        }

        var req = [UInt8]([0x05, 0x01, 0x00])
        switch target.kind {
        case .ipv4(let ip):
            var addr = in_addr()
            guard inet_pton(AF_INET, ip, &addr) == 1 else {
                throw ProxyError(.badRequest, "Некорректный IPv4-адрес \(ip)")
            }
            req.append(0x01)
            withUnsafeBytes(of: addr) { req.append(contentsOf: $0) }
        case .ipv6(let ip6):
            let zoneStripped = ip6.split(separator: "%", maxSplits: 1).first.map(String.init) ?? ip6
            var addr6 = in6_addr()
            guard inet_pton(AF_INET6, zoneStripped, &addr6) == 1 else {
                throw ProxyError(.badRequest, "Некорректный IPv6-адрес \(ip6)")
            }
            req.append(0x04)
            withUnsafeBytes(of: addr6) { req.append(contentsOf: $0) }
        case .domain(let dom):
            let dBytes = [UInt8](dom.utf8)
            guard !dBytes.isEmpty, dBytes.count <= 255 else {
                throw ProxyError(.badRequest, "Некорректная длина домена: \(dom)")
            }
            req.append(0x03)
            req.append(UInt8(dBytes.count))
            req.append(contentsOf: dBytes)
        }
        req.append(UInt8((target.port >> 8) & 0xFF))
        req.append(UInt8(target.port & 0xFF))

        try await sock.writeAll(Data(req), timeout: timeout)

        let head = try await sock.readExact(4, timeout: timeout)
        let rVer = head[head.startIndex]
        let rep = head[head.index(head.startIndex, offsetBy: 1)]
        let atyp = head[head.index(head.startIndex, offsetBy: 3)]
        guard rVer == 0x05 else {
            throw ProxyError(.protocolMismatch, "Некорректная версия в ответе SOCKS5: \(rVer)")
        }

        // Обязательно дочитываем BND.ADDR + BND.PORT для ATYP 1, 3, 4 (чтобы не оставлять байты в потоке).
        switch atyp {
        case 0x01:
            _ = try await sock.readExact(4 + 2, timeout: timeout)
        case 0x04:
            _ = try await sock.readExact(16 + 2, timeout: timeout)
        case 0x03:
            let lenByte = try await sock.readExact(1, timeout: timeout)
            let dlen = Int(lenByte[lenByte.startIndex])
            _ = try await sock.readExact(dlen + 2, timeout: timeout)
        default:
            if rep == 0x00 {
                throw ProxyError(.other, "SOCKS5 вернул неизвестный ATYP \(atyp)")
            }
        }

        if rep != 0x00 {
            throw mapSocksReply(rep, target: target)
        }
        return UpstreamLink(socket: sock)
    }

    private func mapSocksReply(_ rep: UInt8, target: ProxyTarget) -> ProxyError {
        switch rep {
        case 0x02:
            if case .ipv4 = target.kind {
                return ProxyError(.upstreamRejectsIP, "Прокси запретил подключение к \(target.host) (SOCKS5 0x02)")
            }
            return ProxyError(.auth, "Подключение запрещено правилами прокси (SOCKS5 0x02)")
        case 0x03, 0x04, 0x05:
            return ProxyError(.refused, "Прокси не смог подключиться к \(target.host):\(target.port) (SOCKS5 0x\(String(rep, radix: 16)))")
        case 0x06:
            return ProxyError(.timeout, "TTL expired через прокси (SOCKS5 0x06)")
        default:
            return ProxyError(.other, "SOCKS5 ошибка подключения (код 0x\(String(rep, radix: 16)))")
        }
    }

    // MARK: - HTTP CONNECT

    private func handshakeHttpConnect(sock: AsyncSocket, target: ProxyTarget) async throws -> UpstreamLink {
        let hostFormatted: String
        switch target.kind {
        case .ipv6(let ip6): hostFormatted = "[\(ip6)]"
        case .ipv4(let h), .domain(let h): hostFormatted = h
        }
        let authority = "\(hostFormatted):\(target.port)"
        var req = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if let auth = proxyAuthorizationHeaderValue {
            req += "Proxy-Authorization: \(auth)\r\n"
        }
        req += "\r\n"
        try await sock.writeAll(Data(req.utf8), timeout: timeout)

        var buf = Data()
        let marker = Data([0x0D, 0x0A, 0x0D, 0x0A])
        let deadline = Date().addingTimeInterval(timeout)

        while true {
            if let range = buf.range(of: marker) {
                let headerData = buf[..<range.lowerBound]
                let leftover = Data(buf[range.upperBound...])
                guard let headerText = String(data: headerData, encoding: .utf8) ?? String(data: headerData, encoding: .isoLatin1) else {
                    throw ProxyError(.protocolMismatch, "Нечитаемый заголовок ответа HTTP-прокси")
                }
                let statusLine = headerText.components(separatedBy: "\r\n").first ?? ""
                let parts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
                guard parts.count >= 2, parts[0].uppercased().hasPrefix("HTTP/"), let code = Int(parts[1]) else {
                    throw ProxyError(.protocolMismatch, "Некорректный статус HTTP-прокси: \(statusLine)")
                }
                if (200...299).contains(code) {
                    return UpstreamLink(socket: sock, leftover: leftover)
                }
                if code == 407 {
                    throw ProxyError(.auth, "HTTP-прокси требует авторизацию (407 Proxy Authentication Required)")
                }
                if code == 403, case .ipv4 = target.kind {
                    throw ProxyError(.upstreamRejectsIP, "HTTP-прокси отклонил подключение к IP \(target.host) (403)")
                }
                throw ProxyError(.other, "HTTP-прокси вернул \(statusLine)")
            }

            if buf.count > 16384 {
                throw ProxyError(.protocolMismatch, "Заголовок ответа HTTP-прокси слишком длинный")
            }
            let rem = deadline.timeIntervalSinceNow
            if rem <= 0 {
                throw ProxyError(.timeout, "Таймаут ответа HTTP-прокси")
            }
            let chunk = try await sock.read(maxBytes: 4096, timeout: rem)
            if chunk.isEmpty {
                throw ProxyError(.closed, "HTTP-прокси закрыл соединение во время рукопожатия")
            }
            if buf.isEmpty, chunk.first == 0x05 {
                throw ProxyError(.protocolMismatch, "Прокси ответил SOCKS5 вместо HTTP (проверьте тип HTTP ↔ SOCKS5)")
            }
            buf.append(chunk)
        }
    }
}
