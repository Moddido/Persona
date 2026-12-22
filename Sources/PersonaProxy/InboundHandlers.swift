import Darwin
import Foundation

private final class BufferedSocketReader {
    let socket: AsyncSocket
    var buffer = Data()

    init(socket: AsyncSocket, initial: Data = Data()) {
        self.socket = socket
        self.buffer = initial
    }

    func readExact(_ count: Int, timeout: TimeInterval = 10) async throws -> Data {
        let deadline = Date().addingTimeInterval(timeout)
        while buffer.count < count {
            let rem = deadline.timeIntervalSinceNow
            if rem <= 0 { throw ProxyError(.closed, "Таймаут чтения запроса клиента") }
            let chunk: Data
            do {
                chunk = try await socket.read(maxBytes: max(4096, count - buffer.count), timeout: rem)
            } catch {
                throw ProxyError(.closed, "Клиент закрыл соединение")
            }
            if chunk.isEmpty { throw ProxyError(.closed, "Клиент закрыл соединение") }
            buffer.append(chunk)
        }
        let prefix = Data(buffer.prefix(count))
        buffer.removeFirst(count)
        return prefix
    }

    func readUntilHeaderEnd(maxBytes: Int = 65_536, timeout: TimeInterval = 10) async throws -> (header: Data, leftover: Data) {
        let marker = Data([0x0D, 0x0A, 0x0D, 0x0A])
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if let range = buffer.range(of: marker) {
                let header = Data(buffer[..<range.lowerBound])
                let leftover = Data(buffer[range.upperBound...])
                buffer.removeAll()
                return (header, leftover)
            }
            if buffer.count > maxBytes {
                throw ProxyError(.badRequest, "HTTP-заголовок превышает \(maxBytes) байт")
            }
            let rem = deadline.timeIntervalSinceNow
            if rem <= 0 { throw ProxyError(.closed, "Таймаут чтения HTTP-заголовка") }
            let chunk: Data
            do {
                chunk = try await socket.read(maxBytes: 8192, timeout: rem)
            } catch {
                throw ProxyError(.closed, "Клиент закрыл соединение")
            }
            if chunk.isEmpty { throw ProxyError(.closed, "Клиент закрыл соединение") }
            buffer.append(chunk)
        }
    }

    func takeLeftover() -> Data {
        let d = buffer
        buffer.removeAll()
        return d
    }
}

public enum InboundHandler {
    private static let ipv6BlockedHttpResponse = Data(
        "HTTP/1.1 403 Forbidden\r\nX-Persona-Error: Ipv6Blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".utf8
    )

    public static func handle(
        client: AsyncSocket,
        connector: UpstreamConnector,
        resolver: DohIpv4Resolver,
        policy: @escaping @Sendable () -> Ipv6Policy,
        directLoopback: Bool = false,
        registerUpstream: @escaping @Sendable (AsyncSocket) -> Void,
        onError: @escaping @Sendable (ProxyError) -> Void
    ) async {
        defer { client.close() }

        do {
            guard let first = try? await client.read(maxBytes: 8192, timeout: 10), !first.isEmpty else { return }
            let reader = BufferedSocketReader(socket: client, initial: first)

            switch first[first.startIndex] {
            case 0x05:
                try await handleSocks5(reader: reader, connector: connector, resolver: resolver, policy: policy,
                                       directLoopback: directLoopback, registerUpstream: registerUpstream)
            case 0x04:
                return
            default:
                try await handleHttp(reader: reader, connector: connector, resolver: resolver, policy: policy,
                                     directLoopback: directLoopback, registerUpstream: registerUpstream)
            }
        } catch is CancellationError {
            return
        } catch let pe as ProxyError {
            if pe.code != .closed && pe.code != .cancelled {
                onError(pe)
            }
        } catch {
            onError(ProxyError(.other, error.localizedDescription))
        }
    }

    // MARK: - Policy Enforcement

    private enum PolicyResolution {
        case dialTarget(ProxyTarget)
        case rejectIpv6
    }

    private static func enforcePolicy(
        rawTarget: ProxyTarget,
        policy: Ipv6Policy,
        resolver: DohIpv4Resolver
    ) async throws -> PolicyResolution {
        switch rawTarget.kind {
        case .ipv4:
            return .dialTarget(rawTarget)
        case .ipv6:
            return policy == .allow ? .dialTarget(rawTarget) : .rejectIpv6
        case .domain(let host):
            switch policy {
            case .allow, .literalsOnly:
                return .dialTarget(rawTarget)
            case .dohStrict:
                do {
                    let v4s = try await resolver.resolveIPv4(host)
                    guard let chosen = v4s.first else { return .rejectIpv6 }
                    return .dialTarget(ProxyTarget(host: chosen, port: rawTarget.port, kind: .ipv4(chosen)))
                } catch let pe as ProxyError where pe.code == .ipv6Blocked {
                    return .rejectIpv6
                }
            }
        }
    }

    // MARK: - Loopback (127.0.0.0/8, ::1, localhost) — напрямую по lo0, не через upstream

    /// Ошибки локального сервиса (dev-сервер не запущен и т.п.) не считаются ошибками прокси и не уходят в `onError`.
    private static func connectLoopback(_ target: ProxyTarget) async -> AsyncSocket? {
        for host in LoopbackTarget.dialHosts(target) {
            if let s = try? await AsyncSocket.connect(host: host, port: target.port, timeout: 5) { return s }
        }
        return nil
    }

    private static let loopbackUnreachableHttpResponse = Data(
        "HTTP/1.1 502 Bad Gateway\r\nX-Persona-Error: LoopbackUnreachable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".utf8
    )

    // MARK: - SOCKS5 Inbound

    private static func handleSocks5(
        reader: BufferedSocketReader,
        connector: UpstreamConnector,
        resolver: DohIpv4Resolver,
        policy: () -> Ipv6Policy,
        directLoopback: Bool,
        registerUpstream: (AsyncSocket) -> Void
    ) async throws {
        let head = try await reader.readExact(2)
        guard head[head.startIndex] == 0x05 else { return }
        let nMethods = Int(head[head.index(after: head.startIndex)])
        let methods = try await reader.readExact(nMethods)
        guard methods.contains(0x00) else {
            try? await reader.socket.writeAll(Data([0x05, 0xFF]), timeout: 5)
            return
        }
        guard (try? await reader.socket.writeAll(Data([0x05, 0x00]), timeout: 5)) != nil else { return }

        let reqHead = try await reader.readExact(4)
        let ver = reqHead[reqHead.startIndex]
        let cmd = reqHead[reqHead.index(reqHead.startIndex, offsetBy: 1)]
        let atyp = reqHead[reqHead.index(reqHead.startIndex, offsetBy: 3)]
        guard ver == 0x05 else { return }
        guard cmd == 0x01 else {
            try? await reader.socket.writeAll(Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
            return
        }

        let targetHost: String
        let kind: ProxyAddressKind
        switch atyp {
        case 0x01:
            let ipBytes = try await reader.readExact(4)
            let b = [UInt8](ipBytes)
            let s = "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
            targetHost = s
            kind = .ipv4(s)
        case 0x03:
            let lenByte = try await reader.readExact(1)
            let dLen = Int(lenByte[lenByte.startIndex])
            let dBytes = try await reader.readExact(dLen)
            guard let dom = String(data: dBytes, encoding: .utf8), !dom.isEmpty else {
                try? await reader.socket.writeAll(Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
                return
            }
            let parsed = ProxyTarget.parse(host: dom, port: 0)
            targetHost = parsed.host
            kind = parsed.kind
        case 0x04:
            let ip6Bytes = try await reader.readExact(16)
            var addr6 = in6_addr()
            _ = ip6Bytes.withUnsafeBytes { raw in
                memcpy(&addr6, raw.baseAddress, 16)
            }
            var strBuf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr6, &strBuf, socklen_t(strBuf.count))
            let chars = strBuf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
            let s = String(decoding: chars, as: UTF8.self)
            targetHost = s
            kind = .ipv6(s)
        default:
            try? await reader.socket.writeAll(Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
            return
        }

        let portBytes = try await reader.readExact(2)
        let pb = [UInt8](portBytes)
        let port = (UInt16(pb[0]) << 8) | UInt16(pb[1])
        let rawTarget = ProxyTarget(host: targetHost, port: port, kind: kind)

        if directLoopback && LoopbackTarget.isLoopback(rawTarget) {
            guard let local = await connectLoopback(rawTarget) else {
                try? await reader.socket.writeAll(Data([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
                return
            }
            defer { local.close() }
            guard (try? await reader.socket.writeAll(Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)) != nil else { return }
            await Relay.bidirectional(client: reader.socket, upstream: local, initialToUpstream: reader.takeLeftover())
            return
        }

        let activePolicy = policy()
        let dialTarget: ProxyTarget
        do {
            switch try await enforcePolicy(rawTarget: rawTarget, policy: activePolicy, resolver: resolver) {
            case .dialTarget(let t): dialTarget = t
            case .rejectIpv6:
                try? await reader.socket.writeAll(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
                return
            }
        } catch {
            try? await reader.socket.writeAll(Data([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
            throw error
        }

        let link: UpstreamLink
        do {
            link = try await connector.connect(target: dialTarget)
        } catch let pe as ProxyError {
            let replyCode: UInt8 = pe.code == .upstreamRejectsIP ? 0x02 : 0x05
            try? await reader.socket.writeAll(Data([0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)
            throw pe
        }

        registerUpstream(link.socket)
        defer { link.socket.close() }

        guard (try? await reader.socket.writeAll(Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), timeout: 5)) != nil else { return }
        let leftover = reader.takeLeftover()
        await Relay.bidirectional(
            client: reader.socket,
            upstream: link.socket,
            initialToClient: link.leftover,
            initialToUpstream: leftover
        )
    }

    // MARK: - HTTP Inbound (CONNECT + Plain HTTP)

    private static func handleHttp(
        reader: BufferedSocketReader,
        connector: UpstreamConnector,
        resolver: DohIpv4Resolver,
        policy: () -> Ipv6Policy,
        directLoopback: Bool,
        registerUpstream: (AsyncSocket) -> Void
    ) async throws {
        let (headerData, leftoverClient) = try await reader.readUntilHeaderEnd()
        guard Self.isValidHeaderBytes(headerData),
              let headerString = String(data: headerData, encoding: .utf8) ?? String(data: headerData, encoding: .isoLatin1) else {
            try? await reader.socket.writeAll(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            return
        }

        let lines = headerString.components(separatedBy: "\r\n")
        for line in lines.dropFirst() where !line.isEmpty {
            if line.first == " " || line.first == "\t" {
                try? await reader.socket.writeAll(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
                return
            }
        }
        guard let requestLine = lines.first else {
            try? await reader.socket.writeAll(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            return
        }
        let reqParts = requestLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard reqParts.count == 3 else {
            try? await reader.socket.writeAll(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            return
        }

        let method = String(reqParts[0]).uppercased()
        let rawTargetStr = String(reqParts[1])
        let httpVersion = String(reqParts[2])

        if method == "CONNECT" {
            try await handleHttpConnect(
                client: reader.socket,
                authority: rawTargetStr,
                leftoverClient: leftoverClient,
                connector: connector,
                resolver: resolver,
                policy: policy,
                directLoopback: directLoopback,
                registerUpstream: registerUpstream
            )
        } else {
            try await handlePlainHttp(
                client: reader.socket,
                method: String(reqParts[0]),
                rawURI: rawTargetStr,
                httpVersion: httpVersion,
                headerLines: Array(lines.dropFirst()),
                leftoverClient: leftoverClient,
                connector: connector,
                resolver: resolver,
                policy: policy,
                directLoopback: directLoopback,
                registerUpstream: registerUpstream
            )
        }
    }

    private static func parseAuthority(_ authority: String, defaultPort: UInt16?) -> (host: String, port: UInt16)? {
        if authority.hasPrefix("[") {
            guard let closeIdx = authority.firstIndex(of: "]") else { return nil }
            let host = String(authority[authority.index(after: authority.startIndex)..<closeIdx])
            let after = authority[authority.index(after: closeIdx)...]
            if after.isEmpty {
                guard let def = defaultPort else { return nil }
                return (host, def)
            }
            guard after.hasPrefix(":"), let port = UInt16(after.dropFirst()), port > 0 else { return nil }
            return (host, port)
        }
        if let colon = authority.lastIndex(of: ":") {
            if authority[..<colon].contains(":") {
                // Голый IPv6 без скобок
                guard let def = defaultPort else { return nil }
                return (authority, def)
            }
            let host = String(authority[..<colon])
            guard !host.isEmpty, let port = UInt16(authority[authority.index(after: colon)...]), port > 0 else { return nil }
            return (host, port)
        }
        guard !authority.isEmpty, let def = defaultPort else { return nil }
        return (authority, def)
    }

    private static func handleHttpConnect(
        client: AsyncSocket,
        authority: String,
        leftoverClient: Data,
        connector: UpstreamConnector,
        resolver: DohIpv4Resolver,
        policy: () -> Ipv6Policy,
        directLoopback: Bool,
        registerUpstream: (AsyncSocket) -> Void
    ) async throws {
        guard let parsed = parseAuthority(authority, defaultPort: 443) else {
            try? await client.writeAll(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            return
        }
        let rawTarget = ProxyTarget.parse(host: parsed.host, port: parsed.port)

        if directLoopback && LoopbackTarget.isLoopback(rawTarget) {
            guard let local = await connectLoopback(rawTarget) else {
                try? await client.writeAll(loopbackUnreachableHttpResponse, timeout: 5)
                return
            }
            defer { local.close() }
            guard (try? await client.writeAll(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), timeout: 5)) != nil else { return }
            await Relay.bidirectional(client: client, upstream: local, initialToUpstream: leftoverClient)
            return
        }

        let activePolicy = policy()
        let dialTarget: ProxyTarget
        do {
            switch try await enforcePolicy(rawTarget: rawTarget, policy: activePolicy, resolver: resolver) {
            case .dialTarget(let t): dialTarget = t
            case .rejectIpv6:
                try? await client.writeAll(ipv6BlockedHttpResponse, timeout: 5)
                return
            }
        } catch let pe as ProxyError {
            let status = pe.code == .auth ? "407 Proxy Authentication Required" : "502 Bad Gateway"
            try? await client.writeAll(Data("HTTP/1.1 \(status)\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            throw pe
        }

        let link: UpstreamLink
        do {
            link = try await connector.connect(target: dialTarget)
        } catch let pe as ProxyError {
            let status: String
            switch pe.code {
            case .upstreamRejectsIP: status = "403 Forbidden\r\nX-Persona-Error: UpstreamRejectsIP"
            case .auth: status = "407 Proxy Authentication Required"
            default: status = "502 Bad Gateway"
            }
            try? await client.writeAll(Data("HTTP/1.1 \(status)\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            throw pe
        }

        registerUpstream(link.socket)
        defer { link.socket.close() }

        guard (try? await client.writeAll(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), timeout: 5)) != nil else { return }
        await Relay.bidirectional(
            client: client,
            upstream: link.socket,
            initialToClient: link.leftover,
            initialToUpstream: leftoverClient
        )
    }

    private static func isValidHeaderBytes(_ data: Data) -> Bool {
        let bytes = [UInt8](data)
        for i in bytes.indices {
            let b = bytes[i]
            if b == 0x00 { return false }
            if b == 0x0A && (i == 0 || bytes[i - 1] != 0x0D) { return false }
            if b == 0x0D && (i + 1 >= bytes.count || bytes[i + 1] != 0x0A) { return false }
        }
        return true
    }

    private static func extractRawOriginPath(from rawURI: String) -> String? {
        guard rawURI.lowercased().hasPrefix("http://") else { return nil }
        let afterScheme = rawURI.dropFirst(7)
        let bodyBeforeFragment = afterScheme.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? afterScheme[...]
        if let slashIdx = bodyBeforeFragment.firstIndex(of: "/") {
            let rest = String(bodyBeforeFragment[slashIdx...])
            return rest.isEmpty ? "/" : rest
        }
        if let qIdx = bodyBeforeFragment.firstIndex(of: "?") {
            return "/" + String(bodyBeforeFragment[qIdx...])
        }
        return "/"
    }

    private static func sendUpstreamErrorResponse(client: AsyncSocket, error: ProxyError) async {
        let status: String
        switch error.code {
        case .upstreamRejectsIP: status = "403 Forbidden\r\nX-Persona-Error: UpstreamRejectsIP"
        case .auth: status = "407 Proxy Authentication Required"
        default: status = "502 Bad Gateway"
        }
        try? await client.writeAll(Data("HTTP/1.1 \(status)\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
    }

    private static func handlePlainHttp(
        client: AsyncSocket,
        method: String,
        rawURI: String,
        httpVersion: String,
        headerLines: [String],
        leftoverClient: Data,
        connector: UpstreamConnector,
        resolver: DohIpv4Resolver,
        policy: () -> Ipv6Policy,
        directLoopback: Bool,
        registerUpstream: (AsyncSocket) -> Void
    ) async throws {
        guard rawURI.lowercased().hasPrefix("http://"),
              let components = URLComponents(string: rawURI),
              let targetHost = components.host, !targetHost.isEmpty,
              let port = UInt16(exactly: components.port ?? 80), port > 0,
              let originPath = extractRawOriginPath(from: rawURI) else {
            try? await client.writeAll(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), timeout: 5)
            return
        }

        let rawTarget = ProxyTarget.parse(host: targetHost, port: port)

        // Собираем hop-by-hop заголовки из Connection, помимо стандартных
        var connectionTokens: Set<String> = [
            "proxy-connection", "proxy-authorization", "connection",
            "keep-alive", "te", "trailer",
        ]
        var hasUpgrade = false
        for line in headerLines where !line.isEmpty {
            guard let colonIdx = line.firstIndex(of: ":") else { continue }
            let nameLower = String(line[..<colonIdx]).trimmingCharacters(in: .whitespaces).lowercased()
            if nameLower == "connection" {
                let val = String(line[line.index(after: colonIdx)...])
                for tok in val.split(separator: ",") {
                    let t = tok.trimmingCharacters(in: .whitespaces).lowercased()
                    if t == "upgrade" {
                        hasUpgrade = true
                    } else if !t.isEmpty {
                        connectionTokens.insert(t)
                    }
                }
            } else if nameLower == "upgrade" {
                hasUpgrade = true
            }
        }

        var hasHost = false
        var filteredHeaders: [String] = []
        for line in headerLines where !line.isEmpty {
            let colonIdx = line.firstIndex(of: ":")
            let nameLower = colonIdx.map { String(line[..<$0]).trimmingCharacters(in: .whitespaces).lowercased() } ?? ""
            if connectionTokens.contains(nameLower) {
                continue
            }
            if nameLower == "host" {
                hasHost = true
            }
            filteredHeaders.append(line)
        }
        if !hasHost {
            let formattedHost: String
            switch rawTarget.kind {
            case .ipv6(let s): formattedHost = "[\(s)]"
            default: formattedHost = rawTarget.host
            }
            filteredHeaders.insert("Host: \(port == 80 ? formattedHost : "\(formattedHost):\(port)")", at: 0)
        }
        if hasUpgrade {
            filteredHeaders.append("Connection: Upgrade")
        } else {
            filteredHeaders.append("Connection: close")
        }

        if directLoopback && LoopbackTarget.isLoopback(rawTarget) {
            guard let local = await connectLoopback(rawTarget) else {
                try? await client.writeAll(loopbackUnreachableHttpResponse, timeout: 5)
                return
            }
            defer { local.close() }
            let payload = "\(method) \(originPath) \(httpVersion)\r\n" + filteredHeaders.joined(separator: "\r\n") + "\r\n\r\n"
            guard (try? await local.writeAll(Data(payload.utf8), timeout: 10)) != nil else { return }
            await Relay.bidirectional(client: client, upstream: local, initialToUpstream: leftoverClient)
            return
        }

        let activePolicy = policy()
        let dialTarget: ProxyTarget
        do {
            switch try await enforcePolicy(rawTarget: rawTarget, policy: activePolicy, resolver: resolver) {
            case .dialTarget(let t): dialTarget = t
            case .rejectIpv6:
                try? await client.writeAll(ipv6BlockedHttpResponse, timeout: 5)
                return
            }
        } catch let pe as ProxyError {
            await sendUpstreamErrorResponse(client: client, error: pe)
            throw pe
        }

        if connector.config.type == .http {
            // Прямая пересылка plain HTTP на HTTP-прокси (канонический URI из проверенного dialTarget + raw originPath).
            let targetHostStr: String
            switch dialTarget.kind {
            case .ipv6(let s): targetHostStr = "[\(s)]"
            default: targetHostStr = dialTarget.host
            }
            let portPart = port == 80 ? "" : ":\(port)"
            let forwardURI = "http://\(targetHostStr)\(portPart)\(originPath)"
            if let auth = connector.proxyAuthorizationHeaderValue {
                filteredHeaders.append("Proxy-Authorization: \(auth)")
            }
            let payload = "\(method) \(forwardURI) \(httpVersion)\r\n" + filteredHeaders.joined(separator: "\r\n") + "\r\n\r\n"

            let upSock: AsyncSocket
            do {
                upSock = try await connector.openRawUpstream()
            } catch let pe as ProxyError {
                await sendUpstreamErrorResponse(client: client, error: pe)
                throw pe
            }
            registerUpstream(upSock)
            defer { upSock.close() }
            try await upSock.writeAll(Data(payload.utf8), timeout: 10)
            await Relay.bidirectional(
                client: client,
                upstream: upSock,
                initialToClient: Data(),
                initialToUpstream: leftoverClient
            )
        } else {
            // Через SOCKS5: туннель до целевого хоста + origin-form HTTP-запрос.
            let link: UpstreamLink
            do {
                link = try await connector.connect(target: dialTarget)
            } catch let pe as ProxyError {
                await sendUpstreamErrorResponse(client: client, error: pe)
                throw pe
            }
            registerUpstream(link.socket)
            defer { link.socket.close() }

            let payload = "\(method) \(originPath) \(httpVersion)\r\n" + filteredHeaders.joined(separator: "\r\n") + "\r\n\r\n"
            try await link.socket.writeAll(Data(payload.utf8), timeout: 10)
            await Relay.bidirectional(
                client: client,
                upstream: link.socket,
                initialToClient: link.leftover,
                initialToUpstream: leftoverClient
            )
        }
    }
}
