import Foundation
import os

/// Обёртка над `URLSession` и внутренним DoH-слушателем с блокировкой на время создания задач.
/// Гарантирует, что `dataTask(with:)` никогда не вызовется на уже инвалидированной `URLSession`
/// (защита от ObjC-исключения CFNetwork `Task created in a session that has been invalidated`).
internal final class DohSessionBox: @unchecked Sendable {
    private struct State {
        var session: URLSession?
        var invalidated = false
    }

    private final class CallState: @unchecked Sendable {
        struct Inner {
            var cancelled = false
            var resumed = false
            var task: URLSessionDataTask?
        }
        let lock = OSAllocatedUnfairLock(initialState: Inner())
    }

    private let state: OSAllocatedUnfairLock<State>
    private let listener: AsyncSocket
    private let listenerTask: Task<Void, Never>
    let lastTunnelError: OSAllocatedUnfairLock<ProxyError?>

    init(
        session: URLSession,
        listener: AsyncSocket,
        listenerTask: Task<Void, Never>,
        lastTunnelError: OSAllocatedUnfairLock<ProxyError?> = OSAllocatedUnfairLock(initialState: nil)
    ) {
        self.state = OSAllocatedUnfairLock(initialState: State(session: session))
        self.listener = listener
        self.listenerTask = listenerTask
        self.lastTunnelError = lastTunnelError
    }

    deinit {
        invalidate()
    }

    var isInvalidated: Bool {
        state.withLock { $0.invalidated }
    }

    func invalidate() {
        let sessToInvalidate: URLSession? = state.withLock { st in
            guard !st.invalidated else { return nil }
            st.invalidated = true
            let s = st.session
            st.session = nil
            return s
        }
        sessToInvalidate?.invalidateAndCancel()
        listenerTask.cancel()
        listener.close()
    }

    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let call = CallState()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<(Data, URLResponse), Error>) in
                @Sendable func resumeOnce(_ result: Result<(Data, URLResponse), Error>) {
                    let shouldResume = call.lock.withLock { inner -> Bool in
                        if inner.resumed { return false }
                        inner.resumed = true
                        inner.task = nil
                        return true
                    }
                    if shouldResume {
                        cont.resume(with: result)
                    }
                }

                let created: URLSessionDataTask? = state.withLock { st in
                    guard !st.invalidated, let sess = st.session else { return nil }
                    if call.lock.withLock({ $0.cancelled }) { return nil }

                    let task = sess.dataTask(with: request) { data, resp, err in
                        if let err {
                            resumeOnce(.failure(err))
                            return
                        }
                        guard let resp else {
                            resumeOnce(.failure(ProxyError(.dnsFailed, "DoH: пустой ответ")))
                            return
                        }
                        resumeOnce(.success((data ?? Data(), resp)))
                    }

                    let cancelRace = call.lock.withLock { inner -> Bool in
                        if inner.cancelled { return true }
                        inner.task = task
                        return false
                    }
                    if cancelRace {
                        task.cancel()
                        return nil
                    }
                    task.resume()
                    return task
                }

                if created == nil {
                    resumeOnce(.failure(CancellationError()))
                }
            }
        } onCancel: {
            let taskToCancel = call.lock.withLock { inner -> URLSessionDataTask? in
                inner.cancelled = true
                return inner.task
            }
            taskToCancel?.cancel()
        }
    }
}

/// IPv4-резолвер поверх DoH (1.1.1.1 / 1.0.0.1 RFC 8484), туннелируемый строго через upstream-прокси
/// по отдельному внутреннему loopback-слушателю с белым списком `{1.1.1.1:443, 1.0.0.1:443}`.
public actor DohIpv4Resolver {
    private static let dohServers = ["1.1.1.1", "1.0.0.1"]
    private static let allowedTargets: Set<String> = ["1.1.1.1", "1.0.0.1"]
    private static let maxCacheEntries = 512
    private static let maxBodyBytes = 64 * 1024
    private static let minTTL: TimeInterval = 30
    private static let maxTTL: TimeInterval = 600
    private static let negativeTTL: TimeInterval = 20

    private struct CacheEntry {
        var addresses: [String]          // пустой массив = кешированный NXDOMAIN/NODATA
        var isNxdomain: Bool = false
        var expiresAt: ContinuousClock.Instant
    }

    private struct HttpStatusError: Error {
        let statusCode: Int
    }

    private let connector: UpstreamConnector
    private let clock = ContinuousClock()
    private var cache: [String: CacheEntry] = [:]
    private var inFlight: [String: Task<[String], Error>] = [:]

    private var sessionBox: DohSessionBox?
    private var sessionGeneration: UInt64 = 0
    private var closed = false
    private(set) public var queryCount = 0

    /// Хук для модульных тестов (позволяет проверять кэш/коалесинг без реального интернета).
    public var testResolveOverride: (@Sendable (String) async throws -> [String])?
    /// Низкоуровневый транспортный хук для модульных тестов (`DnsWire`, кэш, ретраи без интернета).
    public var testTransport: (@Sendable (String, Data) async throws -> Data)?

    public init(
        connector: UpstreamConnector,
        testResolveOverride: (@Sendable (String) async throws -> [String])? = nil,
        testTransport: (@Sendable (String, Data) async throws -> Data)? = nil
    ) {
        self.connector = connector
        self.testResolveOverride = testResolveOverride
        self.testTransport = testTransport
    }

    /// Сбрасывает внутренний DoH-пул `URLSession` и loopback-слушатель при смене сети/VPN.
    public func resetTransport() {
        sessionBox?.invalidate()
        sessionBox = nil
        sessionGeneration &+= 1
    }

    public func stop() {
        closed = true
        for t in inFlight.values { t.cancel() }
        inFlight.removeAll()
        resetTransport()
    }

    public func resolveIPv4(_ rawHost: String) async throws -> [String] {
        guard !closed else { throw ProxyError(.closed, "DoH резолвер остановлен") }
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty else { throw ProxyError(.dnsFailed, "Пустое имя хоста") }

        let now = clock.now
        if let hit = cache[host] {
            if now < hit.expiresAt {
                if hit.addresses.isEmpty {
                    if hit.isNxdomain {
                        throw ProxyError(.dnsFailed, "\(host): домен не существует (кэш DNS)")
                    }
                    throw ProxyError(.ipv6Blocked, "\(host): нет IPv4-адресов (кэш DNS)")
                }
                return hit.addresses
            }
            cache.removeValue(forKey: host)
        }

        if let existing = inFlight[host] {
            return try await existing.value
        }

        let task = Task<[String], Error> { [weak self] in
            guard let self else { throw ProxyError(.closed, "Резолвер остановлен") }
            return try await self.performQuery(host: host)
        }
        inFlight[host] = task
        do {
            let result = try await task.value
            inFlight.removeValue(forKey: host)
            return result
        } catch {
            inFlight.removeValue(forKey: host)
            throw error
        }
    }

    private func performQuery(host: String) async throws -> [String] {
        queryCount += 1

        if let override = testResolveOverride {
            do {
                let addrs = try await override(host)
                if addrs.isEmpty {
                    storeCache(host: host, addresses: [], ttl: Self.negativeTTL)
                    throw ProxyError(.ipv6Blocked, "\(host): нет A-записей (IPv4)")
                }
                storeCache(host: host, addresses: addrs, ttl: 120)
                return addrs
            } catch let pe as ProxyError {
                throw pe
            } catch {
                throw ProxyError(.dnsFailed, "\(host): ошибка DoH (\(error.localizedDescription))")
            }
        }

        let wireQuery = try DnsWire.buildQueryA(host: host)
        let customTransport = testTransport
        let startGeneration: UInt64
        if customTransport == nil {
            _ = try activeSessionBox()
        }
        startGeneration = sessionGeneration

        // Хеджированный параллельный запрос: 1.1.1.1 сразу, 1.0.0.1 через 1.2с, общий бюджет 5с.
        let respBytes: Data
        do {
            respBytes = try await withThrowingTaskGroup(of: Result<Data, Error>.self) { group in
                group.addTask {
                    await self.queryServer(serverIP: "1.1.1.1", query: wireQuery, transport: customTransport, timeout: 4.5)
                }
                group.addTask {
                    try? await Task.sleep(for: .milliseconds(1200))
                    if Task.isCancelled { return .failure(CancellationError()) }
                    return await self.queryServer(serverIP: "1.0.0.1", query: wireQuery, transport: customTransport, timeout: 3.8)
                }

                var lastError: ProxyError = ProxyError(.dnsFailed, "\(host): DoH не ответил")
                var sawHttpStatusError = false

                while let next = await group.nextResult() {
                    switch next {
                    case .success(.success(let data)):
                        group.cancelAll()
                        return data
                    case .success(.failure(let err)):
                        if let hs = err as? HttpStatusError {
                            sawHttpStatusError = true
                            lastError = ProxyError(.dnsFailed, "\(host): DoH HTTP \(hs.statusCode)")
                        } else if let pe = err as? ProxyError {
                            if pe.isProxyLevel || pe.code == .upstreamRejectsIP {
                                group.cancelAll()
                                throw pe
                            }
                            lastError = pe
                        } else if !(err is CancellationError) {
                            lastError = ProxyError(.dnsFailed, "\(host): DoH \(err.localizedDescription)")
                        }
                    case .failure(let err):
                        if !(err is CancellationError) {
                            lastError = ProxyError(.dnsFailed, "\(host): \(err.localizedDescription)")
                        }
                    }
                }
                if !sawHttpStatusError, customTransport == nil, self.sessionGeneration == startGeneration {
                    self.resetTransport()
                }
                throw lastError
            }
        } catch {
            throw error
        }

        guard let parsed = DnsWire.parseResponse(respBytes) else {
            throw ProxyError(.dnsFailed, "\(host): некорректный DNS-ответ от DoH")
        }
        if parsed.rcode == 3 {
            storeCache(host: host, addresses: [], isNxdomain: true, ttl: Self.negativeTTL)
            throw ProxyError(.dnsFailed, "\(host): домен не существует (NXDOMAIN)")
        }
        if parsed.rcode != 0 {
            // SERVFAIL / прочее — не кешируем!
            throw ProxyError(.dnsFailed, "\(host): DNS вернул код RCODE \(parsed.rcode)")
        }
        if parsed.ipv4.isEmpty {
            storeCache(host: host, addresses: [], isNxdomain: false, ttl: Self.negativeTTL)
            throw ProxyError(.ipv6Blocked, "\(host): у домена нет IPv4-адреса (только IPv6)")
        }
        let clampedTtl = min(Self.maxTTL, max(Self.minTTL, TimeInterval(parsed.minTtl)))
        storeCache(host: host, addresses: parsed.ipv4, ttl: clampedTtl)
        return parsed.ipv4
    }

    private func storeCache(host: String, addresses: [String], isNxdomain: Bool = false, ttl: TimeInterval) {
        let now = clock.now
        if cache.count >= Self.maxCacheEntries, cache[host] == nil {
            cache = cache.filter { now < $0.value.expiresAt }
            if cache.count >= Self.maxCacheEntries {
                let oldest = cache.sorted { $0.value.expiresAt < $1.value.expiresAt }.prefix(cache.count / 2)
                for kv in oldest { cache.removeValue(forKey: kv.key) }
            }
        }
        cache[host] = CacheEntry(addresses: addresses, isNxdomain: isNxdomain, expiresAt: now.advanced(by: .seconds(ttl)))
    }

    private func activeSessionBox() throws -> DohSessionBox {
        guard !closed else { throw ProxyError(.closed, "DoH резолвер остановлен") }
        return try ensureSessionBox()
    }

    private nonisolated func queryServer(
        serverIP: String,
        query: Data,
        transport: (@Sendable (String, Data) async throws -> Data)?,
        timeout: TimeInterval
    ) async -> Result<Data, Error> {
        var usedBox: DohSessionBox?
        do {
            if let transport {
                let data = try await transport(serverIP, query)
                guard data.count <= Self.maxBodyBytes else {
                    return .failure(ProxyError(.dnsFailed, "DoH ответ слишком велик"))
                }
                return .success(data)
            }
            guard let url = URL(string: "https://\(serverIP)/dns-query") else {
                return .failure(ProxyError(.dnsFailed, "Некорректный DoH URL"))
            }
            var req = URLRequest(url: url, timeoutInterval: timeout)
            req.httpMethod = "POST"
            req.httpBody = query
            req.assumesHTTP3Capable = false
            req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
            req.setValue("application/dns-message", forHTTPHeaderField: "Accept")

            var activeBox = try await self.activeSessionBox()
            usedBox = activeBox
            let (data, resp): (Data, URLResponse)
            do {
                (data, resp) = try await activeBox.data(for: req)
            } catch where !Task.isCancelled && activeBox.isInvalidated {
                // Во время запроса сработал resetTransport() (смена VPN/сети) — один раз повторяем на свежей сессии.
                activeBox = try await self.activeSessionBox()
                usedBox = activeBox
                (data, resp) = try await activeBox.data(for: req)
            }

            guard let http = resp as? HTTPURLResponse else {
                return .failure(ProxyError(.dnsFailed, "DoH: не HTTP ответ"))
            }
            guard http.statusCode == 200 else {
                return .failure(HttpStatusError(statusCode: http.statusCode))
            }
            guard data.count <= Self.maxBodyBytes else {
                return .failure(ProxyError(.dnsFailed, "DoH ответ слишком велик"))
            }
            return .success(data)
        } catch {
            if let tunnelErr = usedBox?.lastTunnelError.withLock({ $0 }),
               tunnelErr.isProxyLevel || tunnelErr.code == .upstreamRejectsIP {
                return .failure(tunnelErr)
            }
            return .failure(error)
        }
    }

    private func ensureSessionBox() throws -> DohSessionBox {
        if let box = sessionBox, !box.isInvalidated { return box }
        let listener = try AsyncSocket.listenLoopback(port: 0)
        let port = Int(listener.boundPort)

        let conn = self.connector
        let errBox = OSAllocatedUnfairLock<ProxyError?>(initialState: nil)
        let acceptTask = Task.detached(priority: .userInitiated) {
            while !Task.isCancelled && !listener.isClosed {
                do {
                    let client = try await listener.accept()
                    Task.detached(priority: .userInitiated) {
                        await Self.handleInternalDohTunnel(client: client, connector: conn, errorBox: errBox)
                    }
                } catch {
                    if listener.isClosed || Task.isCancelled { break }
                }
            }
        }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [
            "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": port,
            "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": port,
            "SOCKSEnable": 0,
            "ProxyAutoConfigEnable": 0,
            "ProxyAutoDiscoveryEnable": 0,
            "ExceptionsList": [] as [String],
        ]
        cfg.httpMaximumConnectionsPerHost = 2
        cfg.timeoutIntervalForRequest = 5
        cfg.timeoutIntervalForResource = 5
        cfg.waitsForConnectivity = false
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let sess = URLSession(configuration: cfg)
        let box = DohSessionBox(session: sess, listener: listener, listenerTask: acceptTask, lastTunnelError: errBox)
        self.sessionBox = box
        return box
    }

    /// Внутренний прокси исключительно для `{1.1.1.1, 1.0.0.1}:443` без обращения к DoH (предотвращает цикл).
    private nonisolated static func handleInternalDohTunnel(
        client: AsyncSocket,
        connector: UpstreamConnector,
        errorBox: OSAllocatedUnfairLock<ProxyError?>
    ) async {
        defer { client.close() }
        do {
            var buf = Data()
            let marker = Data([0x0D, 0x0A, 0x0D, 0x0A])
            var headEnd: Data.Index?
            while headEnd == nil {
                let chunk = try await client.read(maxBytes: 4096, timeout: 5)
                if chunk.isEmpty { return }
                buf.append(chunk)
                if let r = buf.range(of: marker) {
                    headEnd = r.upperBound
                    break
                }
                if buf.count > 8192 {
                    try? await client.writeAll(Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8), timeout: 2)
                    return
                }
            }
            guard let endIdx = headEnd else { return }
            let headerData = buf[..<buf.index(endIdx, offsetBy: -4)]
            let extra = Data(buf[endIdx...])
            guard let text = String(data: headerData, encoding: .utf8),
                  let firstLine = text.components(separatedBy: "\r\n").first else {
                try? await client.writeAll(Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8), timeout: 2)
                return
            }
            let parts = firstLine.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 2, parts[0].uppercased() == "CONNECT" else {
                try? await client.writeAll(Data("HTTP/1.1 403 Forbidden\r\n\r\n".utf8), timeout: 2)
                return
            }
            let authParts = parts[1].split(separator: ":", maxSplits: 1).map(String.init)
            guard authParts.count == 2,
                  let port = UInt16(authParts[1]), port == 443,
                  allowedTargets.contains(authParts[0]) else {
                try? await client.writeAll(Data("HTTP/1.1 403 Forbidden\r\n\r\n".utf8), timeout: 2)
                return
            }

            let target = ProxyTarget(host: authParts[0], port: 443, kind: .ipv4(authParts[0]))
            let link: UpstreamLink
            do {
                link = try await connector.connect(target: target)
            } catch let pe as ProxyError {
                errorBox.withLock { $0 = pe }
                try? await client.writeAll(Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8), timeout: 2)
                return
            }
            defer { link.socket.close() }
            try await client.writeAll(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), timeout: 5)
            await Relay.bidirectional(client: client, upstream: link.socket, initialToClient: link.leftover, initialToUpstream: extra)
        } catch {
            try? await client.writeAll(Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8), timeout: 2)
        }
    }
}
