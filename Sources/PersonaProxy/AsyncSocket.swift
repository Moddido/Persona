import Darwin
import Foundation
import os

public final class AsyncSocket: @unchecked Sendable {
    private struct FDState: Sendable {
        var fd: Int32
        var token: UInt64
        var closed: Bool
        var localIP: String?
        var interfaceName: String?
    }

    private let state: OSAllocatedUnfairLock<FDState>
    private let reactor = KQueueReactor.shared

    private init(fd: Int32, token: UInt64, localIP: String? = nil, interfaceName: String? = nil) {
        self.state = OSAllocatedUnfairLock(initialState: FDState(
            fd: fd,
            token: token,
            closed: false,
            localIP: localIP,
            interfaceName: interfaceName
        ))
    }

    deinit {
        close()
    }

    public var isClosed: Bool {
        state.withLock { $0.closed }
    }

    public var localEndpointInfo: (interface: String?, localIP: String?) {
        state.withLock { ($0.interfaceName, $0.localIP) }
    }

    public func refreshLocalEndpointInfo() -> (interface: String?, localIP: String?) {
        let info: (interface: String?, localIP: String?) = state.withLock { st in
            guard !st.closed, st.fd >= 0 else { return (nil, nil) }
            let res = SystemLimits.interfaceForSocket(st.fd)
            st.interfaceName = res.interface
            st.localIP = res.localIP
            return res
        }
        return info
    }

    public var boundPort: UInt16 {
        state.withLock { st in
            guard !st.closed, st.fd >= 0 else { return 0 }
            var addr = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let ok = withUnsafeMutablePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(st.fd, $0, &len) == 0
                }
            }
            return ok ? UInt16(bigEndian: addr.sin_port) : 0
        }
    }

    public static func listenLoopback(port: UInt16 = 0) throws -> AsyncSocket {
        SystemLimits.ignoreSIGPIPE()
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw ProxyError(.other, "socket(): \(String(cString: strerror(errno)))")
        }

        do {
            configureCommonOptions(fd: fd, reuseAddr: true, keepAlive: false)
            try setNonBlocking(fd: fd)

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")

            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0 else {
                let err = errno
                throw ProxyError(err == EADDRINUSE ? .other : .other, "bind(127.0.0.1:\(port)): \(String(cString: strerror(err)))")
            }
            guard Darwin.listen(fd, 256) == 0 else {
                let err = errno
                throw ProxyError(.other, "listen(): \(String(cString: strerror(err)))")
            }
            let token = KQueueReactor.shared.register(fd: fd)
            return AsyncSocket(fd: fd, token: token)
        } catch {
            Darwin.close(fd)
            throw error
        }
    }

    public func accept() async throws -> AsyncSocket {
        while true {
            enum AcceptAttempt {
                case accepted(Int32)
                case wouldBlock(UInt64)
                case resourceLimit
                case error(Int32)
                case closed
            }

            let attempt: AcceptAttempt = state.withLock { st in
                guard !st.closed, st.fd >= 0 else { return .closed }
                var ss = sockaddr_storage()
                var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let cfd = withUnsafeMutablePointer(to: &ss) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.accept(st.fd, $0, &len)
                    }
                }
                if cfd >= 0 { return .accepted(cfd) }
                let e = errno
                if e == EAGAIN || e == EWOULDBLOCK { return .wouldBlock(st.token) }
                if e == EMFILE || e == ENFILE { return .resourceLimit }
                return .error(e)
            }

            switch attempt {
            case .accepted(let cfd):
                do {
                    Self.configureCommonOptions(fd: cfd, reuseAddr: false, keepAlive: false)
                    try Self.setNonBlocking(fd: cfd)
                    let token = reactor.register(fd: cfd)
                    return AsyncSocket(fd: cfd, token: token)
                } catch {
                    Darwin.close(cfd)
                    throw error
                }
            case .wouldBlock(let token):
                try await reactor.wait(token: token, filter: .read, timeout: nil)
            case .resourceLimit:
                try await Task.sleep(for: .milliseconds(100))
            case .error(let e):
                if e == EINTR || e == ECONNABORTED { continue }
                throw ProxyError(.other, "accept(): \(String(cString: strerror(e)))")
            case .closed:
                throw ProxyError(.closed, "Сервер остановлен")
            }
        }
    }

    /// Проверяет, сменился ли исходящий локальный IP до удалённого peer (например, при включении full-tunnel VPN).
    /// Использует фиктивный `connect()` на `SOCK_DGRAM` без отправки пакетов в сеть.
    public func routeChanged() -> Bool {
        let snap: (peer: sockaddr_storage, peerLen: socklen_t, storedIP: String)? = state.withLock { st in
            guard !st.closed, st.fd >= 0, let stored = st.localIP else { return nil }
            var peer = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let rc = withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getpeername(st.fd, $0, &len)
                }
            }
            guard rc == 0 else { return nil }
            return (peer, len, stored)
        }
        guard var snap else { return false }
        let family = Int32(snap.peer.ss_family)
        guard family == AF_INET || family == AF_INET6 else { return false }
        let probeFd = Darwin.socket(family, SOCK_DGRAM, 0)
        guard probeFd >= 0 else { return false }
        defer { _ = Darwin.close(probeFd) }
        let connRc = withUnsafePointer(to: &snap.peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(probeFd, $0, snap.peerLen)
            }
        }
        guard connRc == 0 else { return true }
        let (_, currentIP) = SystemLimits.interfaceForSocket(probeFd)
        guard let currentIP else { return true }
        return currentIP != snap.storedIP
    }

    /// Подключение к хосту с приоритетом IPv4 (чтобы IPv4-only VPN не обходился по IPv6).
    public static func connect(host: String, port: UInt16, timeout: TimeInterval = 10) async throws -> AsyncSocket {
        SystemLimits.ignoreSIGPIPE()
        let addresses = try await resolveAddressesIPv4First(host: host, port: port, timeout: timeout)
        guard !addresses.isEmpty else {
            throw ProxyError(.refused, "Не удалось разрешить адрес прокси \(host)")
        }

        let deadline = DispatchTime.now().uptimeNanoseconds &+ UInt64(max(0.5, timeout) * 1_000_000_000)
        var lastError: ProxyError = ProxyError(.timeout, "Таймаут подключения к \(host):\(port)")

        for (index, addrData) in addresses.enumerated() {
            if Task.isCancelled { throw CancellationError() }
            let now = DispatchTime.now().uptimeNanoseconds
            guard deadline > now else {
                lastError = ProxyError(.timeout, "Таймаут подключения к прокси \(host):\(port)")
                break
            }
            let totalRemaining = Double(deadline - now) / 1_000_000_000.0
            let leftCount = Double(max(1, addresses.count - index))
            let perAttemptTimeout = min(totalRemaining, max(2.0, totalRemaining / leftCount))

            do {
                let sock = try await connectOne(addressData: addrData, timeout: perAttemptTimeout, displayHost: "\(host):\(port)")
                _ = sock.refreshLocalEndpointInfo()
                return sock
            } catch is CancellationError {
                throw CancellationError()
            } catch let pe as ProxyError {
                lastError = pe
            } catch {
                lastError = ProxyError(.other, error.localizedDescription)
            }
        }
        throw lastError
    }

    private static func connectOne(addressData: Data, timeout: TimeInterval, displayHost: String) async throws -> AsyncSocket {
        guard addressData.count >= MemoryLayout<sockaddr>.size else {
            throw ProxyError(.other, "Некорректный адрес")
        }
        let family = addressData.withUnsafeBytes { ptr in
            Int32(ptr.load(as: sockaddr.self).sa_family)
        }
        let fd = Darwin.socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw ProxyError(.other, "socket(): \(String(cString: strerror(errno)))")
        }

        configureCommonOptions(fd: fd, reuseAddr: false, keepAlive: true)
        do {
            try setNonBlocking(fd: fd)
        } catch {
            Darwin.close(fd)
            throw error
        }

        let connectRc: Int32 = addressData.withUnsafeBytes { raw in
            guard let sa = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self) else { return -1 }
            return Darwin.connect(fd, sa, socklen_t(addressData.count))
        }

        if connectRc == 0 {
            let token = KQueueReactor.shared.register(fd: fd)
            return AsyncSocket(fd: fd, token: token)
        }

        let firstErr = errno
        guard firstErr == EINPROGRESS else {
            Darwin.close(fd)
            throw mapConnectErrno(firstErr, host: displayHost)
        }

        let token = KQueueReactor.shared.register(fd: fd)
        let sock = AsyncSocket(fd: fd, token: token)
        do {
            try await KQueueReactor.shared.wait(token: token, filter: .write, timeout: timeout)
            let soErr: Int32 = sock.state.withLock { st in
                guard !st.closed, st.fd >= 0 else { return ECONNABORTED }
                var err: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                _ = getsockopt(st.fd, SOL_SOCKET, SO_ERROR, &err, &len)
                return err
            }
            if soErr == 0 {
                return sock
            }
            sock.close()
            throw mapConnectErrno(soErr, host: displayHost)
        } catch {
            sock.close()
            throw error
        }
    }

    private static func mapConnectErrno(_ err: Int32, host: String) -> ProxyError {
        switch err {
        case ECONNREFUSED:
            return ProxyError(.refused, "Соединение отклонено (\(host))")
        case ETIMEDOUT:
            return ProxyError(.timeout, "Таймаут подключения к \(host)")
        case ENETUNREACH, EHOSTUNREACH, EHOSTDOWN, ENETDOWN:
            return ProxyError(.refused, "Сеть или хост недоступны (\(host)): \(String(cString: strerror(err)))")
        default:
            return ProxyError(.other, "Ошибка подключения к \(host): \(String(cString: strerror(err)))")
        }
    }

    public func read(maxBytes: Int = 65536, timeout: TimeInterval? = nil) async throws -> Data {
        let cap = max(1, maxBytes)
        let deadlineNs: UInt64? = timeout.map { secs in
            DispatchTime.now().uptimeNanoseconds &+ UInt64(max(0.05, secs) * 1_000_000_000)
        }

        while true {
            enum ReadResult {
                case data(Data)
                case eof
                case wouldBlock(UInt64)
                case closed
                case error(Int32)
            }

            let res: ReadResult = state.withLock { st in
                guard !st.closed, st.fd >= 0 else { return .closed }
                var buf = [UInt8](repeating: 0, count: cap)
                let n = buf.withUnsafeMutableBytes { ptr in
                    Darwin.read(st.fd, ptr.baseAddress, cap)
                }
                if n > 0 {
                    return .data(Data(buf.prefix(n)))
                }
                if n == 0 {
                    return .eof
                }
                let e = errno
                if e == EAGAIN || e == EWOULDBLOCK { return .wouldBlock(st.token) }
                return .error(e)
            }

            switch res {
            case .data(let d):
                return d
            case .eof:
                return Data()
            case .wouldBlock(let token):
                let remaining: TimeInterval?
                if let dl = deadlineNs {
                    let now = DispatchTime.now().uptimeNanoseconds
                    if now >= dl { throw ProxyError(.timeout, "Таймаут чтения из сокета") }
                    remaining = Double(dl - now) / 1_000_000_000.0
                } else {
                    remaining = nil
                }
                try await reactor.wait(token: token, filter: .read, timeout: remaining)
            case .closed:
                throw ProxyError(.closed, "Соединение закрыто")
            case .error(let e):
                if e == EINTR { continue }
                throw ProxyError(.other, "Ошибка чтения: \(String(cString: strerror(e)))")
            }
        }
    }

    public func writeAll(_ data: Data, timeout: TimeInterval? = 30) async throws {
        if data.isEmpty { return }
        var offset = 0
        let total = data.count
        let timeoutNs: UInt64? = timeout.map { UInt64(max(0.05, $0) * 1_000_000_000) }
        var deadlineNs: UInt64? = timeoutNs.map { DispatchTime.now().uptimeNanoseconds &+ $0 }

        while offset < total {
            let curOffset = offset
            enum WriteResult {
                case wrote(Int)
                case wouldBlock(UInt64)
                case closed
                case error(Int32)
            }

            let res: WriteResult = state.withLock { st in
                guard !st.closed, st.fd >= 0 else { return .closed }
                let chunkSize = total - curOffset
                let n: Int = data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return 0 }
                    return Darwin.write(st.fd, base.advanced(by: curOffset), chunkSize)
                }
                if n > 0 { return .wrote(n) }
                if n == 0 { return .wouldBlock(st.token) }
                let e = errno
                if e == EAGAIN || e == EWOULDBLOCK { return .wouldBlock(st.token) }
                return .error(e)
            }

            switch res {
            case .wrote(let n):
                offset += n
                if let ns = timeoutNs {
                    deadlineNs = DispatchTime.now().uptimeNanoseconds &+ ns
                }
            case .wouldBlock(let token):
                let remaining: TimeInterval?
                if let dl = deadlineNs {
                    let now = DispatchTime.now().uptimeNanoseconds
                    if now >= dl { throw ProxyError(.timeout, "Таймаут записи в сокет") }
                    remaining = Double(dl - now) / 1_000_000_000.0
                } else {
                    remaining = nil
                }
                try await reactor.wait(token: token, filter: .write, timeout: remaining)
            case .closed:
                throw ProxyError(.closed, "Соединение закрыто при записи")
            case .error(let e):
                if e == EINTR { continue }
                throw ProxyError(.other, "Ошибка записи: \(String(cString: strerror(e)))")
            }
        }
    }

    public func readExact(_ count: Int, timeout: TimeInterval? = 10) async throws -> Data {
        var acc = Data()
        acc.reserveCapacity(count)
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        while acc.count < count {
            let rem = deadline.map { max(0.05, $0.timeIntervalSinceNow) }
            if let r = rem, r <= 0.05, Date() >= deadline! {
                throw ProxyError(.timeout, "Таймаут чтения заголовка")
            }
            let chunk = try await read(maxBytes: count - acc.count, timeout: rem)
            if chunk.isEmpty {
                throw ProxyError(.closed, "Удалённая сторона неожиданно закрыла соединение")
            }
            acc.append(chunk)
        }
        return acc
    }

    public func shutdownWrite() {
        state.withLock { st in
            guard !st.closed, st.fd >= 0 else { return }
            _ = Darwin.shutdown(st.fd, SHUT_WR)
        }
    }

    public func close() {
        let closure: (Int32, [CheckedContinuation<Void, Error>])? = state.withLock { st in
            guard !st.closed else { return nil }
            st.closed = true
            let oldFd = st.fd
            let token = st.token
            st.fd = -1
            // Сначала снимаем токен в реакторе (до возврата fd в пул ОС), затем закрываем fd.
            let waiting = reactor.markClosed(token: token)
            if oldFd >= 0 {
                _ = Darwin.close(oldFd)
            }
            return (oldFd, waiting)
        }
        if let (_, waiting) = closure {
            reactor.closeAndResume(continuations: waiting)
        }
    }

    // MARK: - Helpers

    private static func setNonBlocking(fd: Int32) throws {
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            throw ProxyError(.other, "fcntl(O_NONBLOCK): \(String(cString: strerror(errno)))")
        }
    }

    private static func configureCommonOptions(fd: Int32, reuseAddr: Bool, keepAlive: Bool) {
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        if reuseAddr {
            _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        }
        if keepAlive {
            _ = setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))
            var idle: Int32 = 60
            var intvl: Int32 = 10
            var cnt: Int32 = 3
            _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    private final class DnsWaiterBox: @unchecked Sendable {
        private let contLock: OSAllocatedUnfairLock<CheckedContinuation<[Data], Error>?>
        init(_ cont: CheckedContinuation<[Data], Error>) {
            self.contLock = OSAllocatedUnfairLock(initialState: cont)
        }
        func resume(returning value: [Data]) {
            if let c = contLock.withLock({ let tmp = $0; $0 = nil; return tmp }) {
                c.resume(returning: value)
            }
        }
        func resume(throwing error: Error) {
            if let c = contLock.withLock({ let tmp = $0; $0 = nil; return tmp }) {
                c.resume(throwing: error)
            }
        }
    }

    private struct DnsCacheEntry: Sendable {
        var addresses: [Data]
        var expiresAtNs: UInt64
    }

    private struct DnsResolverState: Sendable {
        var cache: [String: DnsCacheEntry] = [:]
        var inFlight: [String: [DnsWaiterBox]] = [:]
    }

    private static let dnsState = OSAllocatedUnfairLock(initialState: DnsResolverState())
    private static let dnsQueue = DispatchQueue(label: "PersonaProxy.DNS", qos: .userInitiated, attributes: .concurrent)
    private static let dnsCacheTTLNs: UInt64 = 30_000_000_000

    public static func clearDnsCache() {
        dnsState.withLock { $0.cache.removeAll() }
    }

    /// Резолвит хост прокси: fast-path `inet_pton` для IP-литералов, кэш 30с и coalescing + таймаут для `getaddrinfo`.
    private static func resolveAddressesIPv4First(host: String, port: UInt16, timeout: TimeInterval) async throws -> [Data] {
        var cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanHost.hasPrefix("["), cleanHost.hasSuffix("]"), cleanHost.count >= 2 {
            cleanHost = String(cleanHost.dropFirst().dropLast())
        }

        // Fast-path: IPv4 / IPv6 литерал без вызова getaddrinfo
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = port.bigEndian
        if inet_pton(AF_INET, cleanHost, &sin.sin_addr) == 1 {
            return [withUnsafeBytes(of: sin) { Data($0) }]
        }

        let zoneStripped = cleanHost.split(separator: "%", maxSplits: 1).first.map(String.init) ?? cleanHost
        var sin6 = sockaddr_in6()
        sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        sin6.sin6_family = sa_family_t(AF_INET6)
        sin6.sin6_port = port.bigEndian
        if inet_pton(AF_INET6, zoneStripped, &sin6.sin6_addr) == 1 {
            return [withUnsafeBytes(of: sin6) { Data($0) }]
        }

        let cacheKey = "\(cleanHost.lowercased()):\(port)"
        let now = DispatchTime.now().uptimeNanoseconds
        if let cached = dnsState.withLock({ st -> [Data]? in
            guard let entry = st.cache[cacheKey] else { return nil }
            if now < entry.expiresAtNs { return entry.addresses }
            st.cache.removeValue(forKey: cacheKey)
            return nil
        }) {
            return cached
        }

        let boxHolder = OSAllocatedUnfairLock<DnsWaiterBox?>(initialState: nil)
        let timerTask = Task {
            try? await Task.sleep(for: .seconds(max(0.5, timeout)))
            if !Task.isCancelled, let b = boxHolder.withLock({ $0 }) {
                b.resume(throwing: ProxyError(.timeout, "Таймаут DNS-разрешения \(cleanHost)"))
            }
        }
        defer { timerTask.cancel() }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<[Data], Error>) in
                if Task.isCancelled {
                    cont.resume(throwing: CancellationError())
                    return
                }
                let box = DnsWaiterBox(cont)
                boxHolder.withLock { $0 = box }

                let shouldSpawn: Bool = dnsState.withLock { st in
                    if let existing = st.inFlight[cacheKey] {
                        st.inFlight[cacheKey] = existing + [box]
                        return false
                    }
                    st.inFlight[cacheKey] = [box]
                    return true
                }

                if shouldSpawn {
                    let resolvedHost = cleanHost
                    dnsQueue.async {
                        var hints = addrinfo()
                        hints.ai_family = AF_UNSPEC
                        hints.ai_socktype = SOCK_STREAM
                        hints.ai_protocol = IPPROTO_TCP

                        var res: UnsafeMutablePointer<addrinfo>?
                        let rc = getaddrinfo(resolvedHost, String(port), &hints, &res)
                        if rc == 0, let head = res {
                            defer { freeaddrinfo(head) }
                            var v4: [Data] = []
                            var v6: [Data] = []
                            var cur: UnsafeMutablePointer<addrinfo>? = head
                            while let node = cur {
                                if let addr = node.pointee.ai_addr, node.pointee.ai_addrlen > 0 {
                                    let d = Data(bytes: addr, count: Int(node.pointee.ai_addrlen))
                                    if node.pointee.ai_family == AF_INET {
                                        v4.append(d)
                                    } else if node.pointee.ai_family == AF_INET6 {
                                        v6.append(d)
                                    }
                                }
                                cur = node.pointee.ai_next
                            }
                            let ordered = v4 + v6
                            let waiters: [DnsWaiterBox] = dnsState.withLock { st in
                                st.cache[cacheKey] = DnsCacheEntry(
                                    addresses: ordered,
                                    expiresAtNs: DispatchTime.now().uptimeNanoseconds &+ dnsCacheTTLNs
                                )
                                return st.inFlight.removeValue(forKey: cacheKey) ?? []
                            }
                            for w in waiters { w.resume(returning: ordered) }
                        } else {
                            let msg = String(cString: gai_strerror(rc))
                            let err = ProxyError(.refused, "Не найден адрес \(resolvedHost): \(msg)")
                            let waiters = dnsState.withLock { st in
                                st.inFlight.removeValue(forKey: cacheKey) ?? []
                            }
                            for w in waiters { w.resume(throwing: err) }
                        }
                    }
                }
            }
        } onCancel: {
            if let b = boxHolder.withLock({ $0 }) {
                b.resume(throwing: CancellationError())
            }
        }
    }
}
