import Foundation
import os

/// Встроенный локальный HTTP + SOCKS5 смешанный прокси на 127.0.0.1:<порт>.
/// Работает как в процессе `Persona` (для быстрых ephemeral-проверок IP), так и в отдельном хелпере `persona-proxy`.
public final class LocalProxyServer: @unchecked Sendable {
    private struct TrackedState: @unchecked Sendable {
        var stopped = false
        var policy: Ipv6Policy
        var openUpstreams: [ObjectIdentifier: AsyncSocket] = [:]
        var openClients: [ObjectIdentifier: AsyncSocket] = [:]
        var reportedInterface: String?
        var reportedLocalIP: String?
        var lastError: ProxyError?
        var listener: AsyncSocket?
        var acceptTask: Task<Void, Never>?
        var resolver: DohIpv4Resolver?
        var connector: UpstreamConnector?
        var boundPort: UInt16 = 0
    }

    public let config: ProxyConfig
    public let password: String
    private let requestedPort: UInt16
    private let onEvent: (@Sendable (ProxyEvent) -> Void)?

    private let tracked: OSAllocatedUnfairLock<TrackedState>
    private let testResolveOverride: (@Sendable (String) async throws -> [String])?
    private let testDohTransport: (@Sendable (String, Data) async throws -> Data)?
    /// Loopback-цели (127.0.0.0/8, ::1, localhost) соединяются напрямую по lo0, а не через upstream (см. `LoopbackTarget`).
    public let directLoopback: Bool

    public init(
        config: ProxyConfig,
        password: String,
        listenPort: UInt16 = 0,
        ipv6Policy: Ipv6Policy = .allow,
        directLoopback: Bool = true,
        testResolveOverride: (@Sendable (String) async throws -> [String])? = nil,
        testDohTransport: (@Sendable (String, Data) async throws -> Data)? = nil,
        onEvent: (@Sendable (ProxyEvent) -> Void)? = nil
    ) {
        self.config = config
        self.password = password
        self.requestedPort = listenPort
        self.onEvent = onEvent
        self.tracked = OSAllocatedUnfairLock(initialState: TrackedState(policy: ipv6Policy))
        self.testResolveOverride = testResolveOverride
        self.testDohTransport = testDohTransport
        self.directLoopback = directLoopback
    }

    public var boundPort: UInt16 {
        tracked.withLock { $0.boundPort }
    }

    public var lastError: ProxyError? {
        tracked.withLock { $0.lastError }
    }

    public var currentIPv6Policy: Ipv6Policy {
        tracked.withLock { $0.policy }
    }

    public var upstreamInterfaceInfo: (interface: String?, localIP: String?) {
        tracked.withLock { ($0.reportedInterface, $0.reportedLocalIP) }
    }

    @discardableResult
    public func start() throws -> Int {
        _ = SystemLimits.raiseFileDescriptorLimit()
        let lst = try AsyncSocket.listenLoopback(port: requestedPort)
        let port = lst.boundPort

        let evCallback = self.onEvent
        let stateLock = self.tracked
        let pwd = self.password
        let user = self.config.username

        let conn = UpstreamConnector(config: config, password: pwd, timeout: 10) { iface, localIP in
            let shouldEmit: Bool = stateLock.withLock { st in
                if st.reportedInterface != iface || st.reportedLocalIP != localIP {
                    st.reportedInterface = iface
                    st.reportedLocalIP = localIP
                    return true
                }
                return false
            }
            if shouldEmit {
                evCallback?(ProxyEvent(event: "upstream", interfaceName: iface, localIP: localIP))
            }
        }
        let res = DohIpv4Resolver(connector: conn, testResolveOverride: testResolveOverride, testTransport: testDohTransport)
        let loopbackDirect = self.directLoopback

        let task = Task.detached(priority: .userInitiated) {
            while !Task.isCancelled && !lst.isClosed {
                do {
                    let client = try await lst.accept()
                    let cid = ObjectIdentifier(client)
                    let alreadyStopped: Bool = stateLock.withLock { st in
                        if st.stopped { return true }
                        st.openClients[cid] = client
                        return false
                    }
                    if alreadyStopped {
                        client.close()
                        break
                    }
                    Task.detached(priority: .userInitiated) {
                        defer {
                            stateLock.withLock { st in
                                st.openClients.removeValue(forKey: cid)
                                st.openUpstreams.removeValue(forKey: cid)
                            }
                        }
                        await InboundHandler.handle(
                            client: client,
                            connector: conn,
                            resolver: res,
                            policy: { stateLock.withLock { $0.policy } },
                            directLoopback: loopbackDirect,
                            registerUpstream: { up in
                                let dead = stateLock.withLock { st -> Bool in
                                    if st.stopped { return true }
                                    st.openUpstreams[cid] = up
                                    return false
                                }
                                if dead { up.close() }
                            },
                            onError: { err in
                                let safeMsg = SecretRedactor.redact(err.message, password: pwd, username: user)
                                let safeErr = ProxyError(err.code, safeMsg)
                                stateLock.withLock { $0.lastError = safeErr }
                                evCallback?(ProxyEvent(event: "error", errorCode: err.code, message: safeMsg))
                            }
                        )
                    }
                } catch {
                    if lst.isClosed || Task.isCancelled { break }
                    try? await Task.sleep(for: .milliseconds(50))
                }
            }
        }

        let (prevLst, prevTask, prevRes) = tracked.withLock { st -> (AsyncSocket?, Task<Void, Never>?, DohIpv4Resolver?) in
            let prev = (st.listener, st.acceptTask, st.resolver)
            st.stopped = false
            st.listener = lst
            st.boundPort = port
            st.connector = conn
            st.resolver = res
            st.acceptTask = task
            return prev
        }
        prevTask?.cancel()
        prevLst?.close()
        if let prevRes { Task { await prevRes.stop() } }

        onEvent?(ProxyEvent(event: "ready", port: Int(port), pid: getpid()))
        return Int(port)
    }

    /// Живое переключение политики IPv6 без перезапуска слушателя и без смены порта.
    public func setIPv6Policy(_ newPolicy: Ipv6Policy) {
        tracked.withLock { $0.policy = newPolicy }
    }

    /// После пробуждения Mac или смены маршрута VPN закрывает мёртвые/устаревшие upstream-сокеты,
    /// сбрасывает кэш DNS и пул DoH-соединений.
    public func pruneDeadUpstreamSockets() {
        AsyncSocket.clearDnsCache()
        let activeIPs = SystemLimits.activeLocalIPs()
        let (snapshot, res): ([(ObjectIdentifier, AsyncSocket)], DohIpv4Resolver?) = tracked.withLock { st in
            (Array(st.openUpstreams), st.resolver)
        }

        var deadKeys: [ObjectIdentifier] = []
        var deadSockets: [AsyncSocket] = []
        for (k, sock) in snapshot {
            if sock.isClosed {
                deadKeys.append(k)
                continue
            }
            let missingLocalIP: Bool
            if let ip = sock.localEndpointInfo.localIP, !activeIPs.isEmpty {
                missingLocalIP = !activeIPs.contains(ip)
            } else {
                missingLocalIP = false
            }
            if missingLocalIP || sock.routeChanged() {
                deadKeys.append(k)
                deadSockets.append(sock)
            }
        }

        let keysToRemove = deadKeys
        if !keysToRemove.isEmpty {
            tracked.withLock { st in
                for k in keysToRemove {
                    st.openUpstreams.removeValue(forKey: k)
                }
            }
        }
        for sock in deadSockets {
            sock.close()
        }
        if let res {
            Task { await res.resetTransport() }
        }
    }

    public func stop() async {
        let (socketsToClose, acceptToCancel, listenerToClose, resolverToStop): ([AsyncSocket], Task<Void, Never>?, AsyncSocket?, DohIpv4Resolver?) = tracked.withLock { st in
            st.stopped = true
            let all = Array(st.openClients.values) + Array(st.openUpstreams.values)
            st.openClients.removeAll()
            st.openUpstreams.removeAll()
            let t = st.acceptTask
            let l = st.listener
            let r = st.resolver
            st.acceptTask = nil
            st.listener = nil
            st.resolver = nil
            st.connector = nil
            return (all, t, l, r)
        }
        acceptToCancel?.cancel()
        listenerToClose?.close()
        for s in socketsToClose {
            s.close()
        }
        if let r = resolverToStop {
            await r.stop()
        }
    }
}
