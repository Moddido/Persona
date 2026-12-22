import Darwin
import Foundation
import os
import PersonaProxy

public struct PersonaError: LocalizedError, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

enum ProxyBackend {
    static var useSingBoxOverride: Bool {
        ProcessInfo.processInfo.environment["PERSONA_PROXY_BACKEND"]?.lowercased() == "singbox"
    }

    static func locateHelper() -> URL? {
        var candidates: [String] = []
        if let res = Bundle.main.resourceURL?.appendingPathComponent("persona-proxy").path {
            candidates.append(res)
        }
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            candidates.append(execDir.appendingPathComponent("persona-proxy").path)
        }
        let fm = FileManager.default
        for c in candidates where fm.isExecutableFile(atPath: c) {
            return URL(fileURLWithPath: c)
        }
        return nil
    }

    static func locateSingBox() -> URL? {
        var candidates: [String] = []
        if let res = Bundle.main.resourceURL?.appendingPathComponent("sing-box").path { candidates.append(res) }
        candidates += ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"]
        let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
        candidates += path.split(separator: ":").map { "\($0)/sing-box" }
        for c in candidates where FileManager.default.isExecutableFile(atPath: c) {
            return URL(fileURLWithPath: c)
        }
        return nil
    }

    static let missingHelperMessage = "Встроенный прокси-мост (persona-proxy) не найден внутри Persona.app. Пересоберите или переустановите Persona."
}

/// Один локальный прокси-мост под один профиль: отдельный лёгкий процесс `persona-proxy` (1–2 MB)
/// либо временный in-process `LocalProxyServer` для мгновенной проверки IP.
@MainActor
final class Tunnel {
    let name: String
    let proxy: ProxyConfig
    private let password: String

    static var debug: Bool { ProcessInfo.processInfo.environment["PERSONA_DEBUG"] == "1" }
    private(set) var port: Int = 0
    private(set) var ipv6Policy: Ipv6Policy = .allow
    private(set) var processID: pid_t = 0
    private(set) var upstreamInterface: (interface: String?, localIP: String?) = (nil, nil)
    private(set) var lastProxyError: ProxyError?

    private var process: Process?
    private var stdinPipe: Pipe?
    private var stdoutPipe: Pipe?
    private var stdoutSource: DispatchSourceRead?
    private var stdoutFd: Int32 = -1
    private var stdoutBuffer = Data()
    private var readyWaiter: CheckedContinuation<Int, Error>?
    private var stopRequested = false
    private var cancelled = false

    private var usingSingBox = false

    /// Вызывается, если прокси-процесс завершился неожиданно (код выхода).
    var onUnexpectedExit: (@MainActor (Int32) -> Void)?
    /// Вызывается, когда прокси установил соединение к upstream и узнал интерфейс (`utun4` / `en0`).
    var onUpstreamChanged: (@MainActor (String?, String?) -> Void)?

    var configPath: String { Paths.configFile(name).path }
    var isRunning: Bool { process?.isRunning ?? false }
    var proxyPassword: String { password }

    func matches(proxy: ProxyConfig, password: String) -> Bool {
        self.proxy == proxy && self.password == password
    }

    init(name: String, proxy: ProxyConfig, password: String) {
        self.name = name
        self.proxy = proxy
        self.password = password
    }

    func start(fixedPort: Int? = nil, ipv6Policy: Ipv6Policy = .allow) async throws {
        self.ipv6Policy = ipv6Policy
        try Paths.ensureDirectories()
        if ProxyBackend.useSingBoxOverride, let sb = ProxyBackend.locateSingBox() {
            try await startSingBox(exe: sb, fixedPort: fixedPort, blockIPv6: ipv6Policy == .dohStrict)
            return
        }
        guard let helper = ProxyBackend.locateHelper() else {
            throw PersonaError(ProxyBackend.missingHelperMessage)
        }
        try await startHelper(exe: helper, fixedPort: fixedPort, ipv6Policy: ipv6Policy)
    }

    /// Живое переключение IPv6-политики без перезапуска хелпера и без смены порта.
    func setIPv6Policy(_ policy: Ipv6Policy) async throws {
        self.ipv6Policy = policy
        if usingSingBox {
            if port > 0 {
                try await restartSamePort()
            } else {
                try await restart()
            }
            return
        }
        guard let pipe = stdinPipe, isRunning else { return }
        let cmd = ProxyControlCommand(cmd: "set_ipv6", ipv6Policy: policy)
        var data = try JSONEncoder().encode(cmd)
        data.append(0x0A)
        try pipe.fileHandleForWriting.write(contentsOf: data)
    }

    func pruneDeadUpstreamSockets() {
        guard !usingSingBox, let pipe = stdinPipe, isRunning else { return }
        if var d = try? JSONEncoder().encode(ProxyControlCommand(cmd: "prune")) {
            d.append(0x0A)
            try? pipe.fileHandleForWriting.write(contentsOf: d)
        }
    }

    func restart() async throws {
        await terminateProcess()
        if cancelled { throw CancellationError() }
        try await start(fixedPort: nil, ipv6Policy: ipv6Policy)
    }

    func restartSamePort() async throws {
        let savedPort = port
        guard savedPort > 0 else { try await restart(); return }
        await terminateProcess()
        if cancelled { throw CancellationError() }
        try await start(fixedPort: savedPort, ipv6Policy: ipv6Policy)
    }

    func stop() async {
        cancelled = true
        stopRequested = true
        await terminateProcess()
    }

    // MARK: - Хелпер persona-proxy

    private func startHelper(exe: URL, fixedPort: Int?, ipv6Policy: Ipv6Policy) async throws {
        usingSingBox = false
        var lastError: Error = PersonaError("persona-proxy не запустился")
        let attempts = fixedPort == nil ? 2 : 1
        for attempt in 0..<attempts {
            if cancelled { throw CancellationError() }
            do {
                try await launchHelperProcess(exe: exe, fixedPort: fixedPort, ipv6Policy: ipv6Policy)
                try await healthCheck()
                return
            } catch let e as PortWaitError {
                lastError = e.underlying
                await terminateProcess()
                if cancelled { throw CancellationError() }
                if !e.retryable || attempt == attempts - 1 { throw e.underlying }
            } catch {
                await terminateProcess()
                throw error
            }
        }
        throw lastError
    }

    private func closeStdoutSource() {
        stdoutFd = -1
        let src = stdoutSource
        stdoutSource = nil
        stdoutPipe = nil
        src?.cancel()
    }

    private func launchHelperProcess(exe: URL, fixedPort: Int?, ipv6Policy: Ipv6Policy) async throws {
        if cancelled { throw CancellationError() }
        self.port = 0
        stopRequested = false
        lastProxyError = nil
        upstreamInterface = (nil, nil)

        let logURL = Paths.proxyLog(name)
        try Paths.writePrivate(Data(), to: logURL)

        let inPipe = Pipe()
        let outPipe = Pipe()
        let p = Process()
        p.executableURL = exe
        p.arguments = []
        p.currentDirectoryURL = Paths.runDir
        p.standardInput = inPipe
        p.standardOutput = outPipe
        if let errHandle = try? FileHandle(forWritingTo: logURL) {
            _ = try? errHandle.seekToEnd()
            p.standardError = errHandle
        } else {
            p.standardError = FileHandle.nullDevice
        }
        p.terminationHandler = { [weak self] proc in
            let status = proc.terminationStatus
            Task { @MainActor in self?.handleExit(proc, status) }
        }

        let startCmd = ProxyStartCommand(
            proxy: proxy,
            password: password,
            listenPort: fixedPort ?? 0,
            ipv6Policy: ipv6Policy,
            debug: Self.debug,
            logPath: logURL.path
        )
        var payload = try JSONEncoder().encode(startCmd)
        payload.append(0x0A)

        let outFd = outPipe.fileHandleForReading.fileDescriptor
        _ = fcntl(outFd, F_SETFL, fcntl(outFd, F_GETFL) | O_NONBLOCK)
        stdoutBuffer.removeAll()

        let src = DispatchSource.makeReadSource(fileDescriptor: outFd, queue: .main)
        src.setCancelHandler {
            try? outPipe.fileHandleForReading.close()
        }
        src.setEventHandler { [weak self, weak src] in
            guard let self, let src, self.stdoutSource === src, self.stdoutFd >= 0 else { return }
            let eof = self.drainHelperStdout(self.stdoutFd)
            if eof {
                self.closeStdoutSource()
            }
        }

        self.stdinPipe = inPipe
        self.stdoutPipe = outPipe
        self.stdoutFd = outFd
        self.stdoutSource = src
        self.process = p
        src.resume()

        do {
            try p.run()
        } catch {
            self.closeStdoutSource()
            try? inPipe.fileHandleForWriting.close()
            self.stdinPipe = nil
            self.process = nil
            throw PersonaError("Не удалось запустить persona-proxy: \(error.localizedDescription)")
        }
        self.processID = p.processIdentifier

        do {
            try inPipe.fileHandleForWriting.write(contentsOf: payload)
        } catch {
            throw PortWaitError(underlying: PersonaError("Не удалось передать конфигурацию persona-proxy: \(error.localizedDescription)"), retryable: true)
        }

        // Ждём события ready от хелпера (до 6 с)
        let boundPort: Int = try await waitForHelperReady(timeout: 6)
        self.port = boundPort
    }

    private func waitForHelperReady(timeout: TimeInterval) async throws -> Int {
        if self.port > 0 { return self.port }
        if !self.isRunning {
            let msg = self.lastProxyError?.message ?? "persona-proxy завершился сразу после запуска"
            throw PortWaitError(underlying: PersonaError(msg), retryable: true)
        }
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(timeout))
            guard !Task.isCancelled, let self, let w = self.readyWaiter else { return }
            self.readyWaiter = nil
            w.resume(throwing: PortWaitError(underlying: PersonaError("persona-proxy не открыл порт за \(Int(timeout)) с"), retryable: true))
        }
        defer { timer.cancel() }
        return try await withCheckedThrowingContinuation { cont in
            if self.port > 0 {
                cont.resume(returning: self.port)
            } else if !self.isRunning {
                let msg = self.lastProxyError?.message ?? "persona-proxy завершился сразу после запуска"
                cont.resume(throwing: PortWaitError(underlying: PersonaError(msg), retryable: true))
            } else {
                self.readyWaiter = cont
            }
        }
    }

    @discardableResult
    private func drainHelperStdout(_ fd: Int32) -> Bool {
        var tmp = [UInt8](repeating: 0, count: 4096)
        var reachedEOF = false
        while true {
            let n = tmp.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, 4096) }
            if n > 0 {
                stdoutBuffer.append(contentsOf: tmp.prefix(n))
            } else if n == 0 {
                reachedEOF = true
                break
            } else {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    break
                }
                reachedEOF = true
                break
            }
        }
        while let nl = stdoutBuffer.firstIndex(of: 0x0A) {
            let lineData = stdoutBuffer[..<nl]
            stdoutBuffer.removeSubrange(...nl)
            guard !lineData.isEmpty, let ev = try? JSONDecoder().decode(ProxyEvent.self, from: lineData) else { continue }
            switch ev.event {
            case "ready":
                if let p = ev.port {
                    self.port = p
                    let w = self.readyWaiter
                    self.readyWaiter = nil
                    w?.resume(returning: p)
                }
            case "upstream":
                self.upstreamInterface = (ev.interfaceName, ev.localIP)
                self.onUpstreamChanged?(ev.interfaceName, ev.localIP)
            case "error":
                let pe = ProxyError(ev.errorCode ?? .other, ev.message ?? "Ошибка прокси")
                self.lastProxyError = pe
                if let w = self.readyWaiter {
                    self.readyWaiter = nil
                    w.resume(throwing: PortWaitError(underlying: PersonaError(pe.message), retryable: false))
                }
            default:
                break
            }
        }
        return reachedEOF
    }

    // MARK: - Health check

    private func healthCheck() async throws {
        var lastError = "нет ответа"
        for attempt in 0..<4 {
            guard process?.isRunning == true else {
                if let pe = lastProxyError {
                    throw PersonaError("\(pe.message) \(pe.friendlyHint)")
                }
                throw PersonaError("Прокси-мост завершился во время проверки")
            }
            do {
                try await NetCheck.health(port: port)
                return
            } catch {
                lastError = error.localizedDescription
                if let pe = lastProxyError, pe.isProxyLevel {
                    throw PersonaError("Health-check через прокси не прошёл: \(pe.message) \(pe.friendlyHint) Приложение не запущено.")
                }
                if attempt < 3 { try? await Task.sleep(for: .seconds(1)) }
            }
        }
        let hint = upstreamErrorHint()
        throw PersonaError("Health-check через прокси не прошёл (\(lastError)).\(hint) Приложение не запущено.")
    }

    private func upstreamErrorHint() -> String {
        if let pe = lastProxyError {
            return " \(pe.message) \(pe.friendlyHint)"
        }
        guard let text = try? String(contentsOf: Paths.proxyLog(name), encoding: .utf8), !text.isEmpty else { return "" }
        let safe = SecretRedactor.redact(text, password: password)
        guard let line = safe.split(separator: "\n").last(where: { $0.contains("ERROR") || $0.contains("error:") }) else { return "" }
        return " \(String(line).prefix(200))."
    }

    private func handleExit(_ proc: Process, _ status: Int32) {
        guard proc === process else { return }
        if stdoutFd >= 0 {
            _ = drainHelperStdout(stdoutFd)
        }
        closeStdoutSource()
        if let p = stdinPipe {
            try? p.fileHandleForWriting.close()
            stdinPipe = nil
        }
        if let w = readyWaiter {
            readyWaiter = nil
            let msg = lastProxyError?.message ?? "Прокси-мост завершился при старте (код \(status)). Лог: \(Paths.proxyLog(name).path)"
            w.resume(throwing: PortWaitError(underlying: PersonaError(msg), retryable: status != 2))
            return
        }
        if !stopRequested { onUnexpectedExit?(status) }
    }

    private func terminateProcess() async {
        stopRequested = true
        self.port = 0
        if let w = readyWaiter {
            readyWaiter = nil
            w.resume(throwing: CancellationError())
        }
        closeStdoutSource()
        if let p = stdinPipe {
            if !usingSingBox, let stopData = try? JSONEncoder().encode(ProxyControlCommand(cmd: "stop")) {
                try? p.fileHandleForWriting.write(contentsOf: stopData + Data([0x0A]))
            }
            try? p.fileHandleForWriting.close()
        }
        stdinPipe = nil
        if let p = process {
            let pid = p.processIdentifier
            if p.isRunning {
                if usingSingBox { p.terminate() }
                for _ in 0..<25 where p.isRunning { try? await Task.sleep(for: .milliseconds(80)) }
                if p.isRunning {
                    p.terminate()
                    for _ in 0..<15 where p.isRunning { try? await Task.sleep(for: .milliseconds(80)) }
                }
                if p.isRunning {
                    kill(pid, SIGKILL)
                    for _ in 0..<15 where p.isRunning { try? await Task.sleep(for: .milliseconds(80)) }
                }
            }
        }
        process = nil
        processID = 0
        try? FileManager.default.removeItem(at: Paths.configFile(name))
    }

    // MARK: - Временный in-process туннель (проверка IP / автоподбор)

    static func withEphemeral<T>(proxy: ProxyConfig, password: String,
                                 _ body: (Int) async throws -> T) async throws -> T {
        try await withEphemeralAbortable(proxy: proxy, password: password) { port, _ in
            try await body(port)
        }
    }

    static func withEphemeralAbortable<T>(
        proxy: ProxyConfig,
        password: String,
        _ body: (Int, @escaping @Sendable () -> Bool) async throws -> T
    ) async throws -> T {
        guard proxy.isComplete else { throw PersonaError("Не заполнен адрес/порт прокси") }
        let server = LocalProxyServer(config: proxy, password: password, listenPort: 0, ipv6Policy: .allow)
        let listenPort = try server.start()
        let shouldAbort: @Sendable () -> Bool = { server.lastError?.isProxyLevel == true }
        do {
            let result = try await body(listenPort, shouldAbort)
            await server.stop()
            return result
        } catch {
            let pe = server.lastError
            await server.stop()
            if let pe, pe.isProxyLevel {
                throw PersonaError("\(pe.message) \(pe.friendlyHint)")
            }
            throw error
        }
    }

    // MARK: - Запасной режим sing-box (PERSONA_PROXY_BACKEND=singbox)

    private struct PortWaitError: Error { let underlying: Error; let retryable: Bool }

    private func startSingBox(exe: URL, fixedPort: Int?, blockIPv6: Bool) async throws {
        usingSingBox = true
        var lastError: Error = PersonaError("sing-box не запустился")
        for _ in 0..<3 {
            if cancelled { throw CancellationError() }
            do {
                try await launchSingBoxProcess(exe: exe, fixedPort: fixedPort, blockIPv6: blockIPv6)
                try await waitForSingBoxPort()
                try await healthCheck()
                return
            } catch let e as PortWaitError {
                lastError = e.underlying
                await terminateProcess()
                if cancelled { throw CancellationError() }
                if !e.retryable { throw e.underlying }
            } catch {
                await terminateProcess()
                throw error
            }
        }
        throw lastError
    }

    private func launchSingBoxProcess(exe: URL, fixedPort: Int?, blockIPv6: Bool) async throws {
        if cancelled { throw CancellationError() }
        stopRequested = false
        let chosenPort: Int
        if let fixed = fixedPort {
            chosenPort = fixed
        } else {
            let tmp = try AsyncSocket.listenLoopback(port: 0)
            chosenPort = Int(tmp.boundPort)
            tmp.close()
        }
        self.port = chosenPort

        let logURL = Paths.proxyLog(name)
        var outbound: [String: Any] = [
            "type": proxy.type == .socks5 ? "socks" : "http",
            "tag": "upstream",
            "server": proxy.host,
            "server_port": proxy.port,
        ]
        if proxy.type == .socks5 { outbound["version"] = "5" }
        if !proxy.username.isEmpty { outbound["username"] = proxy.username; outbound["password"] = password }
        var config: [String: Any] = [
            "log": ["level": Self.debug ? "debug" : "warn", "output": logURL.path, "timestamp": true],
            "inbounds": [["type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": chosenPort] as [String: Any]],
            "outbounds": [outbound],
        ]
        var route: [String: Any] = ["final": "upstream"]
        var servers: [[String: Any]] = []
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, proxy.host, &v4) != 1 && inet_pton(AF_INET6, proxy.host, &v6) != 1 {
            servers.append(["type": "local", "tag": "bootstrap"])
            route["default_domain_resolver"] = "bootstrap"
        }
        if blockIPv6 {
            servers.append(["type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "upstream"])
            route["rules"] = [["action": "resolve", "server": "remote", "strategy": "ipv4_only"], ["ip_version": 6, "action": "reject"]] as [[String: Any]]
        }
        if !servers.isEmpty { config["dns"] = ["servers": servers] }
        config["route"] = route
        let cfgData = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .prettyPrinted])
        let cfgURL = Paths.configFile(name)
        try Paths.writePrivate(cfgData, to: cfgURL)
        try Paths.writePrivate(Data(), to: logURL)

        let p = Process()
        p.executableURL = exe
        p.arguments = ["run", "-c", cfgURL.path]
        p.currentDirectoryURL = Paths.runDir
        p.standardInput = FileHandle.nullDevice
        if let h = try? FileHandle(forWritingTo: logURL) { _ = try? h.seekToEnd(); p.standardOutput = h; p.standardError = h }
        p.terminationHandler = { [weak self] proc in
            let status = proc.terminationStatus
            Task { @MainActor in self?.handleExit(proc, status) }
        }
        try p.run()
        process = p
        processID = p.processIdentifier
    }

    private func waitForSingBoxPort() async throws {
        for _ in 0..<100 {
            guard let p = process, p.isRunning else {
                throw PortWaitError(underlying: PersonaError("sing-box завершился при старте"), retryable: true)
            }
            if ProcInfo.isPortOpen(port) { return }
            try? await Task.sleep(for: .milliseconds(100))
        }
        throw PortWaitError(underlying: PersonaError("sing-box не открыл порт \(port) за 10 с"), retryable: false)
    }
}
