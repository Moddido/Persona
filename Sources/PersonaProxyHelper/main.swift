import Darwin
import Foundation
import Network
import PersonaProxy

private enum HelperIO {
    private static let stdoutQueue = DispatchQueue(label: "PersonaProxyHelper.stdout", qos: .userInitiated)
    private static let logLock = NSLock()
    private static let encoder = JSONEncoder()
    private static let maxLogBytes: off_t = 5 * 1024 * 1024

    static func emit(_ event: ProxyEvent, sync: Bool = false) {
        let block: @Sendable () -> Void = {
            guard var data = try? encoder.encode(event) else { return }
            data.append(0x0A)
            try? FileHandle.standardOutput.write(contentsOf: data)
        }
        if sync {
            stdoutQueue.sync(execute: block)
        } else {
            stdoutQueue.async(execute: block)
        }
    }

    static func appendLog(_ line: String, to logURL: URL?) {
        guard let logURL else { return }
        logLock.lock()
        defer { logLock.unlock() }
        let stamp = Date().ISO8601Format()
        let row = Array("[\(stamp)] \(line)\n".utf8)
        let fd = Darwin.open(logURL.path, O_WRONLY | O_APPEND | O_CREAT, 0o600)
        guard fd >= 0 else { return }
        defer { _ = Darwin.close(fd) }
        var st = stat()
        if fstat(fd, &st) == 0, st.st_size > maxLogBytes {
            _ = ftruncate(fd, 0)
        }
        _ = row.withUnsafeBytes { ptr in
            Darwin.write(fd, ptr.baseAddress, row.count)
        }
    }
}

/// Читает строки команд из stdin на фоновой очереди.
private func startStdinControlLoop(
    firstCommand: ProxyStartCommand,
    logURL: URL?,
    server: LocalProxyServer,
    onStop: @escaping @Sendable () -> Void
) {
    let decoder = JSONDecoder()
    DispatchQueue.global(qos: .utility).async {
        while let line = readLine(strippingNewline: true) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            guard let data = trimmed.data(using: .utf8),
                  let ctrl = try? decoder.decode(ProxyControlCommand.self, from: data) else {
                HelperIO.appendLog("WARN: неизвестная команда управления", to: logURL)
                continue
            }
            switch ctrl.cmd {
            case "set_ipv6":
                if let p = ctrl.ipv6Policy {
                    server.setIPv6Policy(p)
                    if firstCommand.debug == true {
                        HelperIO.appendLog("ipv6Policy -> \(p.rawValue)", to: logURL)
                    }
                }
            case "prune":
                server.pruneDeadUpstreamSockets()
            case "stop":
                onStop()
                return
            default:
                break
            }
        }
        // EOF stdin: родитель (Persona) завершился -> корректный выход.
        onStop()
    }
}

private func runHelper() -> Int32 {
    _ = SystemLimits.raiseFileDescriptorLimit()
    SystemLimits.ignoreSIGPIPE()

    // Читаем стартовую конфигурацию строго через stdin (пароль никогда не попадает в argv/ps или на диск).
    guard let firstLine = readLine(strippingNewline: true),
          let startData = firstLine.data(using: .utf8),
          let startCmd = try? JSONDecoder().decode(ProxyStartCommand.self, from: startData),
          startCmd.cmd == "start" else {
        HelperIO.emit(ProxyEvent(event: "error", errorCode: .badRequest, message: "Некорректная стартовая команда stdin"), sync: true)
        return 2
    }

    let logURL = startCmd.logPath.map { URL(fileURLWithPath: $0) }
    let password = startCmd.password

    let server = LocalProxyServer(
        config: startCmd.proxy,
        password: password,
        listenPort: UInt16(clamping: startCmd.listenPort ?? 0),
        ipv6Policy: startCmd.ipv6Policy,
        directLoopback: startCmd.directLoopback ?? true,
        onEvent: { ev in
            HelperIO.emit(ev)
            if let msg = ev.message {
                HelperIO.appendLog("\(ev.event): \(msg)", to: logURL)
            } else if ev.event == "upstream" {
                HelperIO.appendLog("upstream interface=\(ev.interfaceName ?? "?") localIP=\(ev.localIP ?? "?")", to: logURL)
            }
        }
    )

    let exitSem = DispatchSemaphore(value: 0)
    final class StopOnce: @unchecked Sendable {
        private let lock = NSLock()
        private var stopped = false
        private let sem: DispatchSemaphore
        init(sem: DispatchSemaphore) { self.sem = sem }
        func trigger() {
            lock.lock()
            let should = !stopped
            stopped = true
            lock.unlock()
            if should { sem.signal() }
        }
    }
    let stopOnce = StopOnce(sem: exitSem)
    let requestStop: @Sendable () -> Void = { stopOnce.trigger() }

    // Обработка SIGTERM / SIGINT / SIGHUP устанавливается ДО server.start(),
    // чтобы сигнал сразу после события ready гарантированно завершил процесс штатно.
    for sig in [SIGTERM, SIGINT, SIGHUP] {
        Darwin.signal(sig, SIG_IGN)
    }
    let sigSources: [DispatchSourceSignal] = [SIGTERM, SIGINT, SIGHUP].map { sig in
        let src = DispatchSource.makeSignalSource(signal: sig, queue: DispatchQueue.global(qos: .userInitiated))
        src.setEventHandler { requestStop() }
        src.resume()
        return src
    }

    do {
        _ = try server.start()
    } catch {
        let safe = SecretRedactor.redact(error.localizedDescription, password: password, username: startCmd.proxy.username)
        HelperIO.emit(ProxyEvent(event: "error", errorCode: .other, message: safe), sync: true)
        HelperIO.appendLog("ERROR start: \(safe)", to: logURL)
        return 1
    }

    // Следим за переключением VPN / сети (NWPathMonitor) — закрываем устаревшие upstream-сокеты и сбрасываем DoH-пул.
    let pathQueue = DispatchQueue(label: "PersonaProxyHelper.PathMonitor")
    let monitor = NWPathMonitor()
    final class PathState: @unchecked Sendable {
        var lastSignature: String?
        var debounceGeneration = 0
    }
    let pathState = PathState()
    monitor.pathUpdateHandler = { path in
        let ifaces = path.availableInterfaces.map(\.name).joined(separator: ",")
        let gateways = path.gateways.map(\.debugDescription).sorted().joined(separator: ",")
        let localIPs = SystemLimits.activeLocalIPs().sorted().joined(separator: ",")
        let sig = "\(path.status)|\(ifaces)|\(gateways)|\(localIPs)"
        if pathState.lastSignature == nil {
            pathState.lastSignature = sig
            return
        }
        guard pathState.lastSignature != sig else { return }
        pathState.lastSignature = sig

        server.pruneDeadUpstreamSockets()
        pathState.debounceGeneration += 1
        let gen = pathState.debounceGeneration
        pathQueue.asyncAfter(deadline: .now() + .seconds(2)) {
            guard pathState.debounceGeneration == gen else { return }
            server.pruneDeadUpstreamSockets()
        }
    }
    monitor.start(queue: pathQueue)

    startStdinControlLoop(firstCommand: startCmd, logURL: logURL, server: server, onStop: requestStop)

    withExtendedLifetime(sigSources) {
        exitSem.wait()
    }
    for src in sigSources { src.cancel() }
    monitor.cancel()

    let doneSem = DispatchSemaphore(value: 0)
    Task.detached {
        await server.stop()
        doneSem.signal()
    }
    doneSem.wait()
    HelperIO.emit(ProxyEvent(event: "stopped"), sync: true)
    return 0
}

exit(runHelper())
