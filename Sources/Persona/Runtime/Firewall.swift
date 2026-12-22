import Darwin
import Foundation

enum FirewallHealth: Equatable, Sendable {
    case active
    case notInstalled
    case degraded(reason: String)
    case unverifiable(reason: String)

    var isHealthy: Bool { self == .active }
}

/// Блокировка прямых соединений через встроенный файрвол macOS (pf) и шлюз `persona-gate` (setgid personanet).
enum Firewall {
    static let groupName = "personanet"
    static var setupScript: URL? { Bundle.main.resourceURL?.appendingPathComponent("setup-firewall.sh") }
    static var removeScript: URL? { Bundle.main.resourceURL?.appendingPathComponent("remove-firewall.sh") }
    static var grantScript: URL? { Bundle.main.resourceURL?.appendingPathComponent("grant-firewall.sh") }
    static var bundledGate: URL? { Bundle.main.resourceURL?.appendingPathComponent("persona-gate") }
    static let installedGate = URL(fileURLWithPath: "/Library/Application Support/Persona/persona-gate")
    static let daemonPlist = URL(fileURLWithPath: "/Library/LaunchDaemons/local.persona.pf.plist")

    static var isConfigured: Bool {
        groupID != nil && FileManager.default.fileExists(atPath: "/etc/pf.anchors/persona")
    }

    static func install() async throws {
        try await runPrivileged(setupScript, args: [NSUserName(), bundledGate?.path ?? ""])
    }

    static func uninstall() async throws {
        try await runPrivileged(removeScript, args: [])
    }

    static var gateReady: Bool {
        guard let gid = groupID, let b = bundledGate else { return false }
        var st = stat()
        guard stat(installedGate.path, &st) == 0, st.st_gid == gid, st.st_mode & S_ISGID != 0, st.st_uid == 0 else { return false }
        return FileManager.default.contentsEqual(atPath: b.path, andPath: installedGate.path)
    }

    static func ensureGate() async throws {
        guard groupID != nil else { throw PersonaError(notConfigured) }
        if gateReady { return }
        try await runPrivileged(grantScript, args: [bundledGate?.path ?? ""])
        guard gateReady else { throw PersonaError("Шлюз защиты не установлен. Нажмите «Настроить защиту».") }
    }

    private static func runPrivileged(_ script: URL?, args: [String]) async throws {
        guard let script, FileManager.default.fileExists(atPath: script.path) else {
            throw PersonaError("Скрипт настройки не найден внутри Persona.app")
        }
        func q(_ s: String) -> String {
            "quoted form of \"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        let cmd = (["\"/bin/sh \" & " + q(script.path)] + args.map { "\" \" & " + q($0) }).joined(separator: " & ")
        let apple = "do shell script " + cmd + " with administrator privileges with prompt \"Persona: настройка блокировки прямых соединений\""
        let result = await Task.detached { ProcessRunner.runSync(URL(fileURLWithPath: "/usr/bin/osascript"), ["-e", apple], timeout: 120) }.value
        guard result.status == 0 else {
            if result.output.contains("-128") { throw PersonaError("Отменено: без пароля администратора защиту не применить") }
            throw PersonaError("Настройка не выполнена: \(result.output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
    }

    static var groupID: gid_t? {
        guard let g = getgrnam(groupName) else { return nil }
        return g.pointee.gr_gid
    }

    struct ProbeResult: Equatable, Sendable {
        var udpBlocked: Bool
        var tcpBlocked: Bool
        var tcp6Blocked: Bool
        var loopbackOpen: Bool
        var gid: Int32
        var verifiable: Bool
    }

    /// Контрольная проверка из самой Persona (без personanet): отправляем настоящий HTTP HEAD /
    /// (так же как persona-gate) с таймаутом 2500мс на 1.1.1.1:80 (фолбэк 1.0.0.1:80),
    /// чтобы локальный SYN-ACK TUN VPN без интернета не давал ложный «успех».
    private static func controlHttpCheck(host: String, port: UInt16, timeoutMs: Int32 = 2500) -> Bool {
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = in_port_t(port.bigEndian)
        guard inet_pton(AF_INET, host, &a.sin_addr) == 1 else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)

        var connected = false
        let rc = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 {
            connected = true
        } else if errno == EINPROGRESS {
            var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            if poll(&p, 1, timeoutMs) == 1 {
                var err: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
                connected = (err == 0)
            }
        }
        guard connected else { return false }

        let req = Array("HEAD / HTTP/1.0\r\nHost: \(host)\r\n\r\n".utf8)
        var pOut = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pOut, 1, timeoutMs) == 1 else { return false }
        let sent = req.withUnsafeBytes { ptr in
            send(fd, ptr.baseAddress, req.count, 0)
        }
        guard sent > 0 else { return false }

        var pIn = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&pIn, 1, timeoutMs) == 1 else { return false }
        var buf = [UInt8](repeating: 0, count: 128)
        let n = buf.withUnsafeMutableBytes { ptr in
            recv(fd, ptr.baseAddress, ptr.count, 0)
        }
        return n > 0
    }

    private static func controlTcpOpen() -> Bool {
        controlHttpCheck(host: "1.1.1.1", port: 80) || controlHttpCheck(host: "1.0.0.1", port: 80)
    }

    /// Проверка, что правило pf действительно действует для процессов шлюза. Не на главном потоке.
    static func probe() throws -> ProbeResult {
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = in_addr_t(UInt32(0x7f000001).bigEndian)
        let l = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(l) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(l, $0, len) == 0 && listen(l, 4) == 0 && getsockname(l, $0, &len) == 0
            }
        }
        let port = ok ? Int(UInt16(bigEndian: a.sin_port)) : 0
        let out = ProcessRunner.runSync(installedGate, ["probe", String(port)], timeout: 15).output
        guard out.contains("udp=") else { throw PersonaError("Проверка блокировки не выполнилась: \(out)") }
        let g = out.range(of: #"gid=(\d+)"#, options: .regularExpression)
            .map { Int32(out[$0].dropFirst(4)) ?? -1 } ?? -1
        let tcpBlocked = out.contains("tcp=blocked")
        let udpBlocked = out.contains("udp=blocked")
        let tcp6Blocked = !out.contains("tcp6=open")
        let loopbackOpen = out.contains("lo=open")

        // Если TCP заблокирован внутри шлюза — делаем контрольный check снаружи, чтобы убедиться,
        // что сеть 1.1.1.1 вообще доступна (иначе VPN/сеть просто оффлайн).
        let verifiable: Bool = tcpBlocked ? controlTcpOpen() : true

        return ProbeResult(
            udpBlocked: udpBlocked,
            tcpBlocked: tcpBlocked,
            tcp6Blocked: tcp6Blocked,
            loopbackOpen: loopbackOpen,
            gid: g,
            verifiable: verifiable
        )
    }

    static func inspectHealth(lastProbe: ProbeResult?) -> FirewallHealth {
        guard groupID != nil else { return .notInstalled }
        let fm = FileManager.default
        guard fm.fileExists(atPath: "/etc/pf.anchors/persona") else {
            return .degraded(reason: "Отсутствует якорь правил /etc/pf.anchors/persona")
        }
        guard fm.fileExists(atPath: daemonPlist.path) else {
            return .degraded(reason: "Не установлен LaunchDaemon автовосстановления pf")
        }
        if bundledGate != nil && !gateReady {
            return .degraded(reason: "Шлюз persona-gate устарел или потерял права setgid")
        }
        guard let pr = lastProbe else {
            return .unverifiable(reason: "Ещё не проверялась")
        }
        if let expectedGid = groupID, pr.gid != Int32(expectedGid) {
            return .degraded(reason: "Шлюз persona-gate не получил группу personanet (gid=\(pr.gid))")
        }
        if !pr.loopbackOpen {
            return .degraded(reason: "Правило pf закрывает локальный 127.0.0.1")
        }
        if !pr.udpBlocked || !pr.tcpBlocked || !pr.tcp6Blocked {
            return .degraded(reason: "pf не блокирует прямой трафик (возможно, VPN перезаписал правила pfctl — переустановите защиту)")
        }
        if !pr.verifiable {
            return .unverifiable(reason: "1.1.1.1 недоступен в вашей сети — невозможно отличить работу pf от отсутствия интернета")
        }
        return .active
    }

    static let notConfigured = "Блокировка прямых соединений не настроена. Нажмите «Настроить защиту» (один раз, нужен пароль администратора) — или используйте режим «Минимальный»."
}
