import Darwin
import Foundation
import PersonaProxy

/// Безголовые команды (для проверки и автоматизации):
///   --selftest <профиль>   поднять временный мост, проверить IP через него, вывести страну/город/таймзону
///   --launch <профиль>     запустить профиль и держать супервизор, пока приложение не завершится
///   --stop <профиль>       остановить профиль, запущенный из любого экземпляра Persona
///   --list                 список профилей и состояние
///   --import-profile <файл> --name <имя> [--tz TZ] [--locale L]   создать профиль из файла socks5://host:port:user:pass
@MainActor
enum CLI {
    static let commands: Set<String> = ["--selftest", "--launch", "--stop", "--list", "--import-profile", "--cleanup"]

    static func out(_ s: String) { try? FileHandle.standardOutput.write(contentsOf: Data((s + "\n").utf8)) }
    static func err(_ s: String) { try? FileHandle.standardError.write(contentsOf: Data((s + "\n").utf8)) }

    static func run(_ args: [String]) async -> Int32 {
        _ = SystemLimits.raiseFileDescriptorLimit()
        SystemLimits.ignoreSIGPIPE()

        let cmd = args[0]
        let rest = Array(args.dropFirst())
        let store = ProfileStore()
        switch cmd {
        case "--list":
            let entries = ProcessRegistry.all()
            for p in store.profiles {
                let running = entries.contains { $0.profileID == p.id && ProcessRegistry.isSupervisorAlive($0) }
                out("\(running ? "●" : "○") \(p.name)  [\(p.proxy.type.title) \(p.proxy.host):\(p.proxy.port)]  \(p.timezone)  \(p.locale)  [\(p.effectivePreset.title)]")
            }
            return 0
        case "--cleanup":
            let cleaned = ProcessRegistry.cleanupOrphans()
            out("Очищено: \(cleaned.isEmpty ? "ничего" : cleaned.joined(separator: ", "))")
            return 0
        case "--import-profile":
            return importProfile(rest, store: store)
        case "--selftest", "--launch", "--stop":
            guard let key = rest.first, let profile = store.profile(matching: key) else {
                err("Профиль не найден: \(rest.first ?? "(не указан)")")
                return 64
            }
            switch cmd {
            case "--selftest": return await selftest(profile)
            case "--launch": return await launch(profile)
            default: return await stop(profile)
            }
        default:
            err("Неизвестная команда \(cmd)")
            return 64
        }
    }

    // MARK: - import

    private static func value(_ flag: String, in args: [String]) -> String? {
        guard let i = args.firstIndex(of: flag), i + 1 < args.count else { return nil }
        return args[i + 1]
    }

    private static func importProfile(_ args: [String], store: ProfileStore) -> Int32 {
        guard let file = args.first, !file.hasPrefix("--"),
              let raw = try? String(contentsOfFile: file, encoding: .utf8),
              let parsed = ProxyStringParser.parse(raw) else {
            err("Не удалось прочитать/разобрать файл прокси")
            return 65
        }
        let name = value("--name", in: args) ?? "Imported"
        let isNew = store.profile(matching: name) == nil
        var profile = store.profile(matching: name) ?? Profile()
        profile.name = name
        profile.proxy = ProxyConfig(type: parsed.type ?? .socks5, host: parsed.host, port: parsed.port, username: parsed.username)
        profile.proxy.password = parsed.password
        if let tz = value("--tz", in: args) { profile.timezone = tz }
        if let l = value("--locale", in: args) { profile.locale = l }
        profile.webrtcPolicy = .disableNonProxiedUDP
        profile.strictDNS = true
        if isNew {
            profile.isolateClaudeCode = true
            profile.isolateCodexHome = true
        }
        store.upsert(profile)
        out("Профиль «\(name)» сохранён (\(profile.id.uuidString)).")
        return 0
    }

    // MARK: - selftest

    private static func selftest(_ profile: Profile) async -> Int32 {
        let password = profile.proxy.password
        out("password: \(password.isEmpty ? "не задан" : "задан")")
        do {
            let info = try await Tunnel.withEphemeral(proxy: profile.proxy, password: password) { port in
                try await NetCheck.ipInfo(port: port)
            }
            let result = IPCheckResult.evaluate(info: info, profile: profile)
            out("country=\(info.country ?? "?") city=\(info.city ?? "?") timezone=\(info.timezone ?? "?")")
            out("profile: timezone=\(profile.timezone) locale=\(profile.locale)")
            for w in result.warnings { out("WARN: \(w)") }
            out(result.warnings.isEmpty ? "RESULT: OK" : "RESULT: OK (есть предупреждения)")
            return 0
        } catch {
            err("SELFTEST FAILED: \(error.localizedDescription)")
            return 1
        }
    }

    // MARK: - launch / stop

    private static func launch(_ profile: Profile) async -> Int32 {
        let rt = RuntimeManager(kind: "cli")
        rt.notify = { title, body in CLI.err("\(title): \(body)") }
        rt.onProfileAutoUpdated = { p in
            let s = ProfileStore()
            if var cur = s.profile(id: p.id) {
                cur.timezone = p.timezone
                cur.locale = p.locale
                cur.detectedPlace = p.detectedPlace
                cur.ipv6Detected = p.ipv6Detected
                s.upsert(cur)
            } else {
                s.upsert(p)
            }
            CLI.out("auto-region: \(p.detectedPlace ?? "?") -> timezone=\(p.timezone) locale=\(p.locale)")
        }
        rt.onProfileIPv6Detected = { id, detected in
            let s = ProfileStore()
            if var cur = s.profile(id: id), cur.ipv6Detected != detected {
                cur.ipv6Detected = detected
                s.upsert(cur)
            }
        }
        _ = rt.cleanupOrphans()
        rt.startMonitoring()

        let id = profile.id
        await rt.start(profile)
        guard rt.state(for: id) == .running else {
            err("Запуск не удался: \(describe(rt.state(for: id)))")
            return 1
        }
        let entry = ProcessRegistry.entry(for: id)
        out("RUNNING profile=\(profile.name) proxy-pid=\(entry?.singboxPID ?? 0) app-pid=\(entry?.appPID ?? 0) port=\(entry?.port ?? 0)")
        out("data-dir=\(entry?.userDataDir ?? profile.dataDirectory.path)")

        let stopSignal = AsyncStream<Void> { cont in
            for sig in [SIGTERM, SIGINT, SIGHUP] {
                signal(sig, SIG_IGN)
                let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
                src.setEventHandler { cont.yield() }
                src.resume()
                SignalSources.keep(src)
            }
        }
        let waiter = Task { @MainActor in
            for await _ in stopSignal { await rt.stop(id); return }
        }
        while rt.state(for: id).isActive { try? await Task.sleep(for: .milliseconds(500)) }
        waiter.cancel()
        let final = rt.state(for: id)
        if case .failed = final { err("Завершено: \(describe(final))"); return 2 }
        out("STOPPED profile=\(profile.name)")
        return 0
    }

    private static func describe(_ s: ProfileState) -> String {
        switch s {
        case .failed(let m): return m
        case .starting(let m): return m
        case .running: return "running"
        case .stopping: return "stopping"
        case .stopped: return "stopped"
        }
    }

    private static func stop(_ profile: Profile) async -> Int32 {
        guard let entry = ProcessRegistry.entry(for: profile.id) else {
            out("Профиль «\(profile.name)» не запущен")
            return 0
        }
        if ProcessRegistry.isSupervisorAlive(entry) {
            try? Data().write(to: Paths.stopRequest(profile.id))
            for _ in 0..<300 {
                if ProcessRegistry.entry(for: profile.id) == nil { out("STOPPED profile=\(profile.name)"); return 0 }
                try? await Task.sleep(for: .milliseconds(100))
            }
            err("Супервизор не ответил — принудительная остановка")
        }
        ProcessRegistry.forceCleanup(entry)
        out("STOPPED (forced) profile=\(profile.name)")
        return 0
    }
}

enum SignalSources {
    nonisolated(unsafe) private static var sources: [any DispatchSourceSignal] = []
    private static let lock = NSLock()
    static func keep(_ s: any DispatchSourceSignal) { lock.lock(); sources.append(s); lock.unlock() }
}
