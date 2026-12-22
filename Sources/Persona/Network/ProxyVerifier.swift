import Foundation
import PersonaProxy

/// Итог живой проверки прокси: рабочий протокол, задержка, выходной IP и то, что будет подменяться в профиле.
struct ProxyVerification: Equatable, Sendable {
    /// Протокол, с которым прокси реально заработал.
    var type: ProxyType
    /// Тип не был указан в строке и определился автоматически (не совпал с исходным предположением).
    var protocolSwitched: Bool
    /// Подключение к прокси + рукопожатие + соединение до ipinfo.io:443, мс.
    var handshakeMs: Int
    var info: IPInfo
    /// Есть ли у прокси выход в IPv6 (nil — проверка не успела/не смогла определить).
    var ipv6: Bool?
    var checkedAt: Date = Date()

    /// Часовой пояс выхода прокси (только если macOS его знает).
    var timezone: String? {
        info.timezone.flatMap { TimeZone(identifier: $0) != nil ? $0 : nil }
    }

    /// Язык/локаль, которые Persona подставит для страны выхода.
    var suggestedLocale: String? {
        info.country.map { CountryMap.locale(forCountry: $0) ?? CountryMap.fallbackLocale(country: $0.uppercased()) }
    }
}

struct ProxyVerifyFailure: Error, Equatable, Sendable {
    var code: ProxyErrorCode?
    var message: String
    var hint: String?
    /// Какие протоколы пробовали (для строки без явного типа — оба).
    var triedTypes: [ProxyType]
}

enum ProxyCheckState: Equatable, Sendable {
    case idle
    case checking
    case success(ProxyVerification)
    case failure(ProxyVerifyFailure)
}

/// Результат проверки, привязанный к конкретным параметрам прокси (чтобы показывать «устарело» после правки полей).
struct ProxyCheckRecord: Equatable, Sendable {
    var state: ProxyCheckState
    var configKey: String

    /// Ключ без хранения пароля в открытом виде (хэш живёт только в памяти процесса).
    static func key(_ p: ProxyConfig) -> String {
        var h = Hasher()
        h.combine(p.password)
        return "\(p.type.rawValue)|\(p.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())|\(p.port)|\(p.username)|\(h.finalize())"
    }
}

@MainActor
enum ProxyVerifier {
    /// Тестовая цель рукопожатия — тот же сервис, у которого потом спрашиваем IP.
    nonisolated private static let probeTarget = ProxyTarget(host: "ipinfo.io", port: 443, kind: .domain("ipinfo.io"))

    /// Полная проверка: рукопожатие (для строки без схемы — SOCKS5 и HTTP параллельно), затем IP/страна/город/пояс
    /// и выход в IPv6 через временный встроенный мост. Пароль не пишется на диск и не попадает в сообщения.
    static func verify(proxy: ProxyConfig, password: String, schemeExplicit: Bool) async -> Result<ProxyVerification, ProxyVerifyFailure> {
        var base = proxy
        base.host = base.host.trimmingCharacters(in: .whitespacesAndNewlines)
        base.username = base.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !base.host.isEmpty, (1...65535).contains(base.port) else {
            return .failure(ProxyVerifyFailure(code: .badRequest, message: "Укажите адрес и порт прокси (1–65535).",
                                               hint: nil, triedTypes: []))
        }

        let primary = base.type
        let candidates: [ProxyType] = schemeExplicit ? [primary] : [primary, primary == .socks5 ? .http : .socks5]

        // 1) Рукопожатие — параллельно для всех кандидатов, чтобы автоопределение типа не удваивало ожидание.
        var outcomes: [ProxyType: Result<Int, ProxyError>] = [:]
        await withTaskGroup(of: (ProxyType, Result<Int, ProxyError>).self) { group in
            for t in candidates {
                var cfg = base
                cfg.type = t
                group.addTask { (t, await handshake(cfg, password: password)) }
            }
            for await (t, r) in group { outcomes[t] = r }
        }
        if Task.isCancelled {
            return .failure(ProxyVerifyFailure(code: .cancelled, message: "Проверка отменена", hint: nil, triedTypes: candidates))
        }

        let firstWorking = candidates.lazy.compactMap({ t -> (ProxyType, Int)? in
            if case .success(let ms)? = outcomes[t] { return (t, ms) }
            return nil
        }).first
        guard case let (workingType, ms)? = firstWorking else {
            // Ни один тип не подошёл: показываем самую содержательную ошибку (несовпадение протокола/таймаут — в последнюю очередь).
            func rank(_ e: ProxyError) -> Int {
                switch e.code {
                case .protocolMismatch: return 0
                case .timeout: return 1
                case .other, .closed: return 2
                default: return 3
                }
            }
            var best: (ProxyType, ProxyError)?
            for t in candidates {
                guard case .failure(let e)? = outcomes[t] else { continue }
                if let b = best, rank(e) <= rank(b.1) { continue }
                best = (t, e)
            }
            let (t, e) = best ?? (primary, ProxyError(.other, "Прокси не ответил"))
            let typeNote = candidates.count > 1 ? " (пробовали SOCKS5 и HTTP; лучший ответ — \(t.title))" : ""
            let safe = SecretRedactor.redact(e.message, password: password, username: base.username)
            return .failure(ProxyVerifyFailure(code: e.code, message: safe + typeNote,
                                               hint: e.friendlyHint == e.message ? nil : e.friendlyHint,
                                               triedTypes: candidates))
        }

        // 2) Выход: IP, страна, город, часовой пояс, провайдер + наличие IPv6 — через временный мост с рабочим типом.
        var working = base
        working.type = workingType
        do {
            let (info, v6) = try await Tunnel.withEphemeralAbortable(proxy: working, password: password) { port, shouldAbort in
                async let infoTask = NetCheck.ipInfo(port: port, shouldAbort: shouldAbort)
                async let v6Task = NetCheck.hasIPv6(port: port)
                return (try await infoTask, await v6Task)
            }
            return .success(ProxyVerification(type: workingType, protocolSwitched: workingType != primary,
                                              handshakeMs: ms, info: info, ipv6: v6))
        } catch is CancellationError {
            return .failure(ProxyVerifyFailure(code: .cancelled, message: "Проверка отменена", hint: nil, triedTypes: candidates))
        } catch {
            let safe = SecretRedactor.redact(error.localizedDescription, password: password, username: base.username)
            return .failure(ProxyVerifyFailure(
                code: nil,
                message: "Прокси подключается (\(workingType.title), \(ms) мс), но сервисы проверки IP через него не ответили: \(safe)",
                hint: "Прокси может блокировать ipinfo.io / ipapi.co / ifconfig.co или не пускать HTTPS. Попробуйте ещё раз или другой прокси.",
                triedTypes: candidates))
        }
    }

    /// Рукопожатие с прокси и CONNECT до ipinfo.io:443 (без TLS). Возвращает время в мс.
    nonisolated private static func handshake(_ cfg: ProxyConfig, password: String) async -> Result<Int, ProxyError> {
        let start = DispatchTime.now().uptimeNanoseconds
        let connector = UpstreamConnector(config: cfg, password: password, timeout: 8)
        do {
            let link = try await connector.connect(target: probeTarget)
            link.socket.close()
            let ms = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
            return .success(max(1, ms))
        } catch let pe as ProxyError {
            return .failure(pe)
        } catch is CancellationError {
            return .failure(ProxyError(.cancelled, "Проверка отменена"))
        } catch {
            return .failure(ProxyError(.other, error.localizedDescription))
        }
    }
}

// MARK: - Подписи региона по-русски

enum RegionText {
    private static let ru = Locale(identifier: "ru_RU")

    /// «DE» → «Германия».
    static func country(_ code: String?) -> String? {
        guard let c = code?.trimmingCharacters(in: .whitespaces).uppercased(), c.count == 2 else { return nil }
        return ru.localizedString(forRegionCode: c) ?? c
    }

    /// «Германия, Берлин» (или то, что известно).
    static func place(country code: String?, city: String?) -> String? {
        let parts = [country(code), city?.trimmingCharacters(in: .whitespaces)].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    /// «de-DE» → «немецкий (Германия)».
    static func language(_ locale: String) -> String? {
        let id = locale.trimmingCharacters(in: .whitespaces)
        guard !id.isEmpty else { return nil }
        return ru.localizedString(forIdentifier: id.replacingOccurrences(of: "-", with: "_"))
    }

    /// «Europe/Berlin» → «UTC+01:00».
    static func utcOffset(_ tz: String) -> String? {
        guard let zone = TimeZone(identifier: tz) else { return nil }
        let secs = zone.secondsFromGMT()
        let sign = secs >= 0 ? "+" : "−"
        let a = abs(secs)
        let hh = a / 3600, mm = (a % 3600) / 60
        return "UTC\(sign)\(hh < 10 ? "0" : "")\(hh):\(mm < 10 ? "0" : "")\(mm)"
    }

    /// Текущее время в поясе, «14:32».
    static func localTime(_ tz: String) -> String? {
        guard let zone = TimeZone(identifier: tz) else { return nil }
        let f = DateFormatter()
        f.locale = ru
        f.timeZone = zone
        f.dateFormat = "HH:mm"
        return f.string(from: Date())
    }
}
