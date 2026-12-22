import Foundation

struct IPInfo: Codable, Equatable, Sendable {
    var ip: String?
    var city: String?
    var region: String?
    var country: String?
    var timezone: String?
    var org: String?
    var latencyMs: Int?
    var source: String?
}

/// Все запросы Persona идут ТОЛЬКО через локальный порт `persona-proxy` профиля (HTTP-прокси).
enum NetCheck {
    static func session(port: Int, timeout: TimeInterval = 15) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [
            "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": port,
            "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": port,
            "SOCKSEnable": 0,
            "ProxyAutoConfigEnable": 0,
            "ProxyAutoDiscoveryEnable": 0,
            "ExceptionsList": [] as [String],
        ]
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 5
        cfg.waitsForConnectivity = false
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: cfg)
    }

    /// Проверка связности и задержки (RTT, мс) через локальный порт.
    static func healthLatency(port: Int) async throws -> Int {
        let s = session(port: port, timeout: 10)
        defer { s.finishTasksAndInvalidate() }
        let urls = [
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
        ]
        var lastError: Error = PersonaError("неожиданный ответ health-check")
        for raw in urls {
            do {
                let start = DispatchTime.now().uptimeNanoseconds
                var req = URLRequest(url: URL(string: raw)!)
                req.assumesHTTP3Capable = false
                req.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
                let (_, resp) = try await s.data(for: req)
                guard let http = resp as? HTTPURLResponse, http.statusCode == 204 else {
                    throw PersonaError("неожиданный ответ health-check (HTTP \((resp as? HTTPURLResponse)?.statusCode ?? 0))")
                }
                let elapsed = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
                return max(1, elapsed)
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// GET https://www.gstatic.com/generate_204 (с фолбэком на Cloudflare) через локальный порт.
    static func health(port: Int) async throws {
        _ = try await healthLatency(port: port)
    }

    /// Есть ли у прокси выход в IPv6: api6.ipify.org доступен только по IPv6 (имя резолвит сам прокси).
    /// Возвращает `nil` при таймауте/отмене, чтобы Auto выбрал более безопасную строгую политику.
    static func hasIPv6(port: Int) async -> Bool? {
        let s = session(port: port, timeout: 8)
        defer { s.finishTasksAndInvalidate() }
        do {
            var req = URLRequest(url: URL(string: "https://api6.ipify.org")!)
            req.assumesHTTP3Capable = false
            let (data, resp) = try await s.data(for: req)
            guard let http = resp as? HTTPURLResponse else { return nil }
            if http.statusCode == 200 {
                return String(decoding: data, as: UTF8.self).contains(":")
            }
            if http.statusCode == 403 || http.statusCode == 502 {
                return false
            }
            return nil
        } catch let ue as URLError {
            switch ue.code {
            case .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed, .secureConnectionFailed:
                return false
            default:
                return nil
            }
        } catch {
            return nil
        }
    }

    private struct IpApiCoResponse: Decodable {
        var ip: String?
        var city: String?
        var region: String?
        var country_code: String?
        var timezone: String?
        var org: String?
        var error: Bool?
        var reason: String?
    }

    private struct IfConfigCoResponse: Decodable {
        var ip: String?
        var city: String?
        var region_name: String?
        var country_iso: String?
        var time_zone: String?
        var asn_org: String?
    }

    private static func fetchJSON<T: Decodable>(_ urlString: String, session: URLSession, as type: T.Type) async throws -> (T, Int) {
        let start = DispatchTime.now().uptimeNanoseconds
        var req = URLRequest(url: URL(string: urlString)!)
        req.assumesHTTP3Capable = false
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
        let (data, resp) = try await session.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard code == 200 else {
            let host = URL(string: urlString)?.host ?? "GeoIP"
            throw PersonaError("\(host) вернул ошибку (HTTP \(code))")
        }
        let elapsed = max(1, Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000))
        return (try JSONDecoder().decode(T.self, from: data), elapsed)
    }

    static func ipInfo(port: Int, preferredSource: String? = nil, excludingSources: Set<String> = [], shouldAbort: (@Sendable () -> Bool)? = nil) async throws -> IPInfo {
        let s = session(port: port)
        defer { s.finishTasksAndInvalidate() }
        var order = ["ipinfo.io", "ipapi.co", "ifconfig.co"]
        if let pref = preferredSource, let idx = order.firstIndex(of: pref) {
            order.remove(at: idx)
            order.insert(pref, at: 0)
        }
        order.removeAll { excludingSources.contains($0) }
        var lastError: Error = PersonaError("не удалось определить IP прокси")

        for provider in order {
            do {
                switch provider {
                case "ipinfo.io":
                    var (info, ms) = try await fetchJSON("https://ipinfo.io/json", session: s, as: IPInfo.self)
                    guard let ip = info.ip, !ip.isEmpty else { throw PersonaError("ipinfo.io: пустой IP") }
                    info.latencyMs = ms
                    info.source = "ipinfo.io"
                    return info
                case "ipapi.co":
                    let (raw, ms) = try await fetchJSON("https://ipapi.co/json/", session: s, as: IpApiCoResponse.self)
                    if raw.error == true { throw PersonaError("ipapi.co: \(raw.reason ?? "ошибка")") }
                    guard let ip = raw.ip, !ip.isEmpty, let cc = raw.country_code, !cc.isEmpty else {
                        throw PersonaError("ipapi.co: неполный ответ")
                    }
                    return IPInfo(ip: ip, city: raw.city, region: raw.region, country: cc,
                                  timezone: raw.timezone, org: raw.org, latencyMs: ms, source: "ipapi.co")
                case "ifconfig.co":
                    let (raw, ms) = try await fetchJSON("https://ifconfig.co/json", session: s, as: IfConfigCoResponse.self)
                    guard let ip = raw.ip, !ip.isEmpty else { throw PersonaError("ifconfig.co: пустой IP") }
                    return IPInfo(ip: ip, city: raw.city, region: raw.region_name, country: raw.country_iso,
                                  timezone: raw.time_zone, org: raw.asn_org, latencyMs: ms, source: "ifconfig.co")
                default:
                    break
                }
            } catch {
                lastError = error
                if shouldAbort?() == true { break }
            }
        }

        throw PersonaError(lastError.localizedDescription)
    }
}

/// Результат проверки + сравнение с настройками профиля.
struct IPCheckResult: Equatable, Sendable {
    var info: IPInfo?
    var error: String?
    var date: Date = Date()
    var warnings: [String] = []

    static func evaluate(info: IPInfo, profile: Profile) -> IPCheckResult {
        var w: [String] = []
        if let tz = info.timezone, tz != profile.timezone {
            let a = TimeZone(identifier: tz)?.secondsFromGMT()
            let b = TimeZone(identifier: profile.timezone)?.secondsFromGMT()
            if a != b {
                w.append("Таймзона профиля (\(profile.timezone)) не совпадает с таймзоной IP (\(tz)) — отличается смещение UTC.")
            } else {
                w.append("Таймзона профиля (\(profile.timezone)) называется иначе, чем у IP (\(tz)), но смещение совпадает.")
            }
        }
        if let c = info.country, let region = CountryMap.region(ofLocale: profile.locale), region != c.uppercased() {
            let rec = CountryMap.locale(forCountry: c).map { " Рекомендуется \($0)." } ?? ""
            w.append("Язык/локаль профиля (\(profile.locale)) не соответствует стране IP (\(c)).\(rec)")
        }
        return IPCheckResult(info: info, error: nil, warnings: w)
    }
}
