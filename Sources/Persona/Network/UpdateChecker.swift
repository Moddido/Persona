import Foundation

/// Версия вида «2.0.1» или «v2.0.1». Сравнивается по числам: 2.0.10 новее 2.0.9, а 2.0 равна 2.0.0.
/// Всё остальное (v2.1-beta, windows-v2.0) стабильной версией не считается.
struct AppVersion: Comparable, Sendable {
    let parts: [Int]

    init?(_ text: String) {
        let body = text.hasPrefix("v") ? text.dropFirst() : Substring(text)
        var parts: [Int] = []
        for piece in body.split(separator: ".", omittingEmptySubsequences: false) {
            guard !piece.isEmpty, piece.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(piece) else { return nil }
            parts.append(n)
        }
        while parts.count > 1, parts.last == 0 { parts.removeLast() }
        self.parts = parts
    }

    static func < (a: AppVersion, b: AppVersion) -> Bool { a.parts.lexicographicallyPrecedes(b.parts) }
}

/// Стабильный релиз, в котором есть сборка для macOS.
struct AppRelease: Equatable, Sendable {
    let tag: String
    let version: AppVersion

    init?(tag: String) {
        guard let version = AppVersion(tag) else { return nil }
        self.tag = tag
        self.version = version
    }

    var title: String { tag.hasPrefix("v") ? String(tag.dropFirst()) : tag }

    /// Адрес собираем сами, а не берём из ответа: в проверенном теге только цифры, точки и «v».
    var pageURL: URL { URL(string: "https://github.com/\(UpdateChecker.repository)/releases/tag/\(tag)")! }
}

/// Спрашивает у GitHub список релизов. Запрос анонимный и идёт через обычную сеть Mac, а не через прокси профилей.
/// В нём нет ни сведений о профилях, ни установленной версии: сравнение происходит на этом Mac.
enum UpdateChecker {
    static let repository = "Moddido/Persona"
    static let assetName = "Persona.dmg"
    private static let host = "api.github.com"

    static func request() -> URLRequest {
        // Не /releases/latest: последним может оказаться релиз только для Windows.
        var r = URLRequest(url: URL(string: "https://\(host)/repos/\(repository)/releases?per_page=100")!)
        r.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        r.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        // Иначе система сама подставит версии Persona и macOS и язык пользователя.
        r.setValue("Persona", forHTTPHeaderField: "User-Agent")
        r.setValue("en", forHTTPHeaderField: "Accept-Language")
        return r
    }

    /// Самый новый стабильный релиз с Persona.dmg; nil, если таких ещё нет.
    static func latestRelease() async throws -> AppRelease? {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 30
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }
        let (data, response) = try await session.data(for: request(), delegate: SameHostRedirects())
        guard let http = response as? HTTPURLResponse else { throw PersonaError("GitHub не ответил") }
        return try parse(data, status: http.statusCode)
    }

    static func parse(_ data: Data, status: Int) throws -> AppRelease? {
        switch status {
        case 200: break
        case 403, 429: throw PersonaError("GitHub временно ограничил число запросов. Попробуйте через час")
        case 404: throw PersonaError("страница релизов Persona на GitHub недоступна")
        default: throw PersonaError("GitHub ответил с кодом \(status)")
        }
        guard let items = try? JSONDecoder().decode([Item].self, from: data) else {
            throw PersonaError("не удалось разобрать ответ GitHub")
        }
        return items
            .filter { !$0.draft && !$0.prerelease }
            .filter { $0.assets.contains { $0.name == assetName && $0.state == "uploaded" } }
            .compactMap { AppRelease(tag: $0.tag_name) }
            .max { $0.version < $1.version }
    }

    private struct Item: Decodable {
        struct Asset: Decodable {
            let name: String
            let state: String
        }
        let tag_name: String
        let draft: Bool
        let prerelease: Bool
        let assets: [Asset]
    }

    private final class SameHostRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? {
            request.url?.scheme == "https" && request.url?.host == UpdateChecker.host ? request : nil
        }
    }
}
