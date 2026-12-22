import Foundation

/// Отдельная копия целевого приложения для профиля (APFS clonefile: мгновенно, место почти не занимает,
/// подпись разработчика сохраняется). Нужна, чтобы файрвол (LuLu / Little Snitch) мог запретить
/// внешние соединения именно копии, не трогая обычное приложение.
enum AppCopy {
    /// Возвращает копию, при необходимости создавая/обновляя её из исходного приложения.
    static func ensure(for id: UUID, source: AppInfo) throws -> AppInfo {
        let dest = Paths.appCopy(id, source: source.bundleURL)
        let fm = FileManager.default
        if let existing = try? AppInfo.load(path: dest.path), existing.bundleID == source.bundleID {
            let vCmp = existing.version.compare(source.version, options: .numeric)
            if vCmp == .orderedDescending {
                return existing
            }
            if vCmp == .orderedSame {
                let bCmp = existing.buildVersion.compare(source.buildVersion, options: .numeric)
                if bCmp == .orderedSame || bCmp == .orderedDescending {
                    return existing
                }
            }
        }
        try fm.createDirectory(at: Paths.appCopiesDir, withIntermediateDirectories: true)
        let tmp = Paths.appCopiesDir.appendingPathComponent(".tmp-\(UUID().uuidString.prefix(8))", isDirectory: true)
        // cp -c: clonefile на APFS (копия-«клон», общие блоки с оригиналом)
        let r = ProcessRunner.runSync(URL(fileURLWithPath: "/bin/cp"), ["-cR", source.bundleURL.path, tmp.path])
        guard r.status == 0 else {
            try? fm.removeItem(at: tmp)
            throw PersonaError("Не удалось создать копию приложения: \(r.output)")
        }
        if fm.fileExists(atPath: dest.path) { try fm.removeItem(at: dest) }
        try fm.moveItem(at: tmp, to: dest)
        return try AppInfo.load(path: dest.path)
    }

    static func removeAll(for id: UUID) {
        let fm = FileManager.default
        let suffix = "-\(id.uuidString.prefix(8).lowercased()).app"
        guard let items = try? fm.contentsOfDirectory(atPath: Paths.appCopiesDir.path) else { return }
        for name in items where name.hasSuffix(suffix) {
            try? fm.removeItem(at: Paths.appCopiesDir.appendingPathComponent(name))
        }
    }
}
