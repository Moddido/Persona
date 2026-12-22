import Darwin
import Foundation

enum Paths {
    static var home: URL { FileManager.default.homeDirectoryForCurrentUser }
    static var support: URL { home.appendingPathComponent("Library/Application Support/Persona", isDirectory: true) }
    static var profilesFile: URL { support.appendingPathComponent("profiles.json") }
    static var runDir: URL { support.appendingPathComponent("run", isDirectory: true) }
    static var profilesDir: URL { support.appendingPathComponent("Profiles", isDirectory: true) }
    static var registryFile: URL { runDir.appendingPathComponent("registry.json") }
    static var registryLock: URL { runDir.appendingPathComponent("registry.lock") }

    static func dataDir(_ id: UUID) -> URL { profilesDir.appendingPathComponent(id.uuidString, isDirectory: true) }
    /// Лист для Claude должен называться `Claude` (`basename(userDataDir)` -> `"claude"`),
    /// иначе Claude приклеивает к `remoteToolsDeviceName` 24-символьный UUID-суффикс папки профиля.
    static func claudeDataDir(_ id: UUID) -> URL { dataDir(id).appendingPathComponent("Claude", isDirectory: true) }
    static func claudeConfigDir(_ id: UUID) -> URL { dataDir(id).appendingPathComponent("Claude-3p", isDirectory: true) }

    /// Переносит старый каталог `Profiles/<UUID>` внутрь `Profiles/<UUID>/Claude` (и `<UUID>-3p` -> `Claude-3p`).
    static func migrateClaudeDataDirIfNeeded(_ id: UUID) throws {
        let fm = FileManager.default
        let root = dataDir(id)
        let target = claudeDataDir(id)
        let migrating = profilesDir.appendingPathComponent(id.uuidString + ".migrating", isDirectory: true)
        let old3p = configDir(id)
        let new3p = claudeConfigDir(id)
        let priv: [FileAttributeKey: Any] = [.posixPermissions: 0o700]

        func migrateLegacy3p() {
            if fm.fileExists(atPath: old3p.path), !fm.fileExists(atPath: new3p.path) {
                try? fm.moveItem(at: old3p, to: new3p)
            }
        }

        if fm.fileExists(atPath: target.path) {
            migrateLegacy3p()
            return
        }
        if fm.fileExists(atPath: migrating.path) {
            try fm.createDirectory(at: root, withIntermediateDirectories: true, attributes: priv)
            try fm.moveItem(at: migrating, to: target)
            migrateLegacy3p()
            return
        }
        if fm.fileExists(atPath: root.path) {
            let entries = (try? fm.contentsOfDirectory(atPath: root.path)) ?? []
            let nonTrivial = entries.contains { $0 != ".DS_Store" }
            if nonTrivial {
                try fm.moveItem(at: root, to: migrating)
                do {
                    try fm.createDirectory(at: root, withIntermediateDirectories: true, attributes: priv)
                    try fm.moveItem(at: migrating, to: target)
                } catch {
                    if !fm.fileExists(atPath: root.path) {
                        try? fm.moveItem(at: migrating, to: root)
                    }
                    throw error
                }
                migrateLegacy3p()
                return
            }
        }
        try fm.createDirectory(at: root, withIntermediateDirectories: true, attributes: priv)
        try fm.createDirectory(at: target, withIntermediateDirectories: true, attributes: priv)
        migrateLegacy3p()
    }
    /// Копия приложения профиля: ~/Applications/Persona/<Имя>-<uuid8>.app (путь стабилен — на него ссылается правило файрвола).
    static var appCopiesDir: URL { home.appendingPathComponent("Applications/Persona", isDirectory: true) }
    static func appCopy(_ id: UUID, source: URL) -> URL {
        let base = source.deletingPathExtension().lastPathComponent
        return appCopiesDir.appendingPathComponent("\(base)-\(id.uuidString.prefix(8).lowercased()).app", isDirectory: true)
    }
    static func browserDir(_ id: UUID) -> URL { profilesDir.appendingPathComponent(id.uuidString + "-browser", isDirectory: true) }
    static func configDir(_ id: UUID) -> URL { profilesDir.appendingPathComponent(id.uuidString + "-3p", isDirectory: true) }
    static func envDir(_ id: UUID) -> URL { profilesDir.appendingPathComponent(id.uuidString + "-env", isDirectory: true) }
    /// Короткая папка для сокетов/TMPDIR/кэша (ограничение macOS sun_path = 104 байта).
    static func shortEnvDir(_ id: UUID) -> URL {
        URL(fileURLWithPath: "/private/tmp/p\(getuid())-\(id.uuidString.prefix(8).lowercased())", isDirectory: true)
    }

    /// Создаёт короткую папку в /private/tmp с правами 0700 и проверяет через lstat, что это не symlink и владелец — текущий пользователь.
    static func ensureSafeShortDir(_ dir: URL, base: URL) -> Bool {
        let fm = FileManager.default
        let priv: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try? fm.createDirectory(at: base, withIntermediateDirectories: true, attributes: priv)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: priv)
        let uid = getuid()
        for p in [base.path, dir.path] {
            var st = stat()
            guard Darwin.lstat(p, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFDIR,
                  st.st_uid == uid else { return false }
        }
        try? fm.setAttributes(priv, ofItemAtPath: base.path)
        try? fm.setAttributes(priv, ofItemAtPath: dir.path)
        return true
    }
    static func configFile(_ name: String) -> URL { runDir.appendingPathComponent("\(name).json") }
    static func proxyLog(_ name: String) -> URL { runDir.appendingPathComponent("\(name).proxy.log") }
    static func appLog(_ name: String) -> URL { runDir.appendingPathComponent("\(name).app.log") }
    static func stopRequest(_ id: UUID) -> URL { runDir.appendingPathComponent("\(id.uuidString).stop") }

    static func ensureDirectories() throws {
        let fm = FileManager.default
        for dir in [support, runDir, profilesDir] {
            try fm.createDirectory(
                at: dir, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            _ = Darwin.chmod(dir.path, 0o700)
        }
    }

    /// Создаёт временный файл строго с правами 0600 (`O_CREAT | O_EXCL | O_NOFOLLOW`),
    /// делает `fsync()` и атомарно заменяет целевой через `rename()`.
    static func writePrivate(_ data: Data, to url: URL) throws {
        let tmp = url.deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString.prefix(8))")
        let fd = Darwin.open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        var closedFd = false
        defer {
            if !closedFd { _ = Darwin.close(fd) }
        }
        do {
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress, !raw.isEmpty else { return }
                var written = 0
                while written < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    }
                    written += n
                }
            }
            _ = Darwin.fsync(fd)
            _ = Darwin.close(fd)
            closedFd = true
            if Darwin.rename(tmp.path, url.path) != 0 {
                let err = errno
                _ = Darwin.unlink(tmp.path)
                throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
            }
        } catch {
            if !closedFd {
                _ = Darwin.close(fd)
                closedFd = true
            }
            _ = Darwin.unlink(tmp.path)
            throw error
        }
    }
}
