import Darwin
import Foundation

/// Запись о запущенном профиле (файл run/registry.json). Нужна, чтобы
/// `--stop`/другой экземпляр Persona видели запущенные профили и чистили «сирот».
struct RegistryEntry: Codable, Equatable, Sendable {
    var profileID: UUID
    var profileName: String
    var supervisorPID: Int32
    var supervisorKind: String          // "gui" | "cli"
    var singboxPID: Int32               // PID прокси-хелпера persona-proxy (или sing-box)
    var appPID: Int32?
    var processGroupID: Int32?
    var appExecutable: String
    var appBundlePath: String?
    var appBundleID: String?
    var isClaude: Bool?
    var routeLinks: Bool?
    var port: Int
    var userDataDir: String
    var configPath: String
    var startedAt: Date
}

enum ProcessRegistry {
    static func all() -> [RegistryEntry] {
        (try? withLock { readAll() }) ?? []
    }

    static func entry(for id: UUID) -> RegistryEntry? { all().first { $0.profileID == id } }

    static func upsert(_ entry: RegistryEntry) {
        _ = try? withLock {
            var list = readAll().filter { $0.profileID != entry.profileID }
            list.append(entry)
            writeAll(list)
        }
    }

    static func modify(_ id: UUID, _ change: (inout RegistryEntry) -> Void) {
        _ = try? withLock {
            var list = readAll()
            if let i = list.firstIndex(where: { $0.profileID == id }) {
                change(&list[i])
                writeAll(list)
            }
        }
    }

    static func remove(_ id: UUID) {
        _ = try? withLock { writeAll(readAll().filter { $0.profileID != id }) }
    }

    // MARK: - внутреннее

    private struct LossyRegistryElement: Decodable {
        let entry: RegistryEntry?
        init(from decoder: Decoder) throws {
            self.entry = try? RegistryEntry(from: decoder)
        }
    }

    private static func readAll() -> [RegistryEntry] {
        guard let data = try? Data(contentsOf: Paths.registryFile) else { return [] }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return (try? dec.decode([LossyRegistryElement].self, from: data).compactMap(\.entry)) ?? []
    }

    private static func writeAll(_ list: [RegistryEntry]) {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        if let data = try? enc.encode(list) { try? Paths.writePrivate(data, to: Paths.registryFile) }
    }

    private static func withLock<T>(_ body: () -> T) throws -> T {
        try Paths.ensureDirectories()
        let fd = open(Paths.registryLock.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteNoPermission) }
        defer { close(fd) }
        flock(fd, LOCK_EX)
        defer { flock(fd, LOCK_UN) }
        return body()
    }

    // MARK: - уборка «сирот»

    @discardableResult
    static func cleanupOrphans() -> [String] {
        var cleaned: [String] = []
        for e in all() where !isSupervisorAlive(e) {
            forceCleanup(e)
            cleaned.append(e.profileName)
        }
        return cleaned
    }

    static func isSupervisorAlive(_ e: RegistryEntry) -> Bool {
        guard ProcInfo.isAlive(e.supervisorPID) else { return false }
        if e.supervisorPID == getpid() { return true }
        guard let path = ProcInfo.executablePath(e.supervisorPID) else { return false }
        return path.hasSuffix("/Persona")
    }

    static func killProcessGroupIfLeader(_ pid: pid_t, signal: Int32) {
        guard pid > 0 else { return }
        let pgid = getpgid(pid)
        if pgid == pid && pgid != getpgrp() {
            kill(-pgid, signal)
        }
    }

    /// Жёсткая остановка по записи реестра (supervisor мёртв / завис). PID проверяются по пути.
    static func forceCleanup(_ e: RegistryEntry) {
        var targets: [pid_t] = []
        if e.singboxPID > 0, let p = ProcInfo.executablePath(e.singboxPID),
           p.hasSuffix("/persona-proxy") || p.hasSuffix("/sing-box") {
            targets.append(e.singboxPID)
        }
        var verifiedAppPID: pid_t?
        if let a = e.appPID, a > 0, let p = ProcInfo.executablePath(a), p == e.appExecutable {
            targets.append(a)
            verifiedAppPID = a
        }
        targets += ProcInfo.pidsUsingDataDir(e.userDataDir)
        var verifiedPGID: pid_t?
        if let pgid = e.processGroupID, pgid > 0, pgid != getpgrp() {
            let leaderMatch = ProcInfo.executablePath(pgid) == e.appExecutable
            let memberMatch = ProcInfo.pidsInProcessGroup(pgid).contains { pid in
                if ProcInfo.executablePath(pid) == e.appExecutable { return true }
                if let args = ProcInfo.arguments(pid), args.contains("--user-data-dir=\(e.userDataDir)") { return true }
                return false
            }
            if verifiedAppPID != nil || leaderMatch || memberMatch {
                verifiedPGID = pgid
            }
        }
        let unique = Array(Set(targets))
        for p in unique { kill(p, SIGTERM) }
        if let a = verifiedAppPID { killProcessGroupIfLeader(a, signal: SIGTERM) }
        if let pgid = verifiedPGID { kill(-pgid, SIGTERM) }
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline, unique.contains(where: { ProcInfo.isAlive($0) }) { usleep(100_000) }
        for p in unique where ProcInfo.isAlive(p) { kill(p, SIGKILL) }
        if let a = verifiedAppPID { killProcessGroupIfLeader(a, signal: SIGKILL) }
        if let pgid = verifiedPGID { kill(-pgid, SIGKILL) }
        try? FileManager.default.removeItem(atPath: e.configPath)
        try? FileManager.default.removeItem(at: Paths.stopRequest(e.profileID))
        remove(e.profileID)
    }
}
