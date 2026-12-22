import Foundation
import Observation

@MainActor
@Observable
final class ProfileStore {
    private(set) var profiles: [Profile] = []
    var lastError: String?
    private var loadFailed = false

    init() { load() }

    private struct LossyElement: Decodable {
        let profile: Profile?
        init(from decoder: Decoder) throws {
            self.profile = try? Profile(from: decoder)
        }
    }

    func load() {
        do {
            try Paths.ensureDirectories()
            guard FileManager.default.fileExists(atPath: Paths.profilesFile.path) else {
                loadFailed = false
                profiles = []
                return
            }
            let data = try Data(contentsOf: Paths.profilesFile)
            let wrapped = try JSONDecoder().decode([LossyElement].self, from: data)
            let decoded = wrapped.compactMap(\.profile)
            if decoded.count < wrapped.count {
                let bak = Paths.support.appendingPathComponent("profiles.json.bak-\(Int(Date().timeIntervalSince1970))")
                try? FileManager.default.copyItem(at: Paths.profilesFile, to: bak)
                if decoded.isEmpty && !wrapped.isEmpty {
                    loadFailed = true
                    lastError = "Не удалось прочитать profiles.json (сохранение заблокировано). Резервная копия: \(bak.path)."
                    return
                }
                lastError = "Часть профилей в profiles.json пропущена из-за ошибки формата (\(wrapped.count - decoded.count)). Резервная копия: \(bak.path)."
            }
            profiles = decoded
            loadFailed = false
        } catch {
            loadFailed = true
            var note = ""
            let bak = Paths.support.appendingPathComponent("profiles.json.bak-\(Int(Date().timeIntervalSince1970))")
            if (try? FileManager.default.copyItem(at: Paths.profilesFile, to: bak)) != nil {
                note = " Резервная копия: \(bak.path)."
            }
            lastError = "Не удалось прочитать profiles.json (сохранение заблокировано): \(error.localizedDescription).\(note)"
        }
    }

    private func save() {
        guard !loadFailed else {
            lastError = lastError ?? "Сохранение заблокировано из-за ошибки чтения profiles.json"
            return
        }
        do {
            try Paths.ensureDirectories()
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            try Paths.writePrivate(try enc.encode(profiles), to: Paths.profilesFile)
        } catch {
            lastError = "Не удалось сохранить профили: \(error.localizedDescription)"
        }
    }

    func profile(id: UUID) -> Profile? { profiles.first { $0.id == id } }

    func profile(matching key: String) -> Profile? {
        if let u = UUID(uuidString: key), let p = profile(id: u) { return p }
        return profiles.first { $0.name.caseInsensitiveCompare(key) == .orderedSame }
    }

    func upsert(_ profile: Profile) {
        guard !loadFailed else {
            lastError = lastError ?? "Сохранение заблокировано из-за ошибки чтения profiles.json"
            return
        }
        if let i = profiles.firstIndex(where: { $0.id == profile.id }) { profiles[i] = profile }
        else { profiles.append(profile) }
        save()
        Shortcut.refreshIfNeeded(profile)
    }

    @discardableResult
    func duplicate(_ id: UUID) -> Profile? {
        guard !loadFailed, var copy = profile(id: id) else { return nil }
        copy.id = UUID()
        copy.name = copy.name + " (копия)"
        copy.deviceName = nil
        copy.detectedPlace = nil
        copy.ipv6Detected = nil
        upsert(copy)
        return copy
    }

    func delete(_ id: UUID, removeData: Bool) {
        guard !loadFailed else {
            lastError = lastError ?? "Удаление заблокировано из-за ошибки чтения profiles.json"
            return
        }
        profiles.removeAll { $0.id == id }
        Shortcut.remove(for: id)
        save()
        if removeData {
            try? FileManager.default.removeItem(at: Paths.dataDir(id))
            try? FileManager.default.removeItem(at: Paths.configDir(id))
            try? FileManager.default.removeItem(at: Paths.browserDir(id))
            try? FileManager.default.removeItem(at: Paths.envDir(id))
            try? FileManager.default.removeItem(at: Paths.shortEnvDir(id))
            try? FileManager.default.removeItem(at: Paths.appLog(id.uuidString))
            try? FileManager.default.removeItem(at: Paths.proxyLog(id.uuidString))
            AppCopy.removeAll(for: id)
        }
    }
}
