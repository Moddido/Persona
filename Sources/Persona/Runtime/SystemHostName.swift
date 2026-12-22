import Darwin
import Foundation

/// Управление системным именем Mac (ComputerName, LocalHostName, HostName) через `scutil`.
/// Нужен, если хочется скрыть личное имя пользователя из `os.hostname()` в Node/Claude.
enum SystemHostName {
    struct Snapshot: Codable, Equatable, Sendable {
        var computerName: String
        var localHostName: String
        var hostName: String?
    }

    static let neutral = Snapshot(computerName: "MacBook Pro", localHostName: "MacBook-Pro", hostName: "MacBook-Pro.local")
    private static let savedKey = "originalMacHostNameSnapshot"

    /// Текущее имя хоста, которое возвращает `os.hostname()` (POSIX `gethostname`).
    static func currentOsHostname() -> String {
        var buf = [CChar](repeating: 0, count: 256)
        if gethostname(&buf, buf.count) == 0 {
            let len = buf.firstIndex(of: 0) ?? buf.count
            let bytes = buf[..<len].map { UInt8(bitPattern: $0) }
            let s = String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            if !s.isEmpty { return s }
        }
        return ProcessInfo.processInfo.hostName
    }

    /// Проверяет, выглядит ли имя нейтральным (не содержит личного имени).
    static func isNeutral(_ osHost: String) -> Bool {
        var s = osHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.lowercased().hasSuffix(".local") { s = String(s.dropLast(6)) }
        let pattern = "^(macbook|macbook-pro|macbook-air|imac|mac-mini|mac-studio|mac-pro|mac)(-[0-9a-f]{1,6})?$"
        return s.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil
    }

    static func currentSnapshot() -> Snapshot {
        func read(_ key: String) -> String? {
            let r = ProcessRunner.runSync(URL(fileURLWithPath: "/usr/sbin/scutil"), ["--get", key])
            guard r.status == 0 else { return nil }
            let trimmed = r.output.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
        let comp = read("ComputerName") ?? "MacBook Pro"
        let local = read("LocalHostName") ?? "MacBook-Pro"
        let host = read("HostName")
        return Snapshot(computerName: comp, localHostName: local, hostName: host)
    }

    static var savedOriginal: Snapshot? {
        get {
            guard let data = UserDefaults.standard.data(forKey: savedKey) else { return nil }
            return try? JSONDecoder().decode(Snapshot.self, from: data)
        }
        set {
            if let newValue, let data = try? JSONEncoder().encode(newValue) {
                UserDefaults.standard.set(data, forKey: savedKey)
            } else {
                UserDefaults.standard.removeObject(forKey: savedKey)
            }
        }
    }

    static func applyNeutral() async throws {
        let snap = await Task.detached { currentSnapshot() }.value
        try await runScutil(neutral, prompt: "Persona: задать нейтральное имя Mac")
        if savedOriginal == nil {
            savedOriginal = snap
        }
    }

    static func restoreOriginal() async throws {
        guard let orig = savedOriginal else {
            throw PersonaError("Исходное имя Mac не сохранено")
        }
        try await runScutil(orig, prompt: "Persona: вернуть исходное имя Mac")
        savedOriginal = nil
    }

    private static func runScutil(_ snap: Snapshot, prompt: String) async throws {
        func clean(_ s: String) -> String {
            s.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
        }
        func shQuote(_ s: String) -> String {
            "'" + clean(s).replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        func appleQuote(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        let script = [
            "/usr/sbin/scutil --set ComputerName \(shQuote(snap.computerName))",
            "/usr/sbin/scutil --set LocalHostName \(shQuote(snap.localHostName))",
            "/usr/sbin/scutil --set HostName \(shQuote(snap.hostName ?? ""))",
        ].joined(separator: "; ")
        let apple = "do shell script \(appleQuote(script)) with administrator privileges with prompt \(appleQuote(prompt))"
        let result = await Task.detached { ProcessRunner.runSync(URL(fileURLWithPath: "/usr/bin/osascript"), ["-e", apple]) }.value
        guard result.status == 0 else {
            if result.output.contains("-128") {
                throw PersonaError("Отменено: без пароля администратора имя Mac не изменить")
            }
            throw PersonaError("Не удалось изменить имя Mac: \(result.output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
    }
}
