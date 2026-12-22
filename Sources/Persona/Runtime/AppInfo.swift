import Foundation

/// Сведения о целевом .app (Electron/Chromium).
struct AppInfo: Sendable, Equatable {
    var bundleURL: URL
    var displayName: String
    var bundleID: String
    var version: String
    var buildVersion: String = ""
    var executable: URL

    var hasElectronFramework: Bool {
        let fm = FileManager.default
        let fw = bundleURL.appendingPathComponent("Contents/Frameworks")
        if fm.fileExists(atPath: fw.appendingPathComponent("Electron Framework.framework").path) { return true }
        if fm.fileExists(atPath: fw.appendingPathComponent("Codex Framework.framework").path) { return true }
        let items = (try? fm.contentsOfDirectory(atPath: fw.path)) ?? []
        return items.contains { $0.localizedCaseInsensitiveContains("Electron") && $0.hasSuffix(".framework") }
    }

    var hasAsar: Bool {
        let fm = FileManager.default
        let res = bundleURL.appendingPathComponent("Contents/Resources")
        return fm.fileExists(atPath: res.appendingPathComponent("app.asar").path)
            || fm.fileExists(atPath: res.appendingPathComponent("app").path)
    }

    struct LoadError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static func load(path: String) throws -> AppInfo {
        let bundle = URL(fileURLWithPath: path, isDirectory: true)
        let plistURL = bundle.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: plistURL),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { throw LoadError(message: "Не найден Info.plist приложения: \(path)") }
        guard let exeName = plist["CFBundleExecutable"] as? String else {
            throw LoadError(message: "В Info.plist нет CFBundleExecutable")
        }
        let exe = bundle.appendingPathComponent("Contents/MacOS/\(exeName)")
        guard FileManager.default.isExecutableFile(atPath: exe.path) else {
            throw LoadError(message: "Исполняемый файл не найден: \(exe.path)")
        }
        let bundleBaseName = bundle.deletingPathExtension().lastPathComponent
        let plistName = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? exeName
        let name = bundleBaseName.isEmpty ? plistName : bundleBaseName
        let version = (plist["CFBundleShortVersionString"] as? String) ?? "0"
        let buildVersion = (plist["CFBundleVersion"] as? String) ?? ""
        let bid = (plist["CFBundleIdentifier"] as? String) ?? ""
        return AppInfo(bundleURL: bundle, displayName: name, bundleID: bid, version: version, buildVersion: buildVersion, executable: exe)
    }
}

struct DiscoveredApp: Identifiable, Equatable, Sendable {
    let id: String
    let label: String
    let path: String?
    let installed: Bool
    let isNativeUnsupported: Bool
}

enum AppCatalog {
    struct KnownSpec {
        let id: String
        let label: String
        let bundleNames: [String]
    }

    static let knownApps: [KnownSpec] = [
        KnownSpec(id: "claude", label: "Claude", bundleNames: ["Claude.app"]),
        KnownSpec(id: "codex", label: "Codex", bundleNames: ["Codex.app"]),
        KnownSpec(id: "chatgpt", label: "ChatGPT", bundleNames: ["ChatGPT.app"]),
        KnownSpec(id: "antigravity", label: "Antigravity", bundleNames: ["Antigravity.app"]),
    ]

    static func discoverInstalled() -> [DiscoveredApp] {
        let fm = FileManager.default
        let roots = [
            "/Applications",
            Paths.home.appendingPathComponent("Applications").path,
        ]
        return knownApps.map { spec in
            var foundPath: String?
            outer: for root in roots {
                for bName in spec.bundleNames {
                    let cand = (root as NSString).appendingPathComponent(bName)
                    if fm.fileExists(atPath: cand), (try? AppInfo.load(path: cand)) != nil {
                        foundPath = cand
                        break outer
                    }
                }
            }
            var nativeUnsupported = false
            if let p = foundPath, let info = try? AppInfo.load(path: p) {
                nativeUnsupported = LaunchSpec.engine(of: info) == .nativeUnsupported
            }
            return DiscoveredApp(
                id: spec.id,
                label: spec.label,
                path: foundPath,
                installed: foundPath != nil,
                isNativeUnsupported: nativeUnsupported
            )
        }
    }

    static func displayLabel(forAppPath path: String) -> String {
        if let info = try? AppInfo.load(path: path) {
            return info.displayName
        }
        return URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
    }
}

/// Версии Electron/Chromium приложения (нужны только для генератора User-Agent).
struct EngineVersions: Sendable, Equatable {
    var electron: String?
    var chrome: String?
}

actor EngineVersionDetector {
    static let shared = EngineVersionDetector()
    private var cache: [String: EngineVersions] = [:]

    func versions(for app: AppInfo) -> EngineVersions {
        let key = app.bundleURL.path
        if let c = cache[key] { return c }
        if LaunchSpec.engine(of: app) == .chromeBrowser {
            let v = EngineVersions(electron: nil, chrome: app.version)
            cache[key] = v
            return v
        }
        let frameworksDir = app.bundleURL.appendingPathComponent("Contents/Frameworks")
        let fwCandidates = [
            ("Electron Framework.framework", "Electron Framework"),
            ("Codex Framework.framework", "Codex Framework"),
        ]
        var electron: String?
        var chrome: String?
        for (fwName, binName) in fwCandidates {
            let fw = frameworksDir.appendingPathComponent(fwName)
            guard FileManager.default.fileExists(atPath: fw.path) else { continue }
            if let data = try? Data(contentsOf: fw.appendingPathComponent("Resources/Info.plist")),
               let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
                electron = (plist["CFBundleVersion"] as? String) ?? (plist["CFBundleShortVersionString"] as? String)
            }
            chrome = Self.scanChromeVersion(at: fw.appendingPathComponent(binName))
            break
        }
        let v = EngineVersions(electron: electron, chrome: chrome)
        cache[key] = v
        return v
    }

    /// Ищет в бинарнике самую частую строку `Chrome/<a.b.c.d>`.
    private static func scanChromeVersion(at url: URL) -> String? {
        guard let data = try? Data(contentsOf: url, options: .alwaysMapped) else { return nil }
        let needle = Array("Chrome/".utf8)
        var counts: [String: Int] = [:]
        data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            let total = raw.count
            while offset < total {
                guard let hit = memmem(base + offset, total - offset, needle, needle.count) else { break }
                let start = base.distance(to: UnsafeRawPointer(hit)) + needle.count
                var end = start
                while end < total, end - start < 24 {
                    let b = raw[end]
                    if (b >= 0x30 && b <= 0x39) || b == 0x2E { end += 1 } else { break }
                }
                if end > start {
                    let s = String(decoding: raw[start..<end], as: UTF8.self)
                    let comps = s.split(separator: ".")
                    if comps.count == 4, let major = Int(comps[0]), major >= 90 { counts[s, default: 0] += 1 }
                }
                offset = max(start, offset + 1)
            }
        }
        return counts.max { $0.value < $1.value }?.key
    }
}
