import AppKit
import ImageIO
import UniformTypeIdentifiers

/// Ярлык профиля: маленькое приложение «<название профиля>.app» в ~/Applications.
/// Название ярлыка = название профиля; при переименовании профиля ярлык переименовывается сам.
/// Само ничего не запускает — открывает persona://launch/<id>, и Persona запускает профиль
/// так же, как кнопка «Запустить» (прокси, защита, регион). Если профиль уже работает —
/// окно приложения просто выводится вперёд.
enum Shortcut {
    static let scheme = "persona"
    private static let profileKey = "PersonaProfileID"
    private static let flagKey = "PersonaFlag"
    static var folder: URL { Paths.home.appendingPathComponent("Applications", isDirectory: true) }

    static func url(for id: UUID) -> URL { URL(string: "\(scheme)://launch/\(id.uuidString)")! }

    /// ID профиля из ссылки persona://launch/<id>.
    static func profileID(from url: URL) -> UUID? {
        guard url.scheme == scheme, url.host == "launch" else { return nil }
        return UUID(uuidString: url.lastPathComponent)
    }

    /// Создаёт (или пересоздаёт) ярлык и возвращает его путь.
    @MainActor
    static func create(for profile: Profile) throws -> URL {
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        remove(for: profile.id)

        let source = try? AppInfo.load(path: profile.appPath)
        let appName = source?.displayName ?? "Приложение"
        let clean = { (s: String) in s.replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: ":", with: "-") }
        let name = clean(profile.name).trimmingCharacters(in: .whitespaces)
        var bundle = folder.appendingPathComponent("\(name.isEmpty ? appName : name).app", isDirectory: true)
        if fm.fileExists(atPath: bundle.path) {   // там чужое приложение с таким же именем — не трогаем
            bundle = folder.appendingPathComponent("\(name) (Persona).app", isDirectory: true)
            try? fm.removeItem(at: bundle)
        }
        let contents = bundle.appendingPathComponent("Contents", isDirectory: true)
        let macos = contents.appendingPathComponent("MacOS", isDirectory: true)
        let res = contents.appendingPathComponent("Resources", isDirectory: true)
        try fm.createDirectory(at: macos, withIntermediateDirectories: true)
        try fm.createDirectory(at: res, withIntermediateDirectories: true)

        let script = macos.appendingPathComponent("launch")
        try "#!/bin/sh\nexec /usr/bin/open \"\(url(for: profile.id).absoluteString)\"\n"
            .write(to: script, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)

        let iconOK = writeIcon(source: source?.bundleURL, flag: profile.flag, to: res.appendingPathComponent("AppIcon.icns"))
        let plist: [String: Any] = [
            "CFBundleExecutable": "launch",
            "CFBundleIdentifier": "local.persona.shortcut.\(profile.id.uuidString.prefix(8).lowercased())",
            "CFBundleName": profile.name,
            "CFBundleDisplayName": profile.name,
            flagKey: profile.flag ?? "",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
            "LSMinimumSystemVersion": "14.0",
            "LSUIElement": true,          // не прыгает в Dock: окно откроет сам Claude
            profileKey: profile.id.uuidString,
        ].merging(iconOK ? ["CFBundleIconFile": "AppIcon"] : [:]) { a, _ in a }
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try data.write(to: contents.appendingPathComponent("Info.plist"))
        LSRegisterURL(bundle as CFURL, true)
        return bundle
    }

    /// Ярлыки этого профиля в ~/Applications (по ключу PersonaProfileID).
    static func existing(for id: UUID) -> [URL] {
        guard let items = try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) else { return [] }
        return items.filter { $0.pathExtension == "app" }.filter {
            let info = $0.appendingPathComponent("Contents/Info.plist")
            guard let d = NSDictionary(contentsOf: info) else { return false }
            return d[profileKey] as? String == id.uuidString
        }
    }

    /// После сохранения профиля: если ярлык есть, а название или флаг изменились — пересоздать.
    @MainActor
    static func refreshIfNeeded(_ profile: Profile) {
        guard let cur = existing(for: profile.id).first,
              let d = NSDictionary(contentsOf: cur.appendingPathComponent("Contents/Info.plist")) else { return }
        let sameName = d["CFBundleName"] as? String == profile.name
        let sameFlag = d[flagKey] as? String == (profile.flag ?? "")
        if !(sameName && sameFlag) { _ = try? create(for: profile) }
    }

    static func remove(for id: UUID) {
        for u in existing(for: id) { try? FileManager.default.removeItem(at: u) }
    }

    /// Иконка исходного приложения + флаг страны профиля в правом нижнем углу.
    private static func writeIcon(source: URL?, flag: String?, to dest: URL) -> Bool {
        let base = source.map { NSWorkspace.shared.icon(forFile: $0.path) } ?? NSImage(named: NSImage.applicationIconName)!
        guard let out = CGImageDestinationCreateWithURL(dest as CFURL, UTType.icns.identifier as CFString, 6, nil) else { return false }
        for px in [16, 32, 64, 128, 256, 512, 1024] where px != 64 {
            guard let img = render(base: base, flag: flag, px: px) else { return false }
            CGImageDestinationAddImage(out, img, nil)
        }
        return CGImageDestinationFinalize(out)
    }

    private static func render(base: NSImage, flag: String?, px: Int) -> CGImage? {
        let s = CGFloat(px)
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                         bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        rep.size = NSSize(width: s, height: s)
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        base.draw(in: NSRect(x: 0, y: 0, width: s, height: s))
        if let flag, px >= 32 {
            let d = s * 0.40, r = NSRect(x: s - d - s * 0.04, y: s * 0.04, width: d, height: d)
            let shadow = NSShadow(); shadow.shadowBlurRadius = s * 0.02; shadow.shadowOffset = NSSize(width: 0, height: -s * 0.006)
            shadow.shadowColor = NSColor.black.withAlphaComponent(0.35); shadow.set()
            NSColor.white.setFill(); NSBezierPath(ovalIn: r).fill()
            NSShadow().set()
            let str = NSAttributedString(string: flag, attributes: [.font: NSFont.systemFont(ofSize: d * 0.62)])
            let sz = str.size()
            str.draw(at: NSPoint(x: r.midX - sz.width / 2, y: r.midY - sz.height / 2))
        }
        NSGraphicsContext.restoreGraphicsState()
        return rep.cgImage
    }
}
