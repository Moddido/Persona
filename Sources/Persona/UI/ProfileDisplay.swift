import AppKit
import SwiftUI

/// Общие кусочки отображения профиля: иконка приложения, флаг, подпись, индикатор статуса.
enum Flag {
    static func emoji(_ code: String?) -> String? {
        guard let c = code?.trimmingCharacters(in: .whitespaces).uppercased(),
              c.count == 2, c.allSatisfy({ $0.isASCII && $0.isLetter }) else { return nil }
        var s = ""
        for u in c.unicodeScalars {
            guard let f = UnicodeScalar(0x1F1E6 + u.value - 65) else { return nil }
            s.unicodeScalars.append(f)
        }
        return s
    }
}

@MainActor
enum AppIconCache {
    private static var cache: [String: NSImage] = [:]

    static func icon(forAppPath path: String) -> NSImage {
        if let hit = cache[path] { return hit }
        let img = NSWorkspace.shared.icon(forFile: path)
        cache[path] = img
        return img
    }
}

extension Profile {
    var detectedCountry: String? {
        guard let first = detectedPlace?.split(separator: ",").first else { return nil }
        let code = first.trimmingCharacters(in: .whitespaces).uppercased()
        guard code.count == 2, code.allSatisfy({ $0.isASCII && $0.isLetter }) else { return nil }
        return code
    }

    var detectedCity: String? {
        guard let p = detectedPlace else { return nil }
        let rest = p.split(separator: ",").dropFirst().joined(separator: ",").trimmingCharacters(in: .whitespaces)
        return rest.isEmpty ? nil : rest
    }

    var proxyEndpoint: String? {
        let h = proxy.host.trimmingCharacters(in: .whitespaces)
        return h.isEmpty ? nil : "\(h):\(proxy.port)"
    }

    @MainActor var flag: String? {
        Flag.emoji(AppModel.shared.ipResults[id]?.info?.country) ?? Flag.emoji(detectedCountry)
    }

    @MainActor var subtitle: String {
        let appLabel = AppCatalog.displayLabel(forAppPath: appPath)
        if let record = AppModel.shared.proxyChecks[id], case .failure = record.state,
           record.configKey == ProxyCheckRecord.key(proxy) {
            return "\(appLabel) · Прокси не работает"
        }
        let info = AppModel.shared.ipResults[id]?.info
        // Регион подмены (страна по-русски, как в карточке прокси); без проверки — адрес прокси.
        if let region = RegionText.place(country: info?.country ?? detectedCountry, city: info?.city ?? detectedCity) {
            return "\(appLabel) · \(region)"
        }
        if let endpoint = proxyEndpoint {
            return "\(appLabel) · \(endpoint)"
        }
        return "\(appLabel) · Прокси не задан"
    }
}

struct FlagBadge: View {
    let flag: String?
    var size: CGFloat = 28

    var body: some View {
        ZStack {
            Circle().fill(.quaternary)
            if let flag {
                Text(flag).font(.system(size: size * 0.58))
            } else {
                Image(systemName: "globe").font(.system(size: size * 0.5)).foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
    }
}

extension ProfileState {
    var isBusy: Bool {
        switch self { case .starting, .stopping: return true; default: return false }
    }

    func dotColor(palette: CRMPalette? = nil) -> Color {
        switch self {
        case .running: return palette?.ok ?? .green
        case .starting, .stopping: return palette?.warn ?? .orange
        case .failed: return palette?.danger ?? .red
        case .stopped: return palette?.idle ?? .gray.opacity(0.5)
        }
    }

    var dotColor: Color { dotColor(palette: nil) }

    var shortTitle: String {
        switch self {
        case .running: return "Работает"
        case .starting: return "Запускается…"
        case .stopping: return "Останавливается…"
        case .failed: return "Ошибка"
        case .stopped: return "Остановлен"
        }
    }
}

struct StatusDot: View {
    let state: ProfileState
    var health: ProxyHealth? = nil
    var palette: CRMPalette? = nil
    var size: CGFloat = 8
    @Environment(\.accessibilityReduceMotion) private var reduce

    private var color: Color {
        if state == .running, let health {
            switch health {
            case .dead, .countryChanged: return palette?.danger ?? .red
            case .degraded: return palette?.warn ?? .orange
            case .checking, .ok: break
            }
        }
        return state.dotColor(palette: palette)
    }

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: size, height: size)
            .overlay {
                if state.isBusy && !reduce { PulseRing(color: color) }
            }
            .animation(Motion.iconSwap, value: state)
            .help(state.shortTitle)
            .accessibilityLabel(state.shortTitle)
    }
}

private struct PulseRing: View {
    let color: Color
    @LocalState private var on = false
    var body: some View {
        Circle()
            .stroke(color, lineWidth: 1.5)
            .scaleEffect(on ? 2.2 : 1)
            .opacity(on ? 0 : 0.8)
            .onAppear { withAnimation(Motion.pulse) { on = true } }
    }
}
