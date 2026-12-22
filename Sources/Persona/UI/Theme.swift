import AppKit
import SwiftUI

struct CRMPalette: Equatable, Sendable {
    let isDark: Bool
    let bg: Color
    let sidebarBg: Color
    let card: Color
    let inputBg: Color
    let hoverBg: Color
    let selectedBg: Color
    let stroke: Color
    let inputStroke: Color
    let hoverStroke: Color
    let focusStroke: Color
    let fg: Color
    let muted: Color
    let primaryBg: Color
    let primaryHover: Color
    let primaryFg: Color
    let ok: Color
    let okText: Color
    let okBg: Color
    let warn: Color
    let warnText: Color
    let warnBg: Color
    let danger: Color
    let dangerText: Color
    let dangerBg: Color
    let dangerBorder: Color
    let badgeBg: Color
    let segmentedTrack: Color
    let segmentedThumb: Color
    let idle: Color

    static let dark = CRMPalette(
        isDark: true,
        bg: Color(hex: 0x0B0B0D),
        sidebarBg: Color(hex: 0x141417),
        card: Color(hex: 0x16161A),
        inputBg: Color(hex: 0x1C1C21),
        hoverBg: Color(hex: 0x202026),
        selectedBg: Color(hex: 0x222228),
        stroke: Color(hex: 0x26262C),
        inputStroke: Color(hex: 0x2E2E36),
        hoverStroke: Color(hex: 0x3A3A44),
        focusStroke: Color(hex: 0x6B6B78),
        fg: Color(hex: 0xF4F4F6),
        muted: Color(hex: 0x8E8E98),
        primaryBg: Color(hex: 0xFFFFFF),
        primaryHover: Color(hex: 0xE8E8EC),
        primaryFg: Color(hex: 0x111114),
        ok: Color(hex: 0x22C55E),
        okText: Color(hex: 0x22C55E),
        okBg: Color(hex: 0x102418),
        warn: Color(hex: 0xF59E0B),
        warnText: Color(hex: 0xEAB308),
        warnBg: Color(hex: 0x261E0E),
        danger: Color(hex: 0xEF4444),
        dangerText: Color(hex: 0xEF4444),
        dangerBg: Color(hex: 0x2B1416),
        dangerBorder: Color(hex: 0x5C2226),
        badgeBg: Color(hex: 0x1E1E24),
        segmentedTrack: Color(hex: 0x111114),
        segmentedThumb: Color(hex: 0x23232A),
        idle: Color(hex: 0x55555F)
    )

    static let light = CRMPalette(
        isDark: false,
        bg: Color(hex: 0xF3F4F8),
        sidebarBg: Color(hex: 0xFFFFFF),
        card: Color(hex: 0xFFFFFF),
        inputBg: Color(hex: 0xF4F5F7),
        hoverBg: Color(hex: 0xECEEF2),
        selectedBg: Color(hex: 0xF1F2F6),
        stroke: Color(hex: 0xE5E7EB),
        inputStroke: Color(hex: 0xD8DCE3),
        hoverStroke: Color(hex: 0xC4C9D2),
        focusStroke: Color(hex: 0x8B93A1),
        fg: Color(hex: 0x111318),
        muted: Color(hex: 0x5B6472),
        primaryBg: Color(hex: 0x141416),
        primaryHover: Color(hex: 0x27272B),
        primaryFg: Color(hex: 0xFFFFFF),
        ok: Color(hex: 0x16A34A),
        okText: Color(hex: 0x15803D),
        okBg: Color(hex: 0xECFDF3),
        warn: Color(hex: 0xD97706),
        warnText: Color(hex: 0xB45309),
        warnBg: Color(hex: 0xFFFBEB),
        danger: Color(hex: 0xDC2626),
        dangerText: Color(hex: 0xB91C1C),
        dangerBg: Color(hex: 0xFEF2F2),
        dangerBorder: Color(hex: 0xFECACA),
        badgeBg: Color(hex: 0xF1F2F6),
        segmentedTrack: Color(hex: 0xECEEF2),
        segmentedThumb: Color(hex: 0xFFFFFF),
        idle: Color(hex: 0x9CA3AF)
    )
}

extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

@MainActor
enum ThemeManager {
    private static let defaultsKey = "personaThemeMode"

    static func loadMode() -> AppThemeMode {
        if let raw = UserDefaults.standard.string(forKey: defaultsKey), let m = AppThemeMode(rawValue: raw) {
            return m
        }
        return .system
    }

    static func saveMode(_ mode: AppThemeMode) {
        UserDefaults.standard.set(mode.rawValue, forKey: defaultsKey)
    }

    static func resolvedIsDark(mode: AppThemeMode, systemColorScheme: ColorScheme) -> Bool {
        switch mode {
        case .dark: return true
        case .light: return false
        case .system: return systemColorScheme == .dark
        }
    }

    static func applyAppAppearance(_ mode: AppThemeMode) {
        switch mode {
        case .system:
            NSApp.appearance = nil
        case .dark:
            NSApp.appearance = NSAppearance(named: .darkAqua)
        case .light:
            NSApp.appearance = NSAppearance(named: .aqua)
        }
    }
}

// MARK: - Переиспользуемые CRM-компоненты

struct CRMSectionLabel: View {
    let text: String
    let palette: CRMPalette
    init(_ text: String, palette: CRMPalette) { self.text = text; self.palette = palette }
    var body: some View {
        Text(text.uppercased())
            .font(.system(size: 10.5, weight: .semibold))
            .tracking(0.8)
            .foregroundStyle(palette.muted)
    }
}

struct CRMFieldLabel: View {
    let text: String
    let palette: CRMPalette
    init(_ text: String, palette: CRMPalette) { self.text = text; self.palette = palette }
    var body: some View {
        Text(text)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(palette.muted)
    }
}

struct CRMCard<Content: View>: View {
    let palette: CRMPalette
    var padding: CGFloat = 18
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(padding)
        .background(
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .fill(palette.card)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .strokeBorder(palette.stroke, lineWidth: 1)
        )
    }
}

struct CRMPill<Content: View>: View {
    let palette: CRMPalette
    var horizontalPadding: CGFloat = 10
    var verticalPadding: CGFloat = 4
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(.horizontal, horizontalPadding)
            .padding(.vertical, verticalPadding)
            .background(Capsule().fill(palette.badgeBg))
            .overlay(Capsule().strokeBorder(palette.stroke, lineWidth: 1))
    }
}

struct CRMChip: View {
    let text: String
    let palette: CRMPalette
    var systemImage: String? = nil
    var mono: Bool = false

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(palette.muted)
            }
            Text(text)
                .font(.system(size: 11.5, design: mono ? .monospaced : .default))
                .foregroundStyle(palette.fg)
                .lineLimit(1)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Capsule().fill(palette.badgeBg))
        .overlay(Capsule().strokeBorder(palette.stroke, lineWidth: 1))
    }
}

struct CRMInputBox<Content: View>: View {
    let palette: CRMPalette
    var minHeight: CGFloat = 34
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .frame(minHeight: minHeight)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(palette.inputBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(palette.inputStroke, lineWidth: 1)
            )
    }
}

struct CRMPrimaryButtonStyle: ButtonStyle {
    let palette: CRMPalette
    var danger: Bool = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        let bg = danger ? palette.danger : palette.primaryBg
        let fg = danger ? Color.white : palette.primaryFg
        return configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(fg)
            .padding(.horizontal, 15)
            .frame(minHeight: 34)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(bg.opacity(configuration.isPressed ? 0.84 : (enabled ? 1.0 : 0.45)))
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
    }
}

struct CRMSecondaryButtonStyle: ButtonStyle {
    let palette: CRMPalette
    var small: Bool = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: small ? 12 : 13, weight: .medium))
            .foregroundStyle(enabled ? palette.fg : palette.muted)
            .padding(.horizontal, small ? 11 : 14)
            .frame(minHeight: small ? 28 : 34)
            .background(
                RoundedRectangle(cornerRadius: small ? 8 : 9, style: .continuous)
                    .fill(configuration.isPressed ? palette.hoverBg : palette.inputBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: small ? 8 : 9, style: .continuous)
                    .strokeBorder(palette.inputStroke, lineWidth: 1)
            )
            .opacity(enabled ? 1.0 : 0.5)
            .contentShape(RoundedRectangle(cornerRadius: small ? 8 : 9, style: .continuous))
    }
}

struct CRMGhostButtonStyle: ButtonStyle {
    let palette: CRMPalette
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12.5, weight: .medium))
            .foregroundStyle(enabled ? palette.fg : palette.muted)
            .padding(.horizontal, 10)
            .frame(minHeight: 30)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(configuration.isPressed ? palette.hoverBg : Color.clear)
            )
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}

struct CRMIconSquareButtonStyle: ButtonStyle {
    let palette: CRMPalette
    var size: CGFloat = 34

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .foregroundStyle(palette.fg)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(configuration.isPressed ? palette.hoverBg : palette.inputBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(palette.inputStroke, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
    }
}

struct CRMCollapsibleSection<Content: View>: View {
    let title: String
    let palette: CRMPalette
    @LocalState private var expanded: Bool
    @ViewBuilder let content: () -> Content

    init(_ title: String, palette: CRMPalette, initiallyExpanded: Bool = false, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.palette = palette
        self._expanded = LocalState(initialValue: initiallyExpanded)
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(Motion.accordion) { expanded.toggle() }
            } label: {
                HStack {
                    Text(title)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.fg)
                    Spacer()
                    Image(systemName: "chevron.down")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(palette.muted)
                        .rotationEffect(.degrees(expanded ? 180 : 0))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if expanded {
                VStack(alignment: .leading, spacing: 10) {
                    Divider().overlay(palette.stroke)
                    content()
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
                .motionTransition(.reveal)
            }
        }
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(palette.bg.opacity(palette.isDark ? 0.5 : 0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(palette.stroke, lineWidth: 1)
        )
    }
}

struct CRMModeSlider: View {
    @Binding var selection: IsolationPreset
    let palette: CRMPalette
    var showSubtitles: Bool = true
    var onSelect: ((IsolationPreset) -> Void)? = nil

    private let items: [(preset: IsolationPreset, title: String, sub: String)] = [
        (.minimal, "Минимальный", "Без pf и прав админа"),
        (.maximum, "Максимальный", "Полная защита + pf"),
        (.custom, "Кастомный", "Все настройки вручную"),
    ]

    private var selectedIndex: Int {
        items.firstIndex(where: { $0.preset == selection }) ?? 0
    }

    var body: some View {
        GeometryReader { geo in
            let innerW = max(1, geo.size.width)
            let segW = innerW / CGFloat(items.count)
            ZStack(alignment: .leading) {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(palette.segmentedThumb)
                    .overlay(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .strokeBorder(palette.stroke, lineWidth: 1)
                    )
                    .frame(width: segW, height: geo.size.height)
                    .offset(x: CGFloat(selectedIndex) * segW)
                    .animation(Motion.tab, value: selection)

                HStack(spacing: 0) {
                    ForEach(items, id: \.preset) { item in
                        let active = item.preset == selection
                        Button {
                            withAnimation(Motion.tab) {
                                selection = item.preset
                            }
                            onSelect?(item.preset)
                        } label: {
                            VStack(spacing: showSubtitles ? 2 : 0) {
                                Text(item.title)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(active ? palette.fg : palette.muted)
                                if showSubtitles {
                                    Text(item.sub)
                                        .font(.system(size: 11))
                                        .foregroundStyle(palette.muted)
                                        .lineLimit(1)
                                }
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .frame(height: showSubtitles ? 50 : 36)
        .padding(4)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(palette.segmentedTrack)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(palette.stroke, lineWidth: 1)
        )
    }
}

/// Прозрачная шапка macOS с кастомным фоном окна и запросом сохранения при закрытии.
struct WindowChromeAccessor: NSViewRepresentable {
    let palette: CRMPalette

    @MainActor
    final class CloseDelegateProxy: NSObject, NSWindowDelegate {
        nonisolated(unsafe) weak var wrapped: (any NSWindowDelegate)?

        override func responds(to aSelector: Selector!) -> Bool {
            if aSelector == #selector(NSWindowDelegate.windowShouldClose(_:)) { return true }
            return super.responds(to: aSelector) || (wrapped?.responds(to: aSelector) ?? false)
        }

        override func forwardingTarget(for aSelector: Selector!) -> Any? {
            wrapped
        }

        func windowShouldClose(_ sender: NSWindow) -> Bool {
            var proceed = false
            ProfilesWindow.confirmUnsavedIfNeeded { proceed = true }
            guard proceed else { return false }
            return wrapped?.windowShouldClose?(sender) ?? true
        }
    }

    @MainActor
    final class Coordinator {
        var configuredWindowID: ObjectIdentifier?
        var lastIsDark: Bool?
        let closeProxy = CloseDelegateProxy()
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView {
        let v = NSView(frame: .zero)
        let coord = context.coordinator
        DispatchQueue.main.async {
            if let win = v.window {
                configure(win, coordinator: coord)
            }
        }
        return v
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        let coord = context.coordinator
        DispatchQueue.main.async {
            if let win = nsView.window {
                configure(win, coordinator: coord)
            }
        }
    }

    @MainActor
    private func configure(_ win: NSWindow, coordinator: Coordinator) {
        let wid = ObjectIdentifier(win)
        if coordinator.configuredWindowID != wid {
            coordinator.configuredWindowID = wid
            win.titleVisibility = .hidden
            win.titlebarAppearsTransparent = true
            win.styleMask.insert(.fullSizeContentView)
            win.isMovableByWindowBackground = true
            if !(win.delegate is CloseDelegateProxy) {
                coordinator.closeProxy.wrapped = win.delegate
                win.delegate = coordinator.closeProxy
            }
        }
        if coordinator.lastIsDark != palette.isDark {
            coordinator.lastIsDark = palette.isDark
            win.backgroundColor = NSColor(palette.bg)
        }
    }
}
