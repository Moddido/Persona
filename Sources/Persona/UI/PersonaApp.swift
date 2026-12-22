import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        LinkRouter.install()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        AppModel.shared.bootstrap()
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            if LinkRouter.launchedForURL {
                for w in NSApp.windows where w.canBecomeMain { w.orderOut(nil) }
            } else {
                WindowOpener.showProfiles()
            }
        }
        if let path = ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT"] {
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                guard let w = NSApp.windows.filter({ $0.isVisible }).max(by: { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height }) else { return }
                let wantSheet = ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT_NEW"] == "1"
                    || ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT_SETUP"] == "1"
                let target = (wantSheet ? w.attachedSheet : nil) ?? w
                guard let v = target.contentView?.superview ?? target.contentView,
                      let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { return }
                v.cacheDisplay(in: v.bounds, to: rep)
                try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
                if ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT_EXIT"] == "1" {
                    if let sheet = w.attachedSheet { w.endSheet(sheet) }
                    NSApp.terminate(nil)
                }
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { WindowOpener.showProfiles() }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        AppModel.shared.confirmTerminate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

struct PersonaApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    private let model = AppModel.shared

    var body: some Scene {
        Window("Persona — профили", id: "profiles") {
            ProfilesWindow()
                .frame(minWidth: 1000, minHeight: 640)
                .background(WindowOpenerCapture())
        }
        .defaultSize(width: 1120, height: 760)
        .windowStyle(.hiddenTitleBar)
        .commands { UpdateCommands() }

        MenuBarExtra {
            MenuContent()
        } label: {
            Image(systemName: model.runtime.runningCount > 0 ? "checkmark.shield.fill" : "shield.lefthalf.filled")
        }
        .menuBarExtraStyle(.window)
    }
}

/// Стандартное место macOS: меню приложения, сразу под «О программе».
private struct UpdateCommands: Commands {
    private var updates: AppUpdates { AppUpdates.shared }

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button("Проверить обновления…") { Task { await updates.checkManually() } }
                .disabled(updates.checking)
        }
    }
}

struct MenuContent: View {
    @Environment(\.openWindow) private var openWindow
    @Environment(\.colorScheme) private var systemColorScheme
    private var model: AppModel { AppModel.shared }
    private var updates: AppUpdates { AppUpdates.shared }

    private var palette: CRMPalette {
        ThemeManager.resolvedIsDark(mode: model.themeMode, systemColorScheme: systemColorScheme) ? .dark : .light
    }

    private func showWindow() {
        openWindow(id: "profiles")
        NSApp.activate(ignoringOtherApps: true)
    }

    var body: some View {
        let p = palette
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Persona")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(p.fg)
                Spacer()
                Text(model.runtime.runningCount > 0 ? "Запущено: \(model.runtime.runningCount)" : "Ничего не запущено")
                    .font(.system(size: 11.5))
                    .foregroundStyle(p.muted)
            }
            .padding(.horizontal, 14).padding(.top, 12).padding(.bottom, 8)

            Divider().overlay(p.stroke)

            if model.store.profiles.isEmpty {
                VStack(spacing: 4) {
                    Image(systemName: "person.crop.circle.badge.plus").font(.title2).foregroundStyle(p.muted)
                    Text("Нет профилей").font(.callout).foregroundStyle(p.muted)
                }
                .frame(maxWidth: .infinity).padding(.vertical, 18)
            } else {
                ScrollView {
                    VStack(spacing: 2) {
                        ForEach(model.store.profiles) { prof in MenuProfileRow(profile: prof, palette: p) }
                    }
                    .padding(6)
                }
                .frame(maxHeight: 300)
                .fixedSize(horizontal: false, vertical: true)
            }

            Divider().overlay(p.stroke)

            VStack(spacing: 0) {
                MenuItemButton(title: "Открыть Persona", systemImage: "macwindow", palette: p) { showWindow() }
                Menu {
                    ForEach(model.store.profiles) { prof in
                        Button(prof.name) {
                            ProfilesWindow.confirmUnsavedIfNeeded {
                                model.selection = prof.id
                                model.tab = .leaks
                                showWindow()
                                Task { await model.checkIP(prof) }
                            }
                        }
                    }
                } label: {
                    Label("Проверить IP", systemImage: "network")
                        .foregroundStyle(p.fg)
                }
                .menuStyle(.borderlessButton)
                .padding(.horizontal, 8).padding(.vertical, 4)
                .disabled(model.store.profiles.isEmpty)

                MenuItemButton(title: "Мастер настройки защиты…", systemImage: "checkmark.shield", palette: p) {
                    model.openSetup()
                }
                if model.firewallConfigured {
                    MenuItemButton(title: "Проверить защиту (pf)", systemImage: "checkmark.shield", palette: p) {
                        Task { await model.probeFirewall() }
                    }
                    .disabled(model.firewallBusy)
                    MenuItemButton(title: "Удалить защиту (pf)…", systemImage: "lock.open", palette: p) {
                        Task { await model.removeFirewall() }
                    }
                    .disabled(model.firewallBusy)
                } else {
                    MenuItemButton(title: "Настроить защиту (pf)…", systemImage: "lock.shield", palette: p) {
                        Task { await model.setupFirewall() }
                    }
                    .disabled(model.firewallBusy)
                }
            }
            .padding(6)

            Divider().overlay(p.stroke)

            VStack(spacing: 0) {
                MenuToggleRow(title: "Ссылки из профилей → браузер профиля", systemImage: "link", palette: p, isOn: Binding(
                    get: { model.linkRouting },
                    set: { v in Task { await model.setLinkRouting(v) } }))
                    .disabled(model.linkRoutingBusy)
                if model.linkRouting || model.linkRoutingLost {
                    LinkRoutingDetails(palette: p)
                        .padding(.horizontal, 8).padding(.vertical, 4)
                }
                MenuToggleRow(title: "Запускать при входе", systemImage: "power", palette: p, isOn: Binding(
                    get: { model.loginItemEnabled },
                    set: { model.setLoginItem($0) }))
            }
            .padding(6)

            Divider().overlay(p.stroke)

            VStack(spacing: 0) {
                if let release = updates.available {
                    MenuItemButton(title: "Доступна версия \(release.title): открыть релиз", systemImage: "arrow.down.circle.fill", palette: p) {
                        updates.openAvailableRelease()
                    }
                }
                MenuItemButton(title: updates.checking ? "Проверяем обновления…" : "Проверить обновления…",
                               systemImage: "arrow.triangle.2.circlepath", palette: p) {
                    Task { await updates.checkManually() }
                }
                .disabled(updates.checking)
                MenuToggleRow(title: "Проверять обновления раз в сутки", systemImage: "clock", palette: p, isOn: Binding(
                    get: { updates.autoCheck },
                    set: { updates.setAutoCheck($0) }))
            }
            .padding(6)

            if let event = model.runtime.lastEvent {
                Divider().overlay(p.stroke)
                Label {
                    Text(event).font(.caption).foregroundStyle(p.muted)
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                } icon: {
                    Image(systemName: "info.circle.fill").foregroundStyle(p.warn)
                }
                .padding(.horizontal, 14).padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .motionTransition(.panel)
            }

            Divider().overlay(p.stroke)

            MenuItemButton(title: "Выйти", systemImage: "rectangle.portrait.and.arrow.right", palette: p) { NSApp.terminate(nil) }
                .keyboardShortcut("q")
                .padding(6)
        }
        .frame(width: 340)
        .background(p.sidebarBg)
        .foregroundStyle(p.fg)
        .animation(Motion.accordion, value: model.store.profiles.count)
    }
}

private struct MenuProfileRow: View {
    let profile: Profile
    let palette: CRMPalette
    private var model: AppModel { AppModel.shared }

    var body: some View {
        let state = model.runtime.state(for: profile.id)
        let active = state.isActive || model.runtime.isRunning(profile.id)
        HStack(spacing: 10) {
            Image(nsImage: AppIconCache.icon(forAppPath: profile.appPath))
                .resizable()
                .interpolation(.high)
                .frame(width: 24, height: 24)
            VStack(alignment: .leading, spacing: 1) {
                Text(profile.name).font(.system(size: 13, weight: .medium)).foregroundStyle(palette.fg).lineLimit(1)
                HStack(spacing: 5) {
                    StatusDot(state: state, health: model.runtime.proxyHealth[profile.id], palette: palette, size: 7)
                    SwapText(text: state.shortTitle).font(.caption).foregroundStyle(palette.muted)
                }
            }
            Spacer(minLength: 4)
            Button { model.toggle(profile) } label: {
                Image(systemName: active ? "stop.fill" : "play.fill")
                    .contentTransition(.symbolEffect(.replace))
                    .frame(width: 26, height: 26)
                    .background(Circle().fill(active ? palette.danger.opacity(0.18) : palette.primaryBg.opacity(0.14)))
                    .foregroundStyle(active ? palette.danger : palette.fg)
            }
            .buttonStyle(.plain)
            .disabled(state == .stopping)
            .help(state == .running ? "Остановить" : (active ? "Отменить" : "Запустить"))
        }
        .padding(.horizontal, 8).padding(.vertical, 4)
        .animation(Motion.iconSwap, value: active)
    }
}

private struct MenuItemButton: View {
    let title: String
    let systemImage: String
    let palette: CRMPalette
    let action: () -> Void
    @LocalState private var hovering = false

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .foregroundStyle(palette.fg)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 8).padding(.vertical, 5)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(hovering ? palette.hoverBg : Color.clear))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(Motion.hint) { hovering = h } }
    }
}

private struct MenuToggleRow: View {
    let title: String
    let systemImage: String
    let palette: CRMPalette
    @Binding var isOn: Bool

    var body: some View {
        HStack {
            Label(title, systemImage: systemImage).foregroundStyle(palette.fg).lineLimit(1)
            Spacer(minLength: 8)
            Toggle("", isOn: $isOn).toggleStyle(.switch).controlSize(.mini).labelsHidden()
        }
        .padding(.horizontal, 8).padding(.vertical, 4)
    }
}

@MainActor
enum WindowOpener {
    static var openAction: OpenWindowAction?

    static func showProfiles() {
        if let w = NSApp.windows.first(where: { $0.identifier?.rawValue.contains("profiles") == true && $0.canBecomeMain }) {
            w.makeKeyAndOrderFront(nil)
        } else if let open = openAction {
            open(id: "profiles")
        } else if let w = NSApp.windows.first(where: { $0.canBecomeMain }) {
            w.makeKeyAndOrderFront(nil)
        }
        NSApp.activate(ignoringOtherApps: true)
    }
}

struct WindowOpenerCapture: View {
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Color.clear.onAppear { WindowOpener.openAction = openWindow }
    }
}
