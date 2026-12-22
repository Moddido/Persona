import AppKit
import PersonaProxy
import SwiftUI

struct ProfilesWindow: View {
    private var model: AppModel { AppModel.shared }
    @Environment(\.colorScheme) private var systemColorScheme

    private var palette: CRMPalette {
        ThemeManager.resolvedIsDark(mode: model.themeMode, systemColorScheme: systemColorScheme) ? .dark : .light
    }

    static func openNewProfileDialog() {
        confirmUnsavedIfNeeded {
            AppModel.shared.showNewProfileSheet = true
        }
    }

    static func confirmUnsavedIfNeeded(_ action: @escaping @MainActor () -> Void) {
        let model = AppModel.shared
        guard model.hasUnsavedChanges, model.selection != nil else {
            action()
            return
        }
        let alert = NSAlert()
        alert.messageText = "Сохранить изменения в профиле «\(model.dirtyProfileName)»?"
        alert.informativeText = "Есть несохранённые изменения. Если не сохранить, они пропадут при переключении."
        alert.addButton(withTitle: "Сохранить")
        alert.addButton(withTitle: "Не сохранять")
        alert.addButton(withTitle: "Отмена")
        NSApp.activate(ignoringOtherApps: true)
        switch alert.runModal() {
        case .alertFirstButtonReturn:
            model.saveCurrentDraft?()
            model.hasUnsavedChanges = false
            action()
        case .alertSecondButtonReturn:
            action()
        default:
            break
        }
    }

    private func selectProfile(_ id: UUID) {
        guard id != model.selection else { return }
        Self.confirmUnsavedIfNeeded {
            model.selection = id
        }
    }

    var body: some View {
        @Bindable var m = model
        let p = palette

        HStack(spacing: 0) {
            sidebar(palette: p)
            rightPane(palette: p)
                .sheet(isPresented: $m.showSetupSheet) {
                    SetupSheet(palette: p)
                }
        }
        .background(p.bg)
        .background(WindowChromeAccessor(palette: p))
        .foregroundStyle(p.fg)
        .preferredColorScheme(model.themeMode == .dark ? .dark : (model.themeMode == .light ? .light : nil))
        .sheet(isPresented: $m.showNewProfileSheet) {
            NewProfileSheet(palette: p)
        }
        .alert("Ошибка", isPresented: Binding(
            get: { model.store.lastError != nil },
            set: { if !$0 { model.store.lastError = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.store.lastError ?? "")
        }
        .onAppear {
            applySnapshotOverridesIfNeeded()
        }
    }

    // MARK: - Левый сайдбар

    private func sidebar(palette p: CRMPalette) -> some View {
        VStack(spacing: 0) {
            // Шапка сайдбара
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(p.primaryBg)
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(p.primaryFg)
                }
                .frame(width: 32, height: 32)

                VStack(alignment: .leading, spacing: 1) {
                    Text("Persona")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(p.fg)
                    Text(sidebarCountText)
                        .font(.system(size: 11.5))
                        .foregroundStyle(p.muted)
                        .lineLimit(1)
                }

                Spacer(minLength: 4)

                Button {
                    Self.openNewProfileDialog()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.system(size: 11, weight: .semibold))
                        Text("Новый")
                    }
                }
                .buttonStyle(CRMSecondaryButtonStyle(palette: p, small: true))
                .help("Создать новый профиль")
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            HStack {
                CRMSectionLabel("Профили", palette: p)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.top, 4)
            .padding(.bottom, 6)

            if model.store.profiles.isEmpty {
                VStack(spacing: 6) {
                    Text("Нет профилей")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(p.muted)
                    Text("Нажмите «+ Новый» сверху")
                        .font(.system(size: 11.5))
                        .foregroundStyle(p.muted)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(model.store.profiles) { prof in
                            SidebarProfileRow(
                                profile: prof,
                                selected: model.selection == prof.id,
                                palette: p
                            ) {
                                selectProfile(prof.id)
                            }
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.bottom, 6)
                }
            }

            // Блок Защита
            guardCard(palette: p)
                .padding(.horizontal, 12)
                .padding(.top, 6)

            // Низ: версия и квадратная кнопка смены темы (без ссылки)
            HStack {
                Text("Persona · macOS")
                    .font(.system(size: 11.5))
                    .foregroundStyle(p.muted)
                    .lineLimit(1)
                Spacer()
                Button {
                    model.cycleThemeMode()
                } label: {
                    Image(systemName: themeIconName)
                        .font(.system(size: 14, weight: .regular))
                        .foregroundStyle(p.fg)
                }
                .buttonStyle(CRMIconSquareButtonStyle(palette: p, size: 32))
                .help("\(model.themeMode.title) — нажмите для переключения")
            }
            .padding(.horizontal, 14)
            .padding(.top, 8)
            .padding(.bottom, 12)
        }
        .frame(width: 268)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(p.sidebarBg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(p.stroke, lineWidth: 1)
        )
        .padding(.top, 34)      // место под системные кнопки светофора macOS
        .padding(.leading, 10)
        .padding(.bottom, 10)
    }

    private var sidebarCountText: String {
        let total = model.store.profiles.count
        let active = model.runtime.runningCount
        if total == 0 { return "Нет профилей" }
        if active > 0 { return "\(total) · \(active) запущ." }
        return "\(total) \(profileWord(total))"
    }

    private func profileWord(_ n: Int) -> String {
        let mod100 = n % 100
        if mod100 >= 11 && mod100 <= 14 { return "профилей" }
        switch n % 10 {
        case 1: return "профиль"
        case 2, 3, 4: return "профиля"
        default: return "профилей"
        }
    }

    private var themeIconName: String {
        switch model.themeMode {
        case .system: return "circle.lefthalf.filled"
        case .dark: return "moon"
        case .light: return "sun.max"
        }
    }

    // MARK: - Карточка Защита (как на Windows: «Активно» + «…»)

    @ViewBuilder
    private func guardCard(palette p: CRMPalette) -> some View {
        let health = model.firewallHealth
        let stateInfo: (title: String, dot: Color, reason: String?, button: String?) = {
            if model.firewallBusy {
                return ("Выполняется…", p.warn, model.firewallBusyLabel ?? "Применяем правила pf и persona-gate…", nil)
            }
            switch health {
            case .active:
                return ("Активно", p.ok, nil, nil)
            case .notInstalled:
                return ("Не настроена", p.idle, "Нужна 1 раз для режима «Максимальный» (UDP/TCP kill switch).", "Настроить защиту")
            case .degraded(let reason):
                return ("Требует восстановления", p.danger, reason, "Восстановить защиту")
            case .unverifiable(let reason):
                return ("Не проверена", p.warn, reason, "Проверить защиту")
            }
        }()

        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 5) {
                    CRMSectionLabel("Защита", palette: p)
                    HStack(spacing: 7) {
                        Circle()
                            .fill(stateInfo.dot)
                            .frame(width: 8, height: 8)
                        Text(stateInfo.title)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(p.fg)
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                    }
                }
                Spacer(minLength: 4)
                if model.firewallConfigured {
                    Menu {
                        Button("Мастер настройки…") {
                            model.openSetup()
                        }
                        Divider()
                        Button("Проверить защиту (pf)") {
                            Task { await model.probeFirewall() }
                        }
                        Button("Переустановить защиту…") {
                            Task { await model.setupFirewall() }
                        }
                        Divider()
                        Button("Удалить защиту…", role: .destructive) {
                            Task { await model.removeFirewall() }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(p.muted)
                            .frame(width: 28, height: 28)
                            .contentShape(Rectangle())
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .frame(width: 28, height: 28)
                    .disabled(model.firewallBusy)
                    .help("Действия с защитой")
                }
            }

            if let reason = stateInfo.reason {
                Text(reason)
                    .font(.system(size: 11.5))
                    .foregroundStyle(p.muted)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 7)
            }

            if let btn = stateInfo.button {
                Button {
                    if !model.setupCompleted {
                        model.openSetup()
                    } else if case .unverifiable = health {
                        Task { await model.probeFirewall() }
                    } else {
                        Task { await model.setupFirewall() }
                    }
                } label: {
                    Text(btn)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(CRMPrimaryButtonStyle(palette: p))
                .disabled(model.firewallBusy)
                .padding(.top, 10)
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(p.card))
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(p.stroke, lineWidth: 1))
    }

    // MARK: - Правая панель

    private func rightPane(palette p: CRMPalette) -> some View {
        VStack(spacing: 0) {
            Group {
                if let id = model.selection, let prof = model.store.profile(id: id) {
                    ProfileDetailView(profile: prof, palette: p).id(id)
                } else {
                    emptyState(palette: p)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            HStack {
                Text(model.runtime.lastEvent ?? "")
                    .font(.system(size: 11.5))
                    .foregroundStyle(p.muted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 8)
            .padding(.top, 4)
            .frame(height: 26)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func emptyState(palette p: CRMPalette) -> some View {
        VStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(p.card)
                    .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(p.stroke, lineWidth: 1))
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 22))
                    .foregroundStyle(p.fg)
            }
            .frame(width: 52, height: 52)

            Text(model.store.profiles.isEmpty ? "Нет профилей" : "Профиль не выбран")
                .font(.system(size: 19, weight: .semibold))
                .foregroundStyle(p.fg)

            Text("Профиль — отдельное приложение (Claude, Codex, ChatGPT, Antigravity или любой .app) со своим прокси, данными, часовым поясом и локалью.")
                .font(.system(size: 13))
                .foregroundStyle(p.muted)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)

            Button("Создать профиль") {
                Self.openNewProfileDialog()
            }
            .buttonStyle(CRMPrimaryButtonStyle(palette: p))
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    private func applySnapshotOverridesIfNeeded() {
        let env = ProcessInfo.processInfo.environment
        guard env["PERSONA_SNAPSHOT"] != nil else { return }
        if let theme = env["PERSONA_SNAPSHOT_THEME"]?.lowercased() {
            if theme == "light" { model.setThemeMode(.light, persist: false) }
            else if theme == "dark" { model.setThemeMode(.dark, persist: false) }
        }
        if let tab = env["PERSONA_SNAPSHOT_TAB"]?.lowercased() {
            model.tab = (tab == "leaks") ? .leaks : .settings
        }
        if env["PERSONA_SNAPSHOT_NEW"] == "1" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                model.showNewProfileSheet = true
            }
        }
        if env["PERSONA_SNAPSHOT_SETUP"] == "1" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                if env["PERSONA_SNAPSHOT_SETUP_PENDING"] == "1" {
                    model.pendingLaunchProfileID = model.store.profiles.first?.id
                }
                model.showSetupSheet = true
            }
        }
        if let raw = env["PERSONA_SNAPSHOT_PROFILE"], let idx = Int(raw) {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                if model.store.profiles.indices.contains(idx) { model.selection = model.store.profiles[idx].id }
            }
        }
        if let demo = env["PERSONA_SNAPSHOT_PROXY_DEMO"]?.lowercased(), env["PERSONA_SNAPSHOT_NEW"] != "1" {
            seedSnapshotProxyDemo(demo)
        }
    }

    /// Демо-данные проверки прокси для снимков UI (документационные IP 203.0.113.0/24, без сети и без реальных профилей).
    private func seedSnapshotProxyDemo(_ demo: String) {
        for profile in model.store.profiles where !profile.proxy.host.isEmpty {
            let key = ProxyCheckRecord.key(profile.proxy)
            let info = IPInfo(ip: "203.0.113.42", city: "Berlin", region: "Land Berlin", country: "DE",
                              timezone: "Europe/Berlin", org: "AS64500 Example Networks GmbH", latencyMs: 212, source: "ipinfo.io")
            if demo == "failure" {
                model.proxyChecks[profile.id] = ProxyCheckRecord(state: .failure(ProxyVerifyFailure(
                    code: .auth, message: "Неверный логин или пароль SOCKS5 (код 1)",
                    hint: ProxyError(.auth, "").friendlyHint, triedTypes: [.socks5])), configKey: key)
            } else {
                let v = ProxyVerification(type: profile.proxy.type, protocolSwitched: false, handshakeMs: 184, info: info, ipv6: false)
                model.proxyChecks[profile.id] = ProxyCheckRecord(state: .success(v), configKey: key)
                model.ipResults[profile.id] = IPCheckResult.evaluate(info: info, profile: profile)
            }
        }
    }
}

private struct SidebarProfileRow: View {
    let profile: Profile
    let selected: Bool
    let palette: CRMPalette
    let action: () -> Void
    private var model: AppModel { AppModel.shared }
    @LocalState private var hovering = false

    private func subtitleText(state: ProfileState, health: ProxyHealth?) -> String {
        if state == .running, let health {
            switch health {
            case .countryChanged(_, let actual, _, _):
                return "⚠ Страна \(actual) · \(profile.subtitle)"
            case .degraded(let n, _, _):
                return "⚠ Прокси сбоит (\(n)/3) · \(profile.subtitle)"
            case .dead:
                return "✕ Прокси недоступен · \(profile.subtitle)"
            case .ok(_, _, let ms, _) where ms > 0:
                return "\(profile.subtitle) · \(ms) мс"
            case .checking, .ok:
                break
            }
        }
        return profile.subtitle
    }

    var body: some View {
        let state = model.runtime.state(for: profile.id)
        let health = model.runtime.proxyHealth[profile.id]

        Button(action: action) {
            HStack(spacing: 10) {
                StatusDot(state: state, health: health, palette: palette, size: 8)
                VStack(alignment: .leading, spacing: 2) {
                    Text(profile.name)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.fg)
                        .lineLimit(1)
                    Text(subtitleText(state: state, health: health))
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.muted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer(minLength: 4)
                if let flag = profile.flag {
                    Text(flag).font(.system(size: 13))
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(selected ? palette.selectedBg : (hovering ? palette.hoverBg : Color.clear))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(selected ? palette.stroke : Color.clear, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .contextMenu {
            Button(state.isActive ? (state == .running ? "Остановить" : "Отменить") : "Запустить") {
                model.toggle(profile)
            }
            .disabled(state == .stopping)

            Button("Проверить IP") {
                ProfilesWindow.confirmUnsavedIfNeeded {
                    model.selection = profile.id
                    model.tab = .leaks
                    Task { await model.checkIP(profile, password: profile.proxy.password) }
                }
            }

            Button("Дублировать") {
                ProfilesWindow.confirmUnsavedIfNeeded {
                    if let c = model.store.duplicate(profile.id) { model.selection = c.id }
                }
            }
        }
    }
}
