import AppKit
import PersonaProxy
import SwiftUI
import UniformTypeIdentifiers

struct ProfileDetailView: View {
    let palette: CRMPalette
    private var model: AppModel { AppModel.shared }
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @LocalState private var draft: Profile
    @LocalState private var proxyString = ""
    @LocalState private var proxyHintText: String?
    @LocalState private var showManualProxy = false
    @LocalState private var showPassword = false
    @LocalState private var detecting = false
    @LocalState private var confirmDelete = false
    @LocalState private var uaPreview = ""
    @LocalState private var dismissedError: String?
    @LocalState private var command = ""
    @LocalState private var commandNote = ""
    @LocalState private var leaks: [String] = []
    @LocalState private var copiedCommand = false
    @LocalState private var cachedAppInfo: AppInfo?
    @LocalState private var hasShortcut = false

    init(profile: Profile, palette: CRMPalette) {
        self.palette = palette
        _draft = LocalState(initialValue: profile)
        _cachedAppInfo = LocalState(initialValue: try? AppInfo.load(path: profile.appPath))
    }

    private var saved: Profile? { model.store.profile(id: draft.id) }
    private var isDirty: Bool { saved != draft }
    private var state: ProfileState { model.runtime.state(for: draft.id) }

    private var errorMessage: String? {
        if case .failed(let m) = state, m != dismissedError { return m }
        return nil
    }

    private var launchBlockedByFirewall: Bool {
        draft.useFirewallLock && !model.firewallHealth.isHealthy
    }

    private var draftAppInfo: AppInfo? {
        cachedAppInfo
    }

    private var draftEngine: LaunchSpec.Engine? {
        cachedAppInfo.map { LaunchSpec.engine(of: $0) }
    }

    private var ipv6Hint: String {
        switch draft.ipv6Mode {
        case .auto:
            let last = draft.ipv6Detected.map {
                $0 ? " Последняя проверка: IPv6 у прокси есть — используется строгий DoH IPv4."
                   : " Последняя проверка: IPv6 у прокси нет — режутся только IPv6-литералы (без лишнего DoH)."
            } ?? ""
            return "При запуске Persona проверяет, есть ли у прокси выход в IPv6. Если нет — лишний DoH не дёргается.\(last)"
        case .block:
            return "Всегда резолвить домены только в IPv4 через DoH 1.1.1.1/1.0.0.1 поверх прокси и блокировать IPv6."
        case .allow:
            return "Прокси сам выбирает IPv4 или IPv6."
        }
    }

    var body: some View {
        @Bindable var m = model
        VStack(spacing: 0) {
            profileHeader
                .padding(.horizontal, 24)
                .padding(.top, 22)
                .padding(.bottom, 10)

            if let msg = errorMessage {
                CRMErrorBanner(message: msg, palette: palette, onReinstallGuard: shouldShowGuardFix(for: msg) ? {
                    Task { await model.setupFirewall() }
                } : nil) {
                    dismissedError = msg
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 10)
                .motionTransition(.panel)
            }

            if !state.isActive && launchBlockedByFirewall {
                HStack(alignment: .center, spacing: 12) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(palette.danger)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Запуск заблокирован — сначала настройте защиту")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.fg)
                        Text("Профиль в режиме «\(draft.effectivePreset.title)» не откроется, пока файрвол pf и шлюз persona-gate не активны. Это исключает утечку реального IP и данных до первого запуска.")
                            .font(.system(size: 12))
                            .foregroundStyle(palette.muted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Button("Настроить защиту…") {
                        save()
                        model.openSetup(forPending: draft.id)
                    }
                    .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(palette.dangerBg))
                .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(palette.dangerBorder, lineWidth: 1))
                .padding(.horizontal, 24)
                .padding(.bottom, 10)
                .motionTransition(.panel)
            }

            // Вкладки подчёркивания
            tabBar
                .padding(.horizontal, 24)

            Divider().overlay(palette.stroke)

            ZStack {
                if model.tab == .settings {
                    settingsTab
                } else {
                    leaksTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .animation(errorMessage == nil ? Motion.panelClose : Motion.panelOpen, value: errorMessage)
        .onChange(of: state) { _, new in
            if case .failed = new {} else { dismissedError = nil }
        }
        .onAppear {
            model.activeEditorID = draft.id
            cachedAppInfo = try? AppInfo.load(path: draft.appPath)
            hasShortcut = !Shortcut.existing(for: draft.id).isEmpty
            syncUnsavedState()
            let env = ProcessInfo.processInfo.environment
            if env["PERSONA_SNAPSHOT"] != nil, env["PERSONA_SNAPSHOT_MANUAL"] == "1" {
                showManualProxy = true
            }
        }
        .onChange(of: draft.appPath) { _, newPath in
            cachedAppInfo = try? AppInfo.load(path: newPath)
        }
        .onDisappear {
            if model.activeEditorID == draft.id {
                model.hasUnsavedChanges = false
                model.saveCurrentDraft = nil
                model.activeEditorID = nil
            }
        }
        .onChange(of: draft) { _, _ in
            syncUnsavedState()
        }
        .onChange(of: saved) { old, new in
            guard let old, let new else { return }
            if draft == old { draft = new; syncUnsavedState(); return }
            if draft.timezone == old.timezone { draft.timezone = new.timezone }
            if draft.locale == old.locale { draft.locale = new.locale }
            if draft.detectedPlace == old.detectedPlace { draft.detectedPlace = new.detectedPlace }
            if draft.ipv6Detected == old.ipv6Detected { draft.ipv6Detected = new.ipv6Detected }
            syncUnsavedState()
        }
        .task(id: draft.userAgent) { await refreshUAPreview() }
        .task(id: draft) { await buildCommand() }
        .confirmationDialog("Удалить профиль «\(draft.name)»?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Удалить профиль", role: .destructive) { delete(removeData: false) }
            Button("Удалить профиль и его данные (куки, кэш)", role: .destructive) { delete(removeData: true) }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Данные профиля (\(draft.dataDirectory.path)) можно оставить или удалить.")
        }
    }

    private func shouldShowGuardFix(for msg: String) -> Bool {
        let low = msg.lowercased()
        return low.contains("не настроена")
            || low.contains("persona-gate")
            || low.contains("правило pf")
            || low.contains("переустановите защиту")
            || low.contains("группы personanet")
    }

    // MARK: - Шапка профиля

    private var profileHeader: some View {
        let health = model.runtime.proxyHealth[draft.id]
        return HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                TextField("Название профиля", text: $draft.name)
                    .textFieldStyle(.plain)
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(palette.fg)

                HStack(spacing: 10) {
                    // Фиксированный бейдж приложения с иконкой и замком
                    CRMPill(palette: palette, horizontalPadding: 8, verticalPadding: 3) {
                        HStack(spacing: 6) {
                            Image(nsImage: AppIconCache.icon(forAppPath: draft.appPath))
                                .resizable()
                                .interpolation(.high)
                                .frame(width: 15, height: 15)
                            Text(AppCatalog.displayLabel(forAppPath: draft.appPath))
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(palette.fg)
                            Image(systemName: "lock")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(palette.muted)
                        }
                    }
                    .help("Приложение закреплено за профилем. При переустановке укажите путь заново в меню «…».")

                    HStack(spacing: 6) {
                        StatusDot(state: state, health: health, palette: palette, size: 8)
                        Text(headerStatusDetail(health: health))
                            .font(.system(size: 12.5))
                            .foregroundStyle(palette.muted)
                            .lineLimit(1)
                        if isDirty {
                            Text("· не сохранено")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(palette.warnText)
                        }
                    }
                }
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                Button(action: toggleRun) {
                    HStack(spacing: 6) {
                        Image(systemName: state.isActive ? (state.isBusy ? "xmark" : "stop.fill") : (launchBlockedByFirewall ? "lock.shield" : "play.fill"))
                            .font(.system(size: 11, weight: .semibold))
                        Text(runButtonTitle)
                    }
                    .frame(minWidth: 96)
                }
                .buttonStyle(CRMPrimaryButtonStyle(palette: palette, danger: state.isActive))
                .disabled(state == .stopping)

                Button("Сохранить") { save() }
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
                    .keyboardShortcut("s", modifiers: .command)
                    .disabled(!isDirty || draft.name.trimmingCharacters(in: .whitespaces).isEmpty)

                Menu {
                    Button { chooseApp() } label: {
                        Label("Указать путь к .app заново…", systemImage: "folder")
                    }
                    Button {
                        model.createShortcut(draft)
                        hasShortcut = !Shortcut.existing(for: draft.id).isEmpty
                    } label: {
                        Label(hasShortcut ? "Обновить ярлык" : "Создать ярлык", systemImage: "app.badge")
                    }
                    Divider()
                    Button { model.openProfileBrowser(draft) } label: {
                        Label("Открыть браузер профиля", systemImage: "safari")
                    }
                    .disabled(state != .running)
                    Button { _ = model.runtime.bringToFront(draft.id) } label: {
                        Label("Показать окно приложения", systemImage: "macwindow")
                    }
                    .disabled(state != .running)
                    Divider()
                    Button {
                        try? FileManager.default.createDirectory(at: draft.dataDirectory, withIntermediateDirectories: true)
                        NSWorkspace.shared.activateFileViewerSelecting([draft.dataDirectory])
                    } label: {
                        Label("Открыть папку данных", systemImage: "folder.badge.gearshape")
                    }
                    Button { model.openProfileLog(draft) } label: {
                        Label("Открыть лог запуска", systemImage: "doc.text")
                    }
                    Button {
                        ProfilesWindow.confirmUnsavedIfNeeded {
                            if let c = model.store.duplicate(draft.id) { model.selection = c.id }
                        }
                    } label: {
                        Label("Дублировать", systemImage: "plus.square.on.square")
                    }
                    Divider()
                    Button("Удалить профиль…", role: .destructive) { confirmDelete = true }
                        .disabled(state.isActive)
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(palette.fg)
                        .frame(width: 34, height: 34)
                        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.inputBg))
                        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(palette.inputStroke, lineWidth: 1))
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .frame(width: 34, height: 34)
                .help("Ещё действия")
            }
        }
    }

    private var runButtonTitle: String {
        switch state {
        case .running: return "Остановить"
        case .starting: return "Отменить"
        case .stopping: return "Остановка…"
        default: return launchBlockedByFirewall ? "Настроить…" : "Запустить"
        }
    }

    private func headerStatusDetail(health: ProxyHealth?) -> String {
        switch state {
        case .starting(let s): return s
        case .stopping: return "Закрываем приложение и мост"
        case .failed: return "Ошибка запуска"
        case .running:
            if case .ok(let ip, let cc, let ms, _) = health {
                let c = [Flag.emoji(cc), cc].compactMap { $0 }.joined(separator: " ")
                let parts = [ip, c.isEmpty ? nil : c, ms > 0 ? "\(ms) мс" : nil].compactMap { $0 }
                if !parts.isEmpty { return "Работает · " + parts.joined(separator: " · ") }
            }
            return "Работает"
        case .stopped:
            return draft.proxyEndpoint.map { "Остановлен · \($0)" } ?? "Остановлен"
        }
    }

    // MARK: - Вкладки

    private var tabBar: some View {
        @Bindable var m = model
        return HStack(spacing: 22) {
            ForEach(DetailTab.allCases) { tab in
                let active = (m.tab == tab)
                Button {
                    withAnimation(Motion.tab) { m.tab = tab }
                } label: {
                    VStack(spacing: 7) {
                        Text(tab.rawValue)
                            .font(.system(size: 13.5, weight: active ? .semibold : .medium))
                            .foregroundStyle(active ? palette.fg : palette.muted)
                        Rectangle()
                            .fill(active ? palette.fg : Color.clear)
                            .frame(height: 2)
                            .cornerRadius(1)
                    }
                    .fixedSize()
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            Spacer()
        }
    }

    // MARK: - Вкладка 1: Настройки

    private var settingsTab: some View {
        ScrollView {
            VStack(spacing: 14) {
                if draftAppInfo == nil {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(palette.danger)
                        Text("Приложение не найдено по пути: \(draft.appPath)")
                            .font(.system(size: 12.5)).foregroundStyle(palette.dangerText)
                        Spacer()
                        Button("Указать путь…") { chooseApp() }
                            .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(palette.dangerBg))
                    .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(palette.dangerBorder, lineWidth: 1))
                } else if draftEngine == .nativeUnsupported {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(palette.warn)
                        Text("Это нативное Swift-приложение игнорирует --proxy-server и --user-data-dir. Используйте Codex.app / Claude.app / Antigravity.app.")
                            .font(.system(size: 12.5)).foregroundStyle(palette.warnText)
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(palette.warnBg))
                }

                proxyCard
                protectionCard
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 16)
        }
    }

    private var proxyCard: some View {
        let ipRes = model.ipResults[draft.id]
        let isChecking = model.checking.contains(draft.id)
        let routeInfo = model.runtime.upstreamRoutes[draft.id]

        return CRMCard(palette: palette) {
            HStack {
                Text("Прокси")
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundStyle(palette.fg)
                Spacer()

                CRMPill(palette: palette, horizontalPadding: 10, verticalPadding: 4) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(ipPillColor(ipRes))
                            .frame(width: 6, height: 6)
                        Text(ipPillText(ipRes, checking: isChecking))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(palette.muted)
                    }
                }

                Button(isChecking ? "Проверка…" : "Проверить IP") {
                    checkProxyFromCard()
                }
                .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                .disabled(isChecking || (!draft.proxy.isComplete && proxyString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                .help("Проверить прокси сейчас: тип, задержку, выходной IP, страну, город, часовой пояс и IPv6")
            }

            HStack(spacing: 8) {
                CRMInputBox(palette: palette) {
                    TextField("socks5://user:pass@host:port или host:port:user:pass", text: $proxyString)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5, design: .monospaced))
                        .foregroundStyle(palette.fg)
                        .onSubmit(applyProxyString)
                }

                Button("Применить") { applyProxyString() }
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
                    .disabled(proxyString.trimmingCharacters(in: .whitespaces).isEmpty)

                Button {
                    withAnimation(Motion.accordion) { showManualProxy.toggle() }
                } label: {
                    HStack(spacing: 6) {
                        Text("Поля вручную")
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(palette.muted)
                            .rotationEffect(.degrees(showManualProxy ? 180 : 0))
                    }
                }
                .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
            }
            .padding(.top, 12)

            if let hint = proxyHintText {
                Text(hint)
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.muted)
                    .padding(.top, 6)
            }

            // Инфо-чипы
            HStack(spacing: 8) {
                CRMChip(text: regionChipText, palette: palette, systemImage: "globe")
                CRMChip(text: draft.proxyEndpoint.map { "\(draft.proxy.type.title) \($0)" } ?? "Прокси не задан", palette: palette, mono: true)
                CRMChip(text: "Мост · HTTP + SOCKS5", palette: palette)
                if let iface = routeInfo?.interfaceName {
                    CRMChip(
                        text: routeInfo?.isVPN == true ? "через \(iface) (VPN)" : "через \(iface)",
                        palette: palette,
                        systemImage: routeInfo?.isVPN == true ? "lock.shield" : "network"
                    )
                }
                Spacer()
            }
            .padding(.top, 12)

            // Что будет подменяться: страна, город, IP, задержка, провайдер, часовой пояс и язык
            spoofSummary
                .padding(.top, 12)

            // Ручные поля в 2 строки
            if showManualProxy {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
                            CRMFieldLabel("Тип", palette: palette)
                            Picker("", selection: $draft.proxy.type) {
                                ForEach(ProxyType.allCases) { Text($0.title).tag($0) }
                            }
                            .labelsHidden()
                            .frame(width: 110)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            CRMFieldLabel("Хост", palette: palette)
                            CRMInputBox(palette: palette) {
                                TextField("127.0.0.1", text: $draft.proxy.host)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12.5, design: .monospaced))
                                    .foregroundStyle(palette.fg)
                            }
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            CRMFieldLabel("Порт", palette: palette)
                            CRMInputBox(palette: palette) {
                                TextField("1080", value: $draft.proxy.port, format: .number.grouping(.never))
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12.5, design: .monospaced))
                                    .foregroundStyle(palette.fg)
                                    .onChange(of: draft.proxy.port) { _, newVal in
                                        if newVal < 0 { draft.proxy.port = 0 }
                                        else if newVal > 65535 { draft.proxy.port = 65535 }
                                    }
                            }
                            .frame(width: 96)
                        }
                    }
                    if !draft.proxy.host.trimmingCharacters(in: .whitespaces).isEmpty && !(1...65535).contains(draft.proxy.port) {
                        Text("Порт должен быть от 1 до 65535")
                            .font(.system(size: 11.5))
                            .foregroundStyle(palette.dangerText)
                    }

                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
                            CRMFieldLabel("Логин", palette: palette)
                            CRMInputBox(palette: palette) {
                                TextField("username", text: $draft.proxy.username)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12.5, design: .monospaced))
                                    .foregroundStyle(palette.fg)
                            }
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            CRMFieldLabel("Пароль", palette: palette)
                            HStack(spacing: 6) {
                                if showPassword {
                                    TextField("password", text: $draft.proxy.password)
                                        .textFieldStyle(.plain)
                                        .font(.system(size: 12.5, design: .monospaced))
                                        .foregroundStyle(palette.fg)
                                } else {
                                    SecureField("password", text: $draft.proxy.password)
                                        .textFieldStyle(.plain)
                                        .font(.system(size: 12.5, design: .monospaced))
                                        .foregroundStyle(palette.fg)
                                }
                                Button {
                                    showPassword.toggle()
                                } label: {
                                    Image(systemName: showPassword ? "eye.slash" : "eye")
                                        .font(.system(size: 12))
                                        .foregroundStyle(palette.muted)
                                }
                                .buttonStyle(.plain)
                                .help(showPassword ? "Скрыть пароль" : "Показать пароль")
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .frame(minHeight: 34)
                            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(palette.inputBg))
                            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(palette.inputStroke, lineWidth: 1))
                        }
                    }

                    Text("Пароль хранится локально в profiles.json (права 0600 — только ваш пользователь) и передаётся прокси-мосту через stdin.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.muted)
                }
                .padding(.top, 14)
                .motionTransition(.reveal)
            }
        }
    }

    private var protectionCard: some View {
        let activePreset = draft.effectivePreset
        let presetBinding = Binding<IsolationPreset>(
            get: { draft.effectivePreset },
            set: { newPreset in
                draft.applyPreset(newPreset)
            }
        )

        return CRMCard(palette: palette) {
            HStack {
                Text("Режим защиты")
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundStyle(palette.fg)
                Spacer()
                CRMPill(palette: palette) {
                    Text(activePreset.title)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(palette.fg)
                }
            }
            .padding(.bottom, 12)

            CRMModeSlider(selection: presetBinding, palette: palette, showSubtitles: true) { chosen in
                draft.applyPreset(chosen)
            }

            Group {
                switch activePreset {
                case .minimal:
                    minimalModePanel
                case .maximum:
                    maximumModePanel
                case .custom:
                    customModePanel
                }
            }
            .padding(.top, 14)
        }
    }

    private var minimalModePanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Работает без правил pf и без прав администратора: приложение запускается через встроенный локальный прокси-мост со своей папкой данных, TZ и локалью. Оптимально для Antigravity, Codex, ChatGPT и работы с любым VPN.")
                .font(.system(size: 12.5))
                .foregroundStyle(palette.fg)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 8) {
                CRMChip(text: "Без pf и root", palette: palette)
                CRMChip(text: "Встроенный мост", palette: palette)
                CRMChip(text: "Отдельные данные", palette: palette)
                CRMChip(text: "TZ + локаль", palette: palette)
                Spacer()
            }

            Toggle("Определять часовой пояс и язык по IP прокси при каждом запуске", isOn: $draft.autoFromProxy)
                .toggleStyle(.checkbox)

            if draft.autoFromProxy {
                HStack(spacing: 10) {
                    Text("Сейчас: \(draft.detectedPlace ?? "ещё не определено") · \(draft.timezone) · \(draft.locale)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(palette.muted)
                    Spacer()
                    Button(detecting ? "Определяем…" : "Определить сейчас") {
                        Task { await autodetect() }
                    }
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                    .disabled(detecting || !draft.proxy.isComplete)
                }
            } else {
                manualRegionControls
            }
        }
    }

    private var maximumModePanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Максимальная изоляция: отдельная копия приложения (APFS-клон), жёсткие правила файрвола pf (прямой TCP/UDP/WebRTC закрыт, kill switch при смене страны IP), строгий DNS (DoH IPv4) и возврат ссылок входа (claude:// и др.) в окно профиля.")
                .font(.system(size: 12.5))
                .foregroundStyle(palette.fg)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 8) {
                CRMChip(text: "Kill switch (pf)", palette: palette)
                CRMChip(text: "Копия APFS", palette: palette)
                CRMChip(text: "UDP/WebRTC закрыт", palette: palette)
                CRMChip(text: "DoH IPv4", palette: palette)
                CRMChip(text: "Ссылки входа", palette: palette)
                Spacer()
            }

            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Имя устройства профиля")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(palette.fg)
                    Text(draft.effectiveDeviceName)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(palette.muted)
                }
                Spacer()
                Button("Изменить вручную") {
                    draft.applyPreset(.custom)
                }
                .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
            }
            .padding(11)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(palette.badgeBg))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.stroke, lineWidth: 1))

            if !model.firewallHealth.isHealthy {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(palette.warn)
                    Text("Защита pf не активна — для запуска в режиме «Максимальный» настройте её один раз (кнопка слева внизу) или переключитесь на «Минимальный».")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.warnText)
                    Spacer()
                    Button("Настроить") {
                        Task { await model.setupFirewall() }
                    }
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.warnBg))
            }
        }
    }

    private var customModePanel: some View {
        VStack(spacing: 10) {
            CRMCollapsibleSection("Сеть и защита от утечек", palette: palette, initiallyExpanded: true) {
                Toggle("Блокировать прямые соединения мимо прокси (pf, kill switch)", isOn: $draft.useFirewallLock)
                Text("Копия приложения получает группу personanet: наружу разрешён только 127.0.0.1. Остальной Mac и VPN не затрагиваются.")
                    .font(.system(size: 11.5)).foregroundStyle(palette.muted)

                Toggle("Запускать отдельную копию приложения (APFS-клон)", isOn: Binding(
                    get: { draft.useFirewallLock ? true : draft.useIsolatedCopy },
                    set: { draft.useIsolatedCopy = $0 }
                ))
                    .disabled(draft.useFirewallLock)

                if draftEngine != .claude {
                    Toggle("Строгий DNS (--host-resolver-rules: резолв только через прокси)", isOn: $draft.strictDNS)
                }

                if draftEngine == .chromeBrowser {
                    Picker("WebRTC policy", selection: $draft.webrtcPolicy) {
                        ForEach(WebRTCPolicy.allCases) { Text($0.title).tag($0) }
                    }
                }

                Picker("IPv6", selection: $draft.ipv6Mode) {
                    ForEach(IPv6Mode.allCases) { Text($0.title).tag($0) }
                }
                Text(ipv6Hint)
                    .font(.system(size: 11.5)).foregroundStyle(palette.muted)

                Toggle("Следить за прокси и страной IP во время работы", isOn: $draft.useProxyMonitor)
                if draft.useProxyMonitor {
                    Picker("Реакция монитора", selection: $draft.proxyGuardMode) {
                        ForEach(ProxyGuardMode.allCases) { Text($0.title).tag($0) }
                    }
                }
            }

            CRMCollapsibleSection("Регион, язык и часовой пояс", palette: palette) {
                Toggle("Определять часовой пояс и язык по IP прокси при каждом запуске", isOn: $draft.autoFromProxy)
                if draft.autoFromProxy {
                    Text("Сейчас: \(draft.detectedPlace ?? "ещё не определено") · \(draft.timezone) · \(draft.locale)")
                        .font(.system(size: 12, design: .monospaced)).foregroundStyle(palette.muted)
                } else {
                    manualRegionControls
                }
                HStack {
                    Text("Accept-Language: \(draft.acceptLanguage)")
                        .font(.system(size: 12, design: .monospaced)).foregroundStyle(palette.muted)
                    Spacer()
                    Button(detecting ? "Определяем…" : "Подобрать по IP прокси") {
                        Task { await autodetect() }
                    }
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                    .disabled(detecting || !draft.proxy.isComplete)
                }
            }

            CRMCollapsibleSection("Идентичность устройства и User-Agent", palette: palette) {
                CRMFieldLabel("Имя устройства (remoteToolsDeviceName)", palette: palette)
                CRMInputBox(palette: palette) {
                    TextField(draft.effectiveDeviceName, text: $draft.deviceNameText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5, design: .monospaced))
                        .foregroundStyle(palette.fg)
                }

                Picker("User-Agent", selection: $draft.userAgent.mode) {
                    ForEach(UAMode.allCases) { Text($0.title).tag($0) }
                }
                switch draft.userAgent.mode {
                case .appDefault:
                    EmptyView()
                case .custom:
                    CRMInputBox(palette: palette, minHeight: 54) {
                        TextField("Mozilla/5.0 ...", text: $draft.userAgent.custom, axis: .vertical)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(palette.fg)
                    }
                case .preset:
                    Picker("Платформа", selection: $draft.userAgent.preset.platform) {
                        ForEach(UAPlatform.allCases) { Text($0.title).tag($0) }
                    }
                    Toggle("Убрать токен приложения", isOn: $draft.userAgent.preset.removeAppToken)
                    Toggle("Убрать токен Electron", isOn: $draft.userAgent.preset.removeElectronToken)
                    CRMInputBox(palette: palette) {
                        TextField("Версия Chrome (пусто = из приложения)", text: $draft.userAgent.preset.chromeVersion)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12, design: .monospaced))
                    }
                    if !uaPreview.isEmpty {
                        Text(uaPreview)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(palette.muted)
                            .textSelection(.enabled)
                    }
                }
            }

            CRMCollapsibleSection("Окружение, пути и ссылки", palette: palette) {
                Toggle("Отдельная папка временных файлов (TMPDIR)", isOn: $draft.useIsolatedTemp)
                Toggle("Изолировать конфиги CLI (XDG_*_HOME)", isOn: $draft.useIsolatedXDG)
                Toggle("Отдельная HOME для фоновых процессов (Antigravity ~/.gemini, ~/.ssh)", isOn: $draft.useIsolatedHome)
                Text("Когда включено, HOME указывает в env/home профиля (не затрагивает Keychain cookies macOS, но отделяет ~/.gemini). Полезно для разных аккаунтов Antigravity.")
                    .font(.system(size: 11.5)).foregroundStyle(palette.muted)

                if draftEngine == .claude {
                    Toggle("Claude Code: свои настройки и история (CLAUDE_CONFIG_DIR)", isOn: $draft.useIsolatedClaudeCode)
                    Toggle("Claude: Cowork и Claude Code через прокси профиля", isOn: $draft.coworkViaProxy)
                }
                if draftEngine == .codex {
                    Toggle("Codex: изолированный CODEX_HOME + файловое хранение токенов", isOn: $draft.useIsolatedCodexHome)
                }

                Toggle("Перехватывать ссылки входа (claude://, codex://, antigravity://) в этот профиль", isOn: $draft.useClaudeLinkRouting)
                Toggle("Перехватывать https-ссылки из профилей (открывать в браузере профиля через прокси)", isOn: Binding(
                    get: { model.linkRouting },
                    set: { v in Task { await model.setLinkRouting(v) } }
                ))
                .disabled(model.linkRoutingBusy)
                Text("Общая настройка для всех профилей. В macOS браузером по умолчанию будет Persona, но обычные ссылки она сразу передаёт в ваш браузер.")
                    .font(.system(size: 11.5)).foregroundStyle(palette.muted)
                LinkRoutingDetails(palette: palette)

                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        CRMFieldLabel("Браузер профиля (Chromium)", palette: palette)
                        Text(draft.linkBrowserPath)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(palette.muted)
                            .lineLimit(1).truncationMode(.middle)
                    }
                    Spacer()
                    Button("Выбрать…") { chooseBrowser() }
                        .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                }
            }
        }
    }

    private var manualRegionControls: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                CRMFieldLabel("Часовой пояс", palette: palette)
                TimeZonePicker(selection: $draft.timezone, palette: palette)
            }
            VStack(alignment: .leading, spacing: 4) {
                CRMFieldLabel("Язык / локаль", palette: palette)
                HStack(spacing: 6) {
                    CRMInputBox(palette: palette) {
                        TextField("en-US", text: $draft.locale)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .foregroundStyle(palette.fg)
                    }
                    .frame(width: 110)

                    Menu("Выбрать") {
                        ForEach(CountryMap.commonLocales, id: \.self) { loc in
                            Button(loc) { draft.locale = loc }
                        }
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
            }
            Spacer()
        }
    }

    // MARK: - Вкладка 2: Проверка и утечки

    private var leaksTab: some View {
        let result = model.ipResults[draft.id]
        let checking = model.checking.contains(draft.id)
        let routeInfo = model.runtime.upstreamRoutes[draft.id]
        let probe = model.runtime.lastFirewallProbe

        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    Button(checking ? "Проверяем…" : "Проверить IP") {
                        Task { await model.checkIP(draft, password: draft.proxy.password) }
                    }
                    .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
                    .disabled(checking || !draft.proxy.isComplete)

                    Text(model.runtime.isRunning(draft.id)
                         ? "Через работающий прокси-мост профиля"
                         : "Через временный встроенный мост (in-process)")
                        .font(.system(size: 12.5))
                        .foregroundStyle(palette.muted)
                    Spacer()
                }

                // 3 KPI карточки
                HStack(spacing: 12) {
                    kpiCard(
                        title: "Выходной IP",
                        dot: ipPillColor(result),
                        value: result?.info?.ip ?? (result?.error != nil ? "Ошибка" : "—"),
                        subtitle: {
                            if let err = result?.error { return err }
                            if let i = result?.info {
                                let flag = Flag.emoji(i.country) ?? ""
                                let loc = [RegionText.country(i.country), i.city, (i.region == i.city ? nil : i.region)]
                                    .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ", ")
                                let ipVer = (i.ip ?? "").contains(":") ? " · IPv6" : ((i.ip?.isEmpty == false) ? " · IPv4" : "")
                                let iface = routeInfo?.interfaceName.map { routeInfo?.isVPN == true ? " · \($0) (VPN)" : " · \($0)" } ?? ""
                                return "\(flag) \(loc)\(ipVer)\(iface)".trimmingCharacters(in: .whitespaces)
                            }
                            return "Нажмите «Проверить IP»"
                        }(),
                        footnote: {
                            let v6Note = draft.ipv6Detected.map { $0 ? "IPv6 прокси: есть" : "IPv6 прокси: нет" }
                            return [result?.info?.org, v6Note].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                        }()
                    )

                    kpiCard(
                        title: "Прямой трафик (pf)",
                        dot: probeDotColor(probe),
                        value: {
                            if !draft.useFirewallLock { return "Не включено" }
                            if let pr = probe {
                                if !pr.loopbackOpen || !pr.udpBlocked || !pr.tcpBlocked || !pr.tcp6Blocked { return "УТЕЧКА!" }
                                if !pr.verifiable { return "Не проверено" }
                                return "Заблокирован"
                            }
                            switch model.firewallHealth {
                            case .active: return "Активен"
                            case .unverifiable: return "Не проверено"
                            case .notInstalled, .degraded: return "Требует настройки"
                            }
                        }(),
                        subtitle: {
                            if let pr = probe {
                                return "UDP:\(pr.udpBlocked ? "✓" : "✕") TCP:\(pr.tcpBlocked ? "✓" : "✕") v6:\(pr.tcp6Blocked ? "✓" : "✕") lo:\(pr.loopbackOpen ? "✓" : "✕")"
                            }
                            return draft.useFirewallLock ? "Перехват через persona-gate" : "Режим «Минимальный»"
                        }(),
                        actionTitle: model.firewallConfigured ? "Проверить pf" : nil,
                        action: { Task { await model.probeFirewall() } }
                    )

                    kpiCard(
                        title: "Регион и время",
                        dot: (result?.warnings.isEmpty == true && result?.info != nil) ? palette.ok : (result?.warnings.isEmpty == false ? palette.warn : palette.idle),
                        value: result?.info?.timezone ?? draft.timezone,
                        subtitle: "Профиль: \(draft.timezone) · \(draft.locale)" + (RegionText.language(draft.locale).map { " (\($0))" } ?? ""),
                        footnote: (result?.info != nil && result?.warnings.isEmpty == true) ? "Согласовано со страной IP" : nil
                    )
                }

                if let warnings = result?.warnings, !warnings.isEmpty {
                    CRMCard(palette: palette, padding: 14) {
                        ForEach(warnings, id: \.self) { w in
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(palette.warn)
                                Text(w).font(.system(size: 12.5)).foregroundStyle(palette.fg)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                if let health = model.runtime.proxyHealth[draft.id] {
                    liveHealthCard(health)
                }

                // Команда запуска
                CRMCard(palette: palette) {
                    HStack {
                        Text("Команда запуска")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(palette.fg)
                        Spacer()
                        Button(copiedCommand ? "Скопировано" : "Копировать") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(command, forType: .string)
                            copiedCommand = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copiedCommand = false }
                        }
                        .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                        .disabled(command.isEmpty)
                    }
                    .padding(.bottom, 10)

                    Text(command.isEmpty ? commandNote : command)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(palette.fg)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.inputBg))
                        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(palette.inputStroke, lineWidth: 1))

                    let authLabel = draft.proxy.username.isEmpty ? "" : (draft.proxy.password.isEmpty ? "\(draft.proxy.username)@" : "\(draft.proxy.username):••••••@")
                    Text("persona-proxy: mixed 127.0.0.1:<порт> → \(draft.proxy.type.rawValue)://\(authLabel)\(draft.proxy.host):\(draft.proxy.port) (пароль скрыт)")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(palette.muted)
                        .padding(.top, 8)
                }

                // Что подменяется и ограничения
                CRMCard(palette: palette) {
                    Text("Что подменяется и ограничения")
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(palette.fg)
                        .padding(.bottom, 8)

                    Text(replacedSummary)
                        .font(.system(size: 12.5))
                        .foregroundStyle(palette.fg)
                        .fixedSize(horizontal: false, vertical: true)

                    CRMSectionLabel("Ограничения", palette: palette)
                        .padding(.top, 14)
                        .padding(.bottom, 6)

                    VStack(alignment: .leading, spacing: 5) {
                        ForEach(leaks, id: \.self) { item in
                            HStack(alignment: .top, spacing: 8) {
                                Circle().fill(palette.muted).frame(width: 4, height: 4).padding(.top, 6)
                                Text(item)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(palette.muted)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }

                // Имя Mac (os.hostname)
                CRMCard(palette: palette) {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Системное имя Mac (os.hostname)")
                                .font(.system(size: 14.5, weight: .semibold))
                                .foregroundStyle(palette.fg)
                            Text("Сейчас: \(model.macHostName)")
                                .font(.system(size: 12.5, design: .monospaced))
                                .foregroundStyle(model.macHostNameIsNeutral ? palette.okText : palette.warnText)
                        }
                        Spacer()
                        if !model.macHostNameIsNeutral {
                            Button("Сделать нейтральным") {
                                Task { await model.setNeutralMacHostName() }
                            }
                            .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                            .disabled(model.hostNameBusy)
                        }
                        if model.hasSavedMacHostName {
                            Button("Вернуть исходное") {
                                Task { await model.restoreMacHostName() }
                            }
                            .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                            .disabled(model.hostNameBusy)
                        }
                    }
                    Text("Node (os.hostname()) видит системное имя Mac напрямую. Можно временно сделать его нейтральным (MacBook-Pro.local) через scutil; на git/localhost/VPN это не влияет.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.muted)
                        .padding(.top, 8)
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 16)
        }
        .onAppear { model.refreshHostName() }
    }

    private func kpiCard(
        title: String,
        dot: Color,
        value: String,
        subtitle: String,
        footnote: String? = nil,
        actionTitle: String? = nil,
        action: (() -> Void)? = nil
    ) -> some View {
        CRMCard(palette: palette, padding: 14) {
            HStack {
                CRMSectionLabel(title, palette: palette)
                Spacer()
                Circle().fill(dot).frame(width: 8, height: 8)
            }
            Text(value)
                .font(.system(size: 16, weight: .semibold, design: .monospaced))
                .foregroundStyle(palette.fg)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .padding(.top, 8)
            Text(subtitle)
                .font(.system(size: 11.5))
                .foregroundStyle(palette.muted)
                .lineLimit(2)
                .padding(.top, 3)
            if let footnote, !footnote.isEmpty {
                Text(footnote)
                    .font(.system(size: 11))
                    .foregroundStyle(palette.muted)
                    .lineLimit(1)
                    .padding(.top, 2)
            }
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                    .padding(.top, 8)
            }
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, minHeight: 118, alignment: .topLeading)
    }

    private func liveHealthCard(_ health: ProxyHealth) -> some View {
        CRMCard(palette: palette, padding: 12) {
            switch health {
            case .checking:
                Label("Мониторинг прокси: идёт проверка…", systemImage: "waveform.path.ecg")
                    .font(.system(size: 12.5)).foregroundStyle(palette.muted)
            case .ok(let ip, let cc, let ms, _):
                let desc = [cc, ip, ms > 0 ? "\(ms) мс" : nil].compactMap { $0 }.joined(separator: " · ")
                Label("Мониторинг: прокси в норме (\(desc))", systemImage: "checkmark.circle.fill")
                    .font(.system(size: 12.5)).foregroundStyle(palette.okText)
            case .degraded(let failures, let err, _):
                Label("Мониторинг: прокси не отвечает (\(failures)/3) — \(err)", systemImage: "exclamationmark.triangle.fill")
                    .font(.system(size: 12.5)).foregroundStyle(palette.warnText)
            case .countryChanged(let exp, let act, let ip, _):
                Label("Мониторинг: страна IP сменилась (\(exp) → \(act), IP \(ip))", systemImage: "exclamationmark.octagon.fill")
                    .font(.system(size: 12.5)).foregroundStyle(palette.dangerText)
            case .dead(let err, _):
                Label("Мониторинг: прокси недоступен (\(err))", systemImage: "xmark.octagon.fill")
                    .font(.system(size: 12.5)).foregroundStyle(palette.dangerText)
            }
        }
    }

    // MARK: - Логика

    private func ipPillColor(_ res: IPCheckResult?) -> Color {
        guard let res else { return palette.idle }
        if res.error != nil { return palette.danger }
        if !res.warnings.isEmpty { return palette.warn }
        return res.info != nil ? palette.ok : palette.idle
    }

    private func ipPillText(_ res: IPCheckResult?, checking: Bool) -> String {
        if checking { return "проверяем…" }
        if res?.error != nil { return "ошибка" }
        if let i = res?.info {
            let f = Flag.emoji(i.country) ?? ""
            let s = [f, i.ip, i.city].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " ")
            return s.isEmpty ? "проверено" : s
        }
        return "не проверен"
    }

    private func probeDotColor(_ pr: Firewall.ProbeResult?) -> Color {
        guard draft.useFirewallLock else { return palette.idle }
        guard let pr else { return model.firewallHealth.isHealthy ? palette.ok : palette.warn }
        if !pr.loopbackOpen || !pr.udpBlocked || !pr.tcpBlocked || !pr.tcp6Blocked { return palette.danger }
        if !pr.verifiable { return palette.warn }
        return palette.ok
    }

    private var replacedSummary: String {
        var parts = ["IP и DNS (через встроенный прокси-мост)", "часовой пояс (TZ)", "язык и локаль", "данные профиля", "имя устройства (\(draft.effectiveDeviceName))"]
        if draft.useFirewallLock { parts.append("UDP/WebRTC и прямой трафик закрыты pf") }
        if draft.useIsolatedTemp { parts.append("TMPDIR") }
        if draft.useIsolatedXDG { parts.append("конфиги XDG") }
        if draft.useIsolatedHome { parts.append("отдельный HOME") }
        if draftEngine == .claude && draft.useIsolatedClaudeCode { parts.append("Claude Code (CLAUDE_CONFIG_DIR)") }
        if draftEngine == .codex && draft.useIsolatedCodexHome { parts.append("Codex (CODEX_HOME + файловые токены)") }
        if draftEngine == .antigravity { parts.append("AGY_DESKTOP_HOST_DIR") }
        if draft.useClaudeLinkRouting { parts.append("маршрутизация deep-ссылок входа") }
        return "Подменяется: " + parts.joined(separator: ", ") + "."
    }

    private func syncUnsavedState() {
        model.activeEditorID = draft.id
        model.hasUnsavedChanges = isDirty
        model.dirtyProfileName = draft.name
        model.saveCurrentDraft = { save() }
    }

    private func toggleRun() {
        if state.isActive {
            Task { await model.runtime.stop(draft.id) }
        } else {
            start()
        }
    }

    private func applyProxyString() {
        guard let p = ProxyStringParser.parse(proxyString) else {
            proxyHintText = "Не удалось разобрать строку прокси"
            return
        }
        if let t = p.type { draft.proxy.type = t }
        draft.proxy.host = p.host
        draft.proxy.port = p.port
        draft.proxy.username = p.username
        draft.proxy.password = p.password
        proxyString = ""
        let other: ProxyType = draft.proxy.type == .socks5 ? .http : .socks5
        proxyHintText = p.type == nil
            ? "Прокси применён к черновику. Тип не указан — проверяем \(draft.proxy.type.title), при несовпадении \(other.title)…"
            : "Прокси применён к черновику — проверяем…"
        // Проверка запускается всегда (даже без авто-региона): пользователь должен сразу видеть, работает ли прокси и куда он ведёт.
        let explicit = p.type != nil
        Task { await runProxyCheck(schemeExplicit: explicit) }
    }

    /// «Проверить IP» в карточке «Прокси»: неприменённая строка → разбор и проверка; иначе — проверка полей черновика.
    private func checkProxyFromCard() {
        if !proxyString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            applyProxyString()
            return
        }
        // Завершаем редактирование активного поля (хост/порт/логин/пароль), чтобы проверить введённое значение.
        NSApp.keyWindow?.makeFirstResponder(nil)
        Task { @MainActor in
            await runProxyCheck(schemeExplicit: true)
        }
    }

    private func runProxyCheck(schemeExplicit: Bool) async {
        draft.proxy.host = draft.proxy.host.trimmingCharacters(in: .whitespacesAndNewlines)
        draft.proxy.username = draft.proxy.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard draft.proxy.isComplete else {
            proxyHintText = "Укажите адрес и порт прокси (1–65535)"
            return
        }
        let id = draft.id
        let cfg = draft.proxy
        guard let result = await model.verifyProxy(for: id, proxy: cfg, password: cfg.password, schemeExplicit: schemeExplicit) else { return }
        // За время проверки пользователь мог сменить профиль или поля — применяем только к тем же параметрам.
        guard draft.id == id,
              draft.proxy.host == cfg.host, draft.proxy.port == cfg.port,
              draft.proxy.username == cfg.username, draft.proxy.password == cfg.password else { return }
        switch result {
        case .success(let v):
            var notes: [String] = []
            if v.type != draft.proxy.type {
                draft.proxy.type = v.type
                notes.append("тип определён автоматически — \(v.type.title)")
            }
            if let v6 = v.ipv6 { draft.ipv6Detected = v6 }
            if draft.autoFromProxy {
                let before = (draft.timezone, draft.locale)
                _ = CountryMap.apply(v.info, to: &draft)
                if before != (draft.timezone, draft.locale) {
                    notes.append("часовой пояс и язык подставлены по IP прокси")
                }
            }
            model.ipResults[id] = IPCheckResult.evaluate(info: v.info, profile: draft)
            proxyHintText = notes.isEmpty ? nil
                : "Проверено: " + notes.joined(separator: "; ") + (isDirty ? ". Нажмите «Сохранить»." : ".")
        case .failure:
            proxyHintText = nil
        }
    }

    /// 1 клик: часовой пояс, язык и место из IP прокси → в профиль (для ручного режима региона).
    private func applyRegion(from info: IPInfo) {
        let parts = CountryMap.apply(info, to: &draft)
        model.ipResults[draft.id] = IPCheckResult.evaluate(info: info, profile: draft)
        proxyHintText = "Регион применён: \(parts.joined(separator: ", ")). Нажмите «Сохранить»."
    }

    private var regionChipText: String {
        let info = model.ipResults[draft.id]?.info
        let cc = info?.country ?? draft.detectedCountry
        let city = info?.city ?? draft.detectedCity
        let place = RegionText.place(country: cc, city: city) ?? "Регион авто"
        let flag = Flag.emoji(cc).map { "\($0) " } ?? ""
        return "\(flag)\(place) · \(draft.timezone)"
    }

    /// Блок «Подмена региона и локации» в карточке «Прокси».
    private var spoofSummary: some View {
        let record = model.proxyChecks[draft.id]
        let liveState = record?.state ?? .idle
        let stale: Bool = {
            guard let record, record.state != .checking else { return false }
            return record.configKey != ProxyCheckRecord.key(draft.proxy)
        }()
        var state = liveState
        if stale, case .failure = liveState { state = .idle }
        let last = model.ipResults[draft.id]
        let fallback = last?.info.map {
            SpoofPreview(info: $0, ipv6: draft.ipv6Detected, checkedAt: last?.date, fromLastCheck: true)
        }
        let info: IPInfo? = {
            if case .success(let v) = state { return v.info }
            if case .idle = state { return fallback?.info }
            return nil
        }()
        var verifiedTZ: String?
        var verifiedLocale: String?
        if let info {
            verifiedTZ = info.timezone.flatMap { TimeZone(identifier: $0) != nil ? $0 : nil }
            verifiedLocale = info.country.map { CountryMap.locale(forCountry: $0) ?? CountryMap.fallbackLocale(country: $0.uppercased()) }
        }
        // В авто-режиме приложение получит пояс/язык страны IP (они подставляются при запуске), в ручном — значения профиля.
        let tz = draft.autoFromProxy ? (verifiedTZ ?? draft.timezone) : draft.timezone
        let loc = draft.autoFromProxy ? (verifiedLocale ?? draft.locale) : draft.locale
        let mismatch = (!draft.autoFromProxy && !stale) ? (info.map { IPCheckResult.evaluate(info: $0, profile: draft).warnings } ?? []) : []
        let applyAction: (() -> Void)? = info.map { i in { applyRegion(from: i) } }
        return ProxyCheckPanel(
            palette: palette,
            title: "Подмена региона и локации",
            state: state,
            fallback: (state == .idle) ? fallback : nil,
            timezone: tz,
            locale: loc,
            autoRegion: draft.autoFromProxy,
            stale: stale,
            mismatch: mismatch,
            idleHint: stale
                ? "Параметры прокси изменены — нажмите «Проверить IP», чтобы увидеть, под какую страну и город будет подменён профиль."
                : "Нажмите «Проверить IP» или вставьте строку прокси — Persona проверит его и покажет страну, город, IP, часовой пояс и язык, которые увидят сайты.",
            onRecheck: draft.proxy.isComplete ? { checkProxyFromCard() } : nil,
            onApplyRegion: mismatch.isEmpty ? nil : applyAction
        )
    }

    private func chooseBrowser() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.canChooseDirectories = false
        panel.message = "Выберите браузер на Chromium (Chrome, Brave, Edge…)"
        if panel.runModal() == .OK, let url = panel.url { draft.linkBrowserPath = url.path }
    }

    private func chooseApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.canChooseDirectories = false
        panel.message = "Выберите приложение (.app)"
        if panel.runModal() == .OK, let url = panel.url {
            guard let chosen = try? AppInfo.load(path: url.path) else {
                proxyHintText = "Выбранный бандл не содержит исполняемого приложения."
                return
            }
            if let existing = cachedAppInfo, !existing.bundleID.isEmpty, chosen.bundleID != existing.bundleID {
                proxyHintText = "Выберите то же приложение (\(existing.displayName)), либо создайте новый профиль."
                return
            }
            draft.appPath = url.path
            cachedAppInfo = chosen
        }
    }

    private func save() {
        NSApp.keyWindow?.makeFirstResponder(nil)
        if !proxyString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            applyProxyString()
        }
        draft.proxy.host = draft.proxy.host.trimmingCharacters(in: .whitespacesAndNewlines)
        draft.proxy.username = draft.proxy.username.trimmingCharacters(in: .whitespacesAndNewlines)
        draft.locale = draft.locale.trimmingCharacters(in: .whitespacesAndNewlines)
        if draft.locale.isEmpty { draft.locale = "en-US" }
        let trimmedName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        draft.name = trimmedName.isEmpty ? (cachedAppInfo?.displayName ?? AppCatalog.displayLabel(forAppPath: draft.appPath)) : trimmedName
        if !draft.proxy.host.isEmpty {
            draft.proxy.port = min(max(draft.proxy.port, 1), 65535)
        }
        model.saveAndApplyLive(draft)
        model.hasUnsavedChanges = false
        model.dirtyProfileName = draft.name
    }

    private func start() {
        save()
        model.requestStart(draft)
    }

    private func delete(removeData: Bool) {
        guard !state.isActive else { return }
        let id = draft.id
        model.hasUnsavedChanges = false
        if model.activeEditorID == id {
            model.saveCurrentDraft = nil
            model.activeEditorID = nil
        }
        model.ipResults.removeValue(forKey: id)
        model.forgetProxyCheck(id)
        model.store.delete(id, removeData: removeData)
        model.selection = model.store.profiles.first?.id
    }

    private func autodetect() async {
        detecting = true
        proxyHintText = nil
        defer { detecting = false }
        do {
            let r = try await model.autodetect(proxy: draft.proxy, password: draft.proxy.password)
            let parts = CountryMap.apply(r.info, to: &draft)
            model.ipResults[draft.id] = IPCheckResult.evaluate(info: r.info, profile: draft)
            let place = [r.info.city, r.info.country].compactMap { $0 }.joined(separator: ", ")
            proxyHintText = parts.isEmpty
                ? "Определено: \(place), но подобрать значения не удалось"
                : "Подобрано по IP (\(place)): \(parts.joined(separator: ", "))"
        } catch {
            proxyHintText = "Ошибка автоподбора: \(error.localizedDescription)"
        }
    }

    private func refreshUAPreview() async {
        guard draft.userAgent.mode == .preset, let app = try? AppInfo.load(path: draft.appPath) else {
            uaPreview = ""
            return
        }
        let v = await EngineVersionDetector.shared.versions(for: app)
        uaPreview = LaunchSpec.presetUserAgent(draft.userAgent.preset, app: app, versions: v)
    }

    private func buildCommand() async {
        guard let app = try? AppInfo.load(path: draft.appPath) else {
            command = ""
            leaks = []
            commandNote = "Приложение не найдено: \(draft.appPath)"
            return
        }
        let versions = draft.userAgent.mode == .preset ? await EngineVersionDetector.shared.versions(for: app) : EngineVersions()
        let ua = LaunchSpec.resolveUserAgent(profile: draft, app: app, versions: versions)
        leaks = LaunchSpec.knownLeaks(for: app, preset: draft.effectivePreset)
        let port = model.runtime.activePort(for: draft.id)
        let udd = LaunchSpec.engine(of: app) == .claude ? Paths.claudeDataDir(draft.id) : draft.dataDirectory
        let spec = LaunchSpec.make(profile: draft, localPort: port ?? 0, userDataDir: udd, app: app, userAgent: ua, createDirs: false)
        var text = spec.displayCommand()
        if port == nil { text = text.replacingOccurrences(of: "127.0.0.1:0", with: "127.0.0.1:<порт>") }
        command = text
    }
}

// MARK: - Выбор таймзоны

struct TimeZonePicker: View {
    @Binding var selection: String
    let palette: CRMPalette
    @LocalState private var open = false
    @LocalState private var query = ""

    private var filtered: [String] {
        let all = TimeZone.knownTimeZoneIdentifiers.sorted()
        let q = query.trimmingCharacters(in: .whitespaces)
        return q.isEmpty ? all : all.filter { $0.localizedCaseInsensitiveContains(q) }
    }

    private func offset(_ id: String) -> String {
        guard let tz = TimeZone(identifier: id) else { return "" }
        let s = tz.secondsFromGMT()
        return String(format: "UTC%+d:%02d", s / 3600, abs(s % 3600) / 60)
    }

    var body: some View {
        Button { open = true } label: {
            HStack {
                Text(selection).foregroundStyle(palette.fg)
                Text(offset(selection)).foregroundStyle(palette.muted)
                Spacer()
                Image(systemName: "chevron.up.chevron.down").font(.caption).foregroundStyle(palette.muted)
            }
        }
        .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
        .popover(isPresented: $open) {
            VStack(spacing: 8) {
                TextField("Поиск (например, London)", text: $query).textFieldStyle(.roundedBorder)
                List(filtered, id: \.self) { id in
                    Button {
                        selection = id
                        open = false
                    } label: {
                        HStack {
                            Text(id)
                            Spacer()
                            Text(offset(id)).foregroundStyle(.secondary)
                            if id == selection { Image(systemName: "checkmark") }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .frame(width: 360, height: 300)
            }
            .padding(12)
        }
    }
}

// MARK: - Баннер ошибки

private struct CRMErrorBanner: View {
    let message: String
    let palette: CRMPalette
    var onReinstallGuard: (() -> Void)? = nil
    let onClose: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduce
    @LocalState private var shakeX: CGFloat = 0

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(palette.danger)
                .font(.system(size: 16))
            VStack(alignment: .leading, spacing: 4) {
                Text(message.localizedCaseInsensitiveContains("kill switch") ? "Kill switch сработал" : "Не удалось запустить")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(palette.fg)
                Text(message)
                    .font(.system(size: 12.5))
                    .foregroundStyle(palette.fg.opacity(0.9))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    Button("Скопировать текст") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(message, forType: .string)
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(palette.muted)

                    if let onReinstallGuard {
                        Button("Восстановить защиту…", action: onReinstallGuard)
                            .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                    }
                }
                .padding(.top, 2)
            }
            Spacer(minLength: 8)
            Button(action: onClose) {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(palette.muted)
                    .frame(width: 24, height: 24)
            }
            .buttonStyle(.plain)
            .help("Скрыть")
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(palette.dangerBg))
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(palette.dangerBorder, lineWidth: 1))
        .offset(x: shakeX)
        .task(id: message) { await shake() }
    }

    private func shake() async {
        guard !reduce else { return }
        for x in Motion.shakeOffsets {
            withAnimation(Motion.shakeStep) { shakeX = x }
            try? await Task.sleep(for: .seconds(Motion.Duration.micro))
        }
    }
}
