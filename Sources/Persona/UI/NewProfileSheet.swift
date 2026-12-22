import AppKit
import PersonaProxy
import SwiftUI
import UniformTypeIdentifiers

struct NewProfileSheet: View {
    let palette: CRMPalette
    @Environment(\.dismiss) private var dismiss
    private var model: AppModel { AppModel.shared }

    @LocalState private var discovered: [DiscoveredApp] = []
    @LocalState private var selectedAppPath: String = ""
    @LocalState private var name: String = ""
    @LocalState private var nameEditedByUser = false
    @LocalState private var proxyString: String = ""
    @LocalState private var preset: IsolationPreset = .maximum
    @LocalState private var validationError: String?
    /// Живая проверка прокси: состояние, ключ строки, для которой оно получено, и текущая задача (для отмены устаревших).
    @LocalState private var proxyCheck: ProxyCheckState = .idle
    @LocalState private var proxyCheckKey: String?
    @LocalState private var proxyCheckTask: Task<Void, Never>?

    private var selectedInfo: AppInfo? {
        guard !selectedAppPath.isEmpty else { return nil }
        return try? AppInfo.load(path: selectedAppPath)
    }

    private var isNativeUnsupported: Bool {
        guard let info = selectedInfo else { return false }
        return LaunchSpec.engine(of: info) == .nativeUnsupported
    }

    private var parsedProxy: ParsedProxy? {
        ProxyStringParser.parse(proxyString)
    }

    private var modeDescription: String {
        switch preset {
        case .minimal:
            return "Минимальный: без правил pf и без прав администратора. Трафик идёт через встроенный прокси-мост, данные и TZ/локаль изолированы. Совместим с любым VPN."
        case .maximum:
            return "Максимальный: полная изоляция (APFS-копия, блокировка прямого трафика через pf, kill switch при смене страны, строгий DNS). Потребует 1 раз настроить pf и включить перехват ссылок."
        case .custom:
            return "Кастомный: настройка каждого параметра изоляции, сети, IPv6, User-Agent и окружения вручную во вкладке «Настройки»."
        }
    }

    private var sheetHeight: CGFloat {
        let visibleH = NSApp.keyWindow?.screen?.visibleFrame.height
            ?? NSScreen.main?.visibleFrame.height
            ?? 780
        return max(440, min(660, floor(visibleH - 130)))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Новый профиль")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(palette.fg)
                Text("Выберите приложение — оно фиксируется за профилем. Прокси и режим защиты можно менять позже.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(palette.muted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 24)
            .padding(.top, 20)
            .padding(.bottom, 14)

            Rectangle().fill(palette.stroke).frame(height: 1)

            ScrollView(.vertical, showsIndicators: true) {
                VStack(alignment: .leading, spacing: 0) {
                    CRMSectionLabel("Приложение", palette: palette)
                        .padding(.bottom, 8)

                    HStack(spacing: 8) {
                        ForEach(discovered) { item in
                            appTile(
                                title: item.label,
                                path: item.path,
                                subtitle: item.installed ? (item.isNativeUnsupported ? "Неподдерж." : nil) : "Не найд.",
                                selected: item.path != nil && item.path == selectedAppPath,
                                disabled: !item.installed
                            ) {
                                if let p = item.path {
                                    selectApp(path: p, suggestedLabel: item.label)
                                }
                            }
                        }
                        let isCustomSelected = !selectedAppPath.isEmpty && !discovered.contains(where: { $0.path == selectedAppPath })
                        appTile(
                            title: "Другое…",
                            path: isCustomSelected ? selectedAppPath : nil,
                            subtitle: "Выбрать .app",
                            selected: isCustomSelected,
                            disabled: false,
                            customSymbol: isCustomSelected ? nil : "folder.badge.plus"
                        ) {
                            chooseCustomApp()
                        }
                    }

                    if !selectedAppPath.isEmpty {
                        Text(selectedAppPath)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(palette.muted)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .padding(.top, 7)
                    }

                    if isNativeUnsupported {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(palette.warn)
                            Text("Это нативное Swift-приложение без поддержки --proxy-server и --user-data-dir. Для прокси выберите Electron-версию Codex.app, Claude.app или Antigravity.app.")
                                .font(.system(size: 12))
                                .foregroundStyle(palette.warnText)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.warnBg))
                        .padding(.top, 8)
                    }

                    CRMFieldLabel("Название", palette: palette)
                        .padding(.top, 14)
                        .padding(.bottom, 5)
                    CRMInputBox(palette: palette) {
                        TextField("Например, Claude · 1", text: Binding(
                            get: { name },
                            set: { newVal in
                                name = newVal
                                nameEditedByUser = !newVal.trimmingCharacters(in: .whitespaces).isEmpty
                            }
                        ))
                        .textFieldStyle(.plain)
                        .foregroundStyle(palette.fg)
                    }

                    CRMFieldLabel("Прокси (необязательно)", palette: palette)
                        .padding(.top, 12)
                        .padding(.bottom, 5)
                    HStack(spacing: 8) {
                        CRMInputBox(palette: palette) {
                            TextField("socks5://user:pass@host:port или host:port:user:pass", text: $proxyString)
                                .textFieldStyle(.plain)
                                .font(.system(size: 12.5, design: .monospaced))
                                .foregroundStyle(palette.fg)
                                .onSubmit { scheduleProxyCheck(immediate: true) }
                        }
                        Button(proxyCheck == .checking ? "Проверка…" : "Проверить") {
                            scheduleProxyCheck(immediate: true)
                        }
                        .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
                        .disabled(parsedProxy == nil || proxyCheck == .checking)
                    }

                    if !proxyString.trimmingCharacters(in: .whitespaces).isEmpty {
                        if let p = parsedProxy {
                            Text(recognizedLine(p))
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.muted)
                                .padding(.top, 5)
                        } else {
                            Text("Строка прокси не распознана — исправьте или очистите поле")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.warnText)
                                .padding(.top, 5)
                        }
                    }

                    if parsedProxy != nil {
                        ProxyCheckPanel(
                            palette: palette,
                            title: "Подмена для профиля",
                            state: currentProxyCheck,
                            timezone: previewTimezone,
                            locale: previewLocale,
                            autoRegion: true,
                            idleHint: "Проверка запустится автоматически через полсекунды после ввода. Persona подключится через прокси и покажет страну, город и IP, под которые будет подменён профиль.",
                            onRecheck: { scheduleProxyCheck(immediate: true) }
                        )
                        .padding(.top, 8)
                        .motionTransition(.reveal)
                    }

                    CRMSectionLabel("Режим защиты", palette: palette)
                        .padding(.top, 18)
                        .padding(.bottom, 8)

                    CRMModeSlider(selection: $preset, palette: palette, showSubtitles: false)

                    Text(modeDescription)
                        .font(.system(size: 12))
                        .foregroundStyle(palette.muted)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 7)

                    if preset == .maximum && !model.firewallHealth.isHealthy {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "lock.shield")
                                .font(.system(size: 13))
                                .foregroundStyle(palette.warn)
                            Text("Перед первым запуском этого профиля Persona откроет мастер настройки защиты (pf, нейтральное имя Mac и перехват ссылок). Приложение не запустится, пока защита не активна.")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.warnText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.warnBg))
                        .padding(.top, 10)
                    }

                    if let err = validationError {
                        Text(err)
                            .font(.system(size: 12))
                            .foregroundStyle(palette.dangerText)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.dangerBg))
                            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(palette.dangerBorder, lineWidth: 1))
                            .padding(.top, 12)
                    }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 16)
            }

            Rectangle().fill(palette.stroke).frame(height: 1)

            HStack(spacing: 8) {
                Spacer()
                Button("Отмена") { dismiss() }
                    .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
                    .keyboardShortcut(.cancelAction)
                Button("Создать профиль") { create() }
                    .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
                    .disabled(selectedAppPath.isEmpty || isNativeUnsupported)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
        }
        .frame(width: 680, height: sheetHeight)
        .background(palette.bg)
        .onChange(of: proxyString) { _, _ in
            validationError = nil
            scheduleProxyCheck(immediate: false)
        }
        .onDisappear {
            proxyCheckTask?.cancel()
            proxyCheckTask = nil
        }
        .onChange(of: name) { _, _ in
            validationError = nil
        }
        .onAppear {
            discovered = AppCatalog.discoverInstalled()
            if selectedAppPath.isEmpty,
               let first = discovered.first(where: { $0.installed && !$0.isNativeUnsupported }),
               let p = first.path {
                selectApp(path: p, suggestedLabel: first.label)
            } else if selectedAppPath.isEmpty {
                name = uniqueDefaultName(label: "Профиль")
            }
            let env = ProcessInfo.processInfo.environment
            if env["PERSONA_SNAPSHOT"] != nil, let envMode = env["PERSONA_SNAPSHOT_MODE"]?.lowercased() {
                switch envMode {
                case "minimal": preset = .minimal
                case "custom": preset = .custom
                default: preset = .maximum
                }
            }
            if env["PERSONA_SNAPSHOT"] != nil, let demo = env["PERSONA_SNAPSHOT_PROXY_DEMO"]?.lowercased() {
                applySnapshotDemo(demo)
            }
        }
    }

    private func appTile(
        title: String,
        path: String?,
        subtitle: String?,
        selected: Bool,
        disabled: Bool,
        customSymbol: String? = nil,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(spacing: 6) {
                if let path {
                    Image(nsImage: AppIconCache.icon(forAppPath: path))
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 30, height: 30)
                } else if let customSymbol {
                    Image(systemName: customSymbol)
                        .font(.system(size: 22, weight: .regular))
                        .foregroundStyle(palette.muted)
                        .frame(width: 30, height: 30)
                } else {
                    Image(systemName: "app.dashed")
                        .font(.system(size: 22))
                        .foregroundStyle(palette.idle)
                        .frame(width: 30, height: 30)
                }
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(disabled ? palette.muted : palette.fg)
                    .lineLimit(1)
                if let subtitle {
                    Text(subtitle)
                        .font(.system(size: 10.5))
                        .foregroundStyle(palette.muted)
                        .lineLimit(1)
                } else {
                    Text(" ")
                        .font(.system(size: 10.5))
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .padding(.horizontal, 6)
            .background(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .fill(selected ? palette.selectedBg : palette.inputBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .strokeBorder(selected ? palette.fg.opacity(0.6) : palette.stroke, lineWidth: selected ? 1.5 : 1)
            )
            .opacity(disabled ? 0.45 : 1.0)
            .contentShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
    }

    private func uniqueDefaultName(label: String) -> String {
        let existing = Set(model.store.profiles.map { $0.name.lowercased() })
        var n = 1
        while existing.contains("\(label) · \(n)".lowercased()) {
            n += 1
        }
        return "\(label) · \(n)"
    }

    private func selectApp(path: String, suggestedLabel: String) {
        selectedAppPath = path
        validationError = nil
        if !nameEditedByUser {
            name = uniqueDefaultName(label: suggestedLabel)
        }
    }

    private func chooseCustomApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.canChooseDirectories = false
        panel.message = "Выберите Electron/Chromium-приложение (.app)"
        if panel.runModal() == .OK, let url = panel.url {
            guard let info = try? AppInfo.load(path: url.path) else {
                validationError = "Выбранный бандл не содержит исполняемого приложения."
                return
            }
            selectApp(path: url.path, suggestedLabel: info.displayName)
        }
    }

    // MARK: - Живая проверка прокси

    private static func checkKey(_ p: ParsedProxy) -> String {
        var cfg = ProxyConfig(type: p.type ?? .socks5, host: p.host, port: p.port, username: p.username)
        cfg.password = p.password
        return "\(p.type == nil ? "auto" : "explicit")|" + ProxyCheckRecord.key(cfg)
    }

    /// Состояние проверки только для текущей строки (результат для старой строки не показываем).
    private var currentProxyCheck: ProxyCheckState {
        guard let p = parsedProxy, proxyCheckKey == Self.checkKey(p) else { return .idle }
        return proxyCheck
    }

    private var currentVerification: ProxyVerification? {
        if case .success(let v) = currentProxyCheck { return v }
        return nil
    }

    private var previewTimezone: String {
        currentVerification?.timezone ?? Profile().timezone
    }

    private var previewLocale: String {
        currentVerification?.suggestedLocale ?? Profile().locale
    }

    private func recognizedLine(_ p: ParsedProxy) -> String {
        let auth = p.username.isEmpty ? "без пароля" : "с логином"
        let proto: String
        if let t = p.type {
            proto = t.title
        } else if let v = currentVerification {
            proto = "\(v.type.title) (тип не указан — определён проверкой)"
        } else {
            proto = "тип не указан — проверим SOCKS5 и HTTP"
        }
        return "Распознано: \(proto) · \(p.host):\(p.port) · \(auth)"
    }

    /// Дебаунс ~500 мс после ввода/вставки (immediate — по кнопке/Enter); устаревшие проверки отменяются.
    private func scheduleProxyCheck(immediate: Bool) {
        proxyCheckTask?.cancel()
        proxyCheckTask = nil
        guard let p = parsedProxy else {
            proxyCheck = .idle
            proxyCheckKey = nil
            return
        }
        let key = Self.checkKey(p)
        if !immediate, proxyCheckKey == key, proxyCheck != .idle { return }
        var cfg = ProxyConfig(type: p.type ?? .socks5, host: p.host, port: p.port, username: p.username)
        cfg.password = p.password
        let password = p.password
        let explicit = p.type != nil
        proxyCheckTask = Task { @MainActor in
            if !immediate {
                try? await Task.sleep(for: .milliseconds(500))
                if Task.isCancelled { return }
            }
            proxyCheckKey = key
            proxyCheck = .checking
            let result = await ProxyVerifier.verify(proxy: cfg, password: password, schemeExplicit: explicit)
            if Task.isCancelled { return }
            switch result {
            case .success(let v): proxyCheck = .success(v)
            case .failure(let f): proxyCheck = f.code == .cancelled ? .idle : .failure(f)
            }
        }
    }

    private func applySnapshotDemo(_ demo: String) {
        proxyString = "203.0.113.10:1080:demo:demo"
        proxyCheckKey = parsedProxy.map(Self.checkKey)
        switch demo {
        case "failure":
            proxyCheck = .failure(ProxyVerifyFailure(
                code: .auth, message: "Неверный логин или пароль SOCKS5 (код 1) (пробовали SOCKS5 и HTTP; лучший ответ — SOCKS5)",
                hint: ProxyError(.auth, "").friendlyHint, triedTypes: [.socks5, .http]))
        case "checking":
            proxyCheck = .checking
        default:
            proxyCheck = .success(ProxyVerification(
                type: .http, protocolSwitched: true, handshakeMs: 184,
                info: IPInfo(ip: "203.0.113.42", city: "Berlin", region: "Land Berlin", country: "DE",
                             timezone: "Europe/Berlin", org: "AS64500 Example Networks GmbH", latencyMs: 212, source: "ipinfo.io"),
                ipv6: false))
        }
    }

    private func create() {
        validationError = nil
        guard !selectedAppPath.isEmpty, let _ = try? AppInfo.load(path: selectedAppPath) else {
            validationError = "Выберите существующее приложение."
            return
        }
        guard !isNativeUnsupported else {
            validationError = "Выбрано неподдерживаемое нативное приложение."
            return
        }
        var p = Profile()
        p.id = UUID()
        p.appPath = selectedAppPath
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        p.name = cleanName.isEmpty ? "\(AppCatalog.displayLabel(forAppPath: selectedAppPath)) · \(model.store.profiles.count + 1)" : cleanName
        p.applyPreset(preset)

        let rawProxy = proxyString.trimmingCharacters(in: .whitespacesAndNewlines)
        var pendingCheck: (cfg: ProxyConfig, explicit: Bool)?
        if !rawProxy.isEmpty {
            if let parsed = ProxyStringParser.parse(rawProxy) {
                p.proxy = ProxyConfig(type: parsed.type ?? .socks5, host: parsed.host, port: parsed.port, username: parsed.username)
                p.proxy.password = parsed.password
                if let v = currentVerification {
                    // Сохраняем то, что показала проверка: рабочий протокол, пояс, язык, место и IPv6.
                    p.proxy.type = v.type
                    if p.autoFromProxy { _ = CountryMap.apply(v.info, to: &p) }
                    if let v6 = v.ipv6 { p.ipv6Detected = v6 }
                    model.ipResults[p.id] = IPCheckResult.evaluate(info: v.info, profile: p)
                    var keyed = p.proxy
                    keyed.password = parsed.password
                    model.proxyChecks[p.id] = ProxyCheckRecord(state: .success(v), configKey: ProxyCheckRecord.key(keyed))
                } else if case .failure(let f) = currentProxyCheck {
                    var keyed = p.proxy
                    keyed.password = parsed.password
                    model.proxyChecks[p.id] = ProxyCheckRecord(state: .failure(f), configKey: ProxyCheckRecord.key(keyed))
                } else {
                    // Проверка ещё не завершилась — доведём её в фоне и применим результат к сохранённому профилю.
                    pendingCheck = (p.proxy, parsed.type != nil)
                }
            } else {
                validationError = "Не удалось разобрать строку прокси. Проверьте формат или оставьте поле пустым."
                return
            }
        }

        proxyCheckTask?.cancel()
        proxyCheckTask = nil
        model.store.upsert(p)
        model.selection = p.id
        model.tab = .settings
        if let pending = pendingCheck {
            let id = p.id
            let m = model
            Task { @MainActor in
                if case .success(let v)? = await m.verifyProxy(for: id, proxy: pending.cfg, password: pending.cfg.password,
                                                                schemeExplicit: pending.explicit) {
                    m.adoptVerification(v, forStoredProfile: id)
                }
            }
        }
        dismiss()
    }
}
