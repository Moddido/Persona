import AppKit
import SwiftUI

struct SetupSheet: View {
    let palette: CRMPalette
    @Environment(\.dismiss) private var dismiss
    private var model: AppModel { AppModel.shared }

    @LocalState private var actionTriggered = false

    private var pendingProfile: Profile? {
        guard let id = model.pendingLaunchProfileID else { return nil }
        return model.store.profile(id: id)
    }

    private var isDegraded: Bool {
        if case .degraded = model.firewallHealth { return true }
        return false
    }

    private var pfRequiredForPending: Bool {
        pendingProfile?.useFirewallLock ?? true
    }

    private var pfReadyForRun: Bool {
        guard let p = pendingProfile else { return model.firewallHealth.isHealthy }
        return !model.needsFirewallSetup(for: p)
    }

    private var headerTitle: String {
        isDegraded ? "Восстановите защиту перед запуском" : "Настройка защиты перед запуском"
    }

    private var sheetHeight: CGFloat {
        let visibleH = NSApp.keyWindow?.screen?.visibleFrame.height
            ?? NSScreen.main?.visibleFrame.height
            ?? 780
        return max(440, min(580, floor(visibleH - 130)))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(isDegraded ? palette.dangerBg : palette.primaryBg)
                        .overlay(
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .strokeBorder(isDegraded ? palette.dangerBorder : palette.stroke, lineWidth: 1)
                        )
                    Image(systemName: isDegraded ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(isDegraded ? palette.danger : palette.primaryFg)
                }
                .frame(width: 40, height: 40)

                VStack(alignment: .leading, spacing: 4) {
                    Text(headerTitle)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(palette.fg)
                    Text("Сделайте базовую настройку один раз до открытия профилей, чтобы исключить утечки IP, имени Mac и ссылок входа. Регион, язык и часовой пояс профиля применяются автоматически до запуска приложения.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(palette.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 20)
            .padding(.bottom, 14)

            Rectangle().fill(palette.stroke).frame(height: 1)

            ScrollView(.vertical, showsIndicators: true) {
                VStack(alignment: .leading, spacing: 0) {
                    if let p = pendingProfile {
                        HStack(spacing: 8) {
                            Image(nsImage: AppIconCache.icon(forAppPath: p.appPath))
                                .resizable()
                                .interpolation(.high)
                                .frame(width: 18, height: 18)
                            Text("Ожидает запуска: \(p.name) · \(p.effectivePreset.title)")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(palette.fg)
                            Spacer()
                            if p.useFirewallLock && !model.firewallHealth.isHealthy {
                                CRMPill(palette: palette, horizontalPadding: 8, verticalPadding: 3) {
                                    Text("Запуск заблокирован")
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(palette.dangerText)
                                }
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(palette.badgeBg))
                        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.stroke, lineWidth: 1))
                        .padding(.bottom, 14)
                    }

                    VStack(spacing: 10) {
                        firewallStepCard
                        hostnameStepCard
                        linkRoutingStepCard
                    }

                    if let p = pendingProfile, !p.useFirewallLock && !model.firewallHealth.isHealthy {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "info.circle.fill")
                                .font(.system(size: 13))
                                .foregroundStyle(palette.warn)
                            Text("Профиль в режиме «Минимальный» работает без pf: браузерная сеть идёт через прокси, но фоновые модули (например автообновление) не блокируются файрволом. Для полной изоляции выберите «Максимальный» и настройте pf.")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.warnText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.warnBg))
                        .padding(.top, 12)
                    }

                    if actionTriggered, let evt = model.runtime.lastEvent, !evt.isEmpty {
                        HStack(spacing: 7) {
                            Image(systemName: "info.circle")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.muted)
                            Text(evt)
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.muted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.top, 10)
                    }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 16)
            }

            Rectangle().fill(palette.stroke).frame(height: 1)

            HStack(spacing: 8) {
                Spacer()
                Button(pendingProfile != nil ? "Отмена" : "Настроить позже") {
                    model.pendingLaunchProfileID = nil
                    dismiss()
                }
                .buttonStyle(CRMSecondaryButtonStyle(palette: palette))
                .keyboardShortcut(.cancelAction)

                primaryFooterButton
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
        }
        .frame(width: 580, height: sheetHeight)
        .background(palette.bg)
        .onAppear {
            model.refreshFirewallStatus()
            model.refreshHostName()
            model.refreshLinkRouting()
        }
    }

    // MARK: - Шаги

    private var firewallStepCard: some View {
        let info: (dot: Color, text: String, btnTitle: String?, isProbe: Bool) = {
            if model.firewallBusy {
                return (palette.warn, model.firewallBusyLabel ?? "Применяем правила pf и persona-gate…", nil, false)
            }
            switch model.firewallHealth {
            case .active:
                return (palette.ok, "Активно · прямой TCP, UDP и IPv6 трафик заблокирован", nil, false)
            case .notInstalled:
                return (palette.danger, "Не настроена — нужна 1 раз (потребуется пароль администратора)", "Настроить защиту…", false)
            case .degraded(let reason):
                return (palette.danger, "Требует восстановления: \(reason)", "Восстановить защиту…", false)
            case .unverifiable(let reason):
                return (palette.warn, "Не проверена: \(reason)", "Проверить", true)
            }
        }()

        let badgeText = pfRequiredForPending ? "Обязательно" : "Опционально"
        let badgeColor = (pfRequiredForPending && !model.firewallHealth.isHealthy) ? palette.dangerText : palette.muted

        return stepCard(
            title: "Шаг 1 · Файрвол pf и шлюз persona-gate",
            badgeText: badgeText,
            badgeColor: badgeColor,
            dot: info.dot,
            detail: info.text,
            busy: model.firewallBusy,
            buttonTitle: info.btnTitle,
            primaryButton: !model.firewallHealth.isHealthy && !info.isProbe
        ) {
            actionTriggered = true
            Task {
                if info.isProbe {
                    await model.probeFirewall()
                } else {
                    await model.setupFirewall()
                }
            }
        }
    }

    private var hostnameStepCard: some View {
        let neutral = model.macHostNameIsNeutral
        let detail = neutral
            ? "Нейтральное имя (\(model.macHostName)) — личные данные не светятся"
            : "Сейчас «\(model.macHostName)» — видно Claude и локальным процессам"
        return stepCard(
            title: "Шаг 2 · Нейтральное имя Mac (os.hostname)",
            badgeText: "Опционально",
            badgeColor: palette.muted,
            dot: neutral ? palette.ok : palette.warn,
            detail: detail,
            busy: model.hostNameBusy,
            buttonTitle: neutral ? nil : "Сделать нейтральным",
            primaryButton: false
        ) {
            actionTriggered = true
            Task { await model.setNeutralMacHostName() }
        }
    }

    private var linkRoutingStepCard: some View {
        let on = model.linkRouting
        let regular = LinkRouter.browserName(model.fallbackBrowser)
        let detail = on
            ? "Включён · ссылки из профилей идут в браузер профиля, обычные — в «\(regular)»"
            : (model.linkRoutingLost
                ? "Отключился: ссылки забрал другой браузер. Ссылки входа откроются в нём с реальным IP"
                : "Выключен: ссылки входа откроются в вашем браузере с реальным IP. macOS попросит сделать Persona браузером по умолчанию, обычные ссылки останутся в вашем браузере")
        return stepCard(
            title: "Шаг 3 · Перехват ссылок входа (OAuth)",
            badgeText: "Опционально",
            badgeColor: palette.muted,
            dot: on ? palette.ok : palette.warn,
            detail: detail,
            busy: model.linkRoutingBusy,
            buttonTitle: on ? nil : "Включить перехват",
            primaryButton: false
        ) {
            actionTriggered = true
            Task { await model.setLinkRouting(true) }
        }
    }

    private func stepCard(
        title: String,
        badgeText: String,
        badgeColor: Color,
        dot: Color,
        detail: String,
        busy: Bool,
        buttonTitle: String?,
        primaryButton: Bool,
        action: @escaping () -> Void
    ) -> some View {
        CRMCard(palette: palette, padding: 14) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.fg)
                        CRMPill(palette: palette, horizontalPadding: 8, verticalPadding: 2) {
                            Text(badgeText)
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(badgeColor)
                        }
                    }

                    HStack(alignment: .center, spacing: 7) {
                        if busy {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Circle()
                                .fill(dot)
                                .frame(width: 8, height: 8)
                        }
                        Text(detail)
                            .font(.system(size: 12))
                            .foregroundStyle(palette.muted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                Spacer(minLength: 8)

                if let buttonTitle {
                    if primaryButton {
                        Button(buttonTitle, action: action)
                            .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
                            .disabled(busy)
                    } else {
                        Button(buttonTitle, action: action)
                            .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                            .disabled(busy)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var primaryFooterButton: some View {
        if let p = pendingProfile {
            if model.needsFirewallSetup(for: p) {
                let isProbe: Bool = {
                    if case .unverifiable = model.firewallHealth { return true }
                    return false
                }()
                Button(isProbe ? "Проверить защиту…" : (isDegraded ? "Восстановить защиту (pf)…" : "Настроить защиту (pf)…")) {
                    actionTriggered = true
                    Task {
                        if isProbe {
                            await model.probeFirewall()
                        } else {
                            await model.setupFirewall()
                        }
                    }
                }
                .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
                .disabled(model.firewallBusy)
            } else {
                Button("Запустить «\(p.name)»") {
                    model.completeSetupAndLaunchPending()
                }
                .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
                .disabled(!pfReadyForRun)
            }
        } else if !model.firewallHealth.isHealthy {
            let isProbe: Bool = {
                if case .unverifiable = model.firewallHealth { return true }
                return false
            }()
            Button(isProbe ? "Проверить защиту…" : (isDegraded ? "Восстановить защиту…" : "Настроить защиту…")) {
                actionTriggered = true
                Task {
                    if isProbe {
                        await model.probeFirewall()
                    } else {
                        await model.setupFirewall()
                    }
                }
            }
            .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
            .disabled(model.firewallBusy)
        } else {
            Button("Готово — перейти к профилям") {
                model.markSetupCompleted()
                dismiss()
            }
            .buttonStyle(CRMPrimaryButtonStyle(palette: palette))
        }
    }
}
