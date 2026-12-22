import PersonaProxy
import SwiftUI

/// Что показать в карточке подмены: живая проверка или последняя известная проверка IP.
struct SpoofPreview: Equatable {
    var info: IPInfo
    var type: ProxyType?
    var protocolSwitched = false
    var latencyMs: Int?
    var ipv6: Bool?
    var checkedAt: Date?
    /// Данные взяты из последней проверки IP, а не из живой проверки прокси.
    var fromLastCheck = false

    init(info: IPInfo, type: ProxyType? = nil, protocolSwitched: Bool = false, latencyMs: Int? = nil,
         ipv6: Bool? = nil, checkedAt: Date? = nil, fromLastCheck: Bool = false) {
        self.info = info
        self.type = type
        self.protocolSwitched = protocolSwitched
        self.latencyMs = latencyMs
        self.ipv6 = ipv6
        self.checkedAt = checkedAt
        self.fromLastCheck = fromLastCheck
    }

    init(_ v: ProxyVerification) {
        self.init(info: v.info, type: v.type, protocolSwitched: v.protocolSwitched,
                  latencyMs: v.handshakeMs, ipv6: v.ipv6, checkedAt: v.checkedAt)
    }
}

/// Карточка «Подмена для профиля»: статус проверки прокси + страна/город/IP/провайдер + пояс и язык, которые увидит приложение.
struct ProxyCheckPanel: View {
    let palette: CRMPalette
    var title = "Подмена для профиля"
    let state: ProxyCheckState
    var fallback: SpoofPreview?
    /// Часовой пояс и язык, которые получит приложение профиля.
    let timezone: String
    let locale: String
    var autoRegion = true
    var stale = false
    var mismatch: [String] = []
    var idleHint = "Вставьте или введите прокси — Persona сразу проверит его и покажет страну, город и IP, под которые будет подменён профиль."
    var onRecheck: (() -> Void)?
    var onApplyRegion: (() -> Void)?

    var body: some View {
        Group {
            switch state {
            case .checking:
                checkingView
            case .failure(let f):
                failureView(f)
            case .success(let v):
                previewView(SpoofPreview(v))
            case .idle:
                if let fallback {
                    previewView(fallback)
                } else {
                    idleView
                }
            }
        }
        .animation(Motion.panelOpen, value: state)
    }

    // MARK: - Состояния

    private var checkingView: some View {
        HStack(spacing: 10) {
            ProgressView().controlSize(.small)
            VStack(alignment: .leading, spacing: 2) {
                Text("Проверяем прокси…")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(palette.fg)
                Text("Подключение и тип (SOCKS5/HTTP) → выходной IP, страна и город → часовой пояс → IPv6")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.muted)
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(box(fill: palette.inputBg, stroke: palette.inputStroke))
    }

    private func failureView(_ f: ProxyVerifyFailure) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "xmark.octagon.fill")
                    .foregroundStyle(palette.danger)
                Text("Прокси не работает")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(palette.dangerText)
                Spacer()
                if let onRecheck {
                    Button("Проверить снова", action: onRecheck)
                        .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                }
            }
            Text(f.message)
                .font(.system(size: 12))
                .foregroundStyle(palette.fg)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            if let hint = f.hint, !hint.isEmpty {
                Text(hint)
                    .font(.system(size: 12))
                    .foregroundStyle(palette.dangerText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text("Пока прокси не работает, регион и язык не подменятся, а приложение профиля останется без сети: весь его трафик идёт только через этот прокси.")
                .font(.system(size: 11.5))
                .foregroundStyle(palette.muted)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(box(fill: palette.dangerBg, stroke: palette.dangerBorder))
    }

    private var idleView: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "globe")
                    .foregroundStyle(palette.muted)
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(palette.fg)
                Spacer()
                if let onRecheck {
                    Button("Проверить", action: onRecheck)
                        .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                }
            }
            Text(idleHint)
                .font(.system(size: 12))
                .foregroundStyle(palette.muted)
                .fixedSize(horizontal: false, vertical: true)
            Text("Сейчас в профиле: \(timezone) · \(locale)")
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(palette.muted)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(box(fill: palette.inputBg, stroke: palette.inputStroke))
    }

    private func previewView(_ p: SpoofPreview) -> some View {
        let info = p.info
        let place = RegionText.place(country: info.country, city: info.city) ?? "Регион не определён"
        let ip = info.ip ?? "—"
        let ipKind = ip.contains(":") ? "IPv6" : "IPv4"
        let tzLine = [timezone, RegionText.utcOffset(timezone), RegionText.localTime(timezone).map { "сейчас \($0)" }]
            .compactMap { $0 }.joined(separator: " · ")
        let langLine = [locale, RegionText.language(locale)].compactMap { $0 }.joined(separator: " · ")

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                statusCapsule(p)
                if let t = p.type {
                    CRMChip(text: p.protocolSwitched ? "\(t.title) · определён автоматически" : t.title, palette: palette)
                }
                if let ms = p.latencyMs {
                    CRMChip(text: "\(ms) мс", palette: palette, systemImage: "bolt.horizontal")
                }
                Spacer(minLength: 4)
                if let onRecheck {
                    Button("Проверить снова", action: onRecheck)
                        .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                }
            }

            HStack(alignment: .center, spacing: 12) {
                Text(Flag.emoji(info.country) ?? "🌐")
                    .font(.system(size: 30))
                    .frame(width: 42, height: 42)
                    .background(Circle().fill(palette.badgeBg))
                    .overlay(Circle().strokeBorder(palette.stroke, lineWidth: 1))
                VStack(alignment: .leading, spacing: 2) {
                    Text(place)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(palette.fg)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Text(p.fromLastCheck ? "\(title) — по последней проверке IP" : "\(title): так сайты и приложение увидят этот профиль")
                        .font(.system(size: 11.5))
                        .foregroundStyle(palette.muted)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.top, 12)

            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                row("Внешний IP", "\(ip) · \(ipKind)", mono: true)
                row("IPv6 у прокси", p.ipv6.map { $0 ? "есть" : "нет (IPv6 будет закрыт)" } ?? "не определено")
                if let org = info.org, !org.isEmpty {
                    row("Провайдер", org)
                }
                if let region = info.region, !region.isEmpty, region != info.city {
                    row("Регион", region)
                }
                row("Часовой пояс", tzLine, mono: true)
                row("Язык", langLine, mono: true)
            }
            .padding(.top, 12)

            if stale {
                Label("Параметры прокси изменены после проверки — нажмите «Проверить IP», чтобы обновить подмену.", systemImage: "arrow.triangle.2.circlepath")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.warnText)
                    .padding(.top, 10)
            }

            if !mismatch.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(mismatch, id: \.self) { w in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(palette.warn)
                            Text(w)
                                .font(.system(size: 12))
                                .foregroundStyle(palette.warnText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if let onApplyRegion {
                        HStack {
                            Text("Часовой пояс и язык профиля не совпадают со страной прокси — сайты это заметят.")
                                .font(.system(size: 11.5))
                                .foregroundStyle(palette.muted)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer()
                            Button("Применить регион", action: onApplyRegion)
                                .buttonStyle(CRMSecondaryButtonStyle(palette: palette, small: true))
                        }
                    }
                }
                .padding(10)
                .background(box(fill: palette.warnBg, stroke: palette.warn.opacity(0.35)))
                .padding(.top, 10)
            } else if !stale {
                Text(autoRegion
                     ? "Часовой пояс и язык подставляются автоматически по IP прокси при каждом запуске."
                     : "Часовой пояс и язык заданы вручную и согласованы со страной IP.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(palette.muted)
                    .padding(.top, 10)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(box(fill: palette.inputBg, stroke: palette.inputStroke))
    }

    // MARK: - Детали

    @ViewBuilder
    private func row(_ label: String, _ value: String, mono: Bool = false) -> some View {
        GridRow {
            Text(label)
                .font(.system(size: 12))
                .foregroundStyle(palette.muted)
                .gridColumnAlignment(.leading)
            Text(value)
                .font(.system(size: 12.5, design: mono ? .monospaced : .default))
                .foregroundStyle(palette.fg)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
    }

    private func statusCapsule(_ p: SpoofPreview) -> some View {
        let ok = !stale && mismatch.isEmpty
        let fg = ok ? palette.okText : palette.warnText
        let bg = ok ? palette.okBg : palette.warnBg
        let text = p.fromLastCheck ? "IP проверен" : "Прокси работает"
        return HStack(spacing: 6) {
            Circle().fill(ok ? palette.ok : palette.warn).frame(width: 7, height: 7)
            Text(text)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(fg)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(Capsule().fill(bg))
    }

    private func box(fill: Color, stroke: Color) -> some View {
        RoundedRectangle(cornerRadius: 11, style: .continuous)
            .fill(fill)
            .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(stroke, lineWidth: 1))
    }
}
