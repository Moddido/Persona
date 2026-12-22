import AppKit
import SwiftUI

/// Выбор обычного браузера: сюда Persona передаёт все ссылки, которые пришли не из профилей.
struct FallbackBrowserPicker: View {
    let palette: CRMPalette
    private var model: AppModel { AppModel.shared }

    var body: some View {
        HStack(spacing: 8) {
            Label("Обычные ссылки открывать в", systemImage: "safari")
                .foregroundStyle(palette.fg)
                .lineLimit(1)
            Spacer(minLength: 8)
            Menu(LinkRouter.browserName(model.fallbackBrowser)) {
                ForEach(model.browserCandidates, id: \.path) { url in
                    Button(LinkRouter.browserName(url)) { model.chooseFallbackBrowser(url) }
                }
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
        }
    }
}

/// Под тумблером перехвата: выбор обычного браузера либо объяснение, что ссылки забрал другой браузер.
struct LinkRoutingDetails: View {
    let palette: CRMPalette
    private var model: AppModel { AppModel.shared }

    var body: some View {
        if model.linkRouting {
            FallbackBrowserPicker(palette: palette)
        } else if model.linkRoutingLost {
            VStack(alignment: .leading, spacing: 4) {
                Text("Перехват отключился: ссылки забрал другой браузер. Включите его снова.")
                    .font(.caption).foregroundStyle(palette.warnText)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Больше не перехватывать") { Task { await model.setLinkRouting(false) } }
                    .buttonStyle(.link).font(.caption)
                    .disabled(model.linkRoutingBusy)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
