import SwiftUI

/// Токены движения (transitions.dev), перенесённые в SwiftUI. Голых чисел в анимациях быть не должно.
enum Motion {
    enum Duration {
        static let stagger = 0.04
        static let micro = 0.08
        static let quick = 0.15
        static let fast = 0.25
        static let medium = 0.35
        static let slow = 0.40
        static let verySlow = 0.50
    }

    enum Distance {
        static let micro: CGFloat = 4
        static let small: CGFloat = 6
        static let base: CGFloat = 8
        static let medium: CGFloat = 12
        static let large: CGFloat = 30
    }

    enum Scale {
        static let modal: CGFloat = 0.96
        static let dropdown: CGFloat = 0.97
        static let tooltip: CGFloat = 0.98
        static let dropdownClose: CGFloat = 0.99
    }

    enum Blur {
        static let small: CGFloat = 2
        static let medium: CGFloat = 3
        static let large: CGFloat = 8
    }

    enum Curve {
        /// Кривая по умолчанию: открытие/закрытие, сдвиги, размеры, позиция.
        static func smoothOut(_ d: Double) -> Animation { .timingCurve(0.22, 1, 0.36, 1, duration: d) }
        /// Смена иконки/текста, проявление текста.
        static func inOut(_ d: Double) -> Animation { .easeInOut(duration: d) }
        /// Подсказки.
        static func out(_ d: Double) -> Animation { .easeOut(duration: d) }
        /// Шиммер, пульс, спиннер.
        static func linear(_ d: Double) -> Animation { .linear(duration: d) }
        /// Только появление бейджей.
        static func bounce(_ d: Double) -> Animation { .timingCurve(0.34, 1.36, 0.64, 1, duration: d) }
    }

    // MARK: - готовые анимации

    static var tab: Animation { Curve.smoothOut(Duration.fast) }
    static var accordion: Animation { Curve.smoothOut(Duration.fast) }
    static var iconSwap: Animation { Curve.inOut(Duration.fast) }
    static var textSwap: Animation { Curve.inOut(Duration.quick) }
    static var panelOpen: Animation { Curve.smoothOut(Duration.slow) }
    static var panelClose: Animation { Curve.smoothOut(Duration.medium) }
    static var badgeIn: Animation { Curve.bounce(Duration.fast) }
    static var badgeOut: Animation { Curve.smoothOut(Duration.quick) }
    static var hint: Animation { Curve.out(Duration.quick) }
    static var shakeStep: Animation { Curve.linear(Duration.micro) }
    static var pulse: Animation { Curve.linear(Duration.verySlow).repeatForever(autoreverses: true) }
    /// Амплитуды встряхивания ошибки (pt).
    static let shakeOffsets: [CGFloat] = [Distance.base, -Distance.base, Distance.small, -Distance.small, 0]

    // MARK: - переходы

    enum Kind {
        case panel      // баннер/панель: сдвиг+блюр только на входе, открытие slow, закрытие medium
        case page       // смена вкладки: сдвиг+блюр на входе, симметрично fast
        case reveal     // аккордеон: прозрачность, fast
        case swap       // смена текста/иконки: блюр+прозрачность
        case badge      // появление бейджа: bounce на входе
    }

    static func transition(_ kind: Kind, reduce: Bool) -> AnyTransition {
        switch kind {
        case .panel:
            let enter: AnyTransition = reduce ? .opacity : .modifier(
                active: Shift(blur: Blur.small, dy: -Distance.medium, opacity: 0), identity: Shift())
            return .asymmetric(insertion: enter.animation(panelOpen), removal: AnyTransition.opacity.animation(panelClose))
        case .page:
            let enter: AnyTransition = reduce ? .opacity : .modifier(
                active: Shift(blur: Blur.medium, dy: Distance.base, opacity: 0), identity: Shift())
            return .asymmetric(insertion: enter.animation(tab), removal: AnyTransition.opacity.animation(tab))
        case .reveal:
            return AnyTransition.opacity.animation(accordion)
        case .swap:
            let t: AnyTransition = reduce ? .opacity : .modifier(
                active: Shift(blur: Blur.small, dy: 0, opacity: 0), identity: Shift())
            return t.animation(textSwap)
        case .badge:
            let enter: AnyTransition = reduce ? .opacity : AnyTransition.scale(scale: Scale.modal).combined(with: .opacity)
            return .asymmetric(insertion: enter.animation(badgeIn), removal: AnyTransition.opacity.animation(badgeOut))
        }
    }

    struct Shift: ViewModifier {
        var blur: CGFloat = 0
        var dy: CGFloat = 0
        var opacity: Double = 1
        func body(content: Content) -> some View {
            content.blur(radius: blur).offset(y: dy).opacity(opacity)
        }
    }
}

private struct MotionTransitionModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduce
    let kind: Motion.Kind
    func body(content: Content) -> some View {
        content.transition(Motion.transition(kind, reduce: reduce))
    }
}

extension View {
    /// Переход по токенам; при «Уменьшить движение» остаётся только прозрачность.
    func motionTransition(_ kind: Motion.Kind) -> some View {
        modifier(MotionTransitionModifier(kind: kind))
    }
}

/// Текст, который при смене значения плавно проявляется (блюр + прозрачность).
struct SwapText: View {
    let text: String
    var body: some View {
        ZStack(alignment: .leading) {
            Text(text)
                .id(text)
                .motionTransition(.swap)
        }
        .animation(Motion.textSwap, value: text)
    }
}
