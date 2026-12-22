// Фон окна установки Persona.dmg: swift make-dmg-background.swift <выходная папка>
// Рисует background.png (640×400) и background@2x.png. Раскладка совпадает с make-dmg.sh.
import AppKit

let W: CGFloat = 640, H: CGFloat = 400
let appX: CGFloat = 170, appsX: CGFloat = 470, iconY: CGFloat = 175   // центры иконок (от верхнего края)
let out = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : ".")

func render(scale: CGFloat) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(W * scale), pixelsHigh: Int(H * scale),
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: W, height: H)
    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = ctx
    // Верхний левый угол — начало координат, как в Finder.
    let t = NSAffineTransform(); t.translateX(by: 0, yBy: H); t.scaleX(by: 1, yBy: -1); t.concat()

    // Мягкий светлый градиент + лёгкое свечение по центру.
    NSGradient(colors: [NSColor(srgbRed: 0.975, green: 0.978, blue: 0.99, alpha: 1),
                        NSColor(srgbRed: 0.915, green: 0.928, blue: 0.955, alpha: 1)])!
        .draw(in: NSRect(x: 0, y: 0, width: W, height: H), angle: 90)
    NSGradient(colors: [NSColor(srgbRed: 0.40, green: 0.55, blue: 1, alpha: 0.10), .clear])!
        .draw(fromCenter: NSPoint(x: W / 2, y: iconY), radius: 0, toCenter: NSPoint(x: W / 2, y: iconY), radius: 260, options: [])

    func text(_ s: String, size: CGFloat, weight: NSFont.Weight, color: NSColor, y: CGFloat) {
        let p = NSMutableParagraphStyle(); p.alignment = .center
        let a: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: size, weight: weight),
                                                .foregroundColor: color, .paragraphStyle: p]
        let str = NSAttributedString(string: s, attributes: a)
        let h = str.size().height
        // текст рисуем в обычной (не перевёрнутой) системе координат
        NSGraphicsContext.saveGraphicsState()
        let f = NSAffineTransform(); f.translateX(by: 0, yBy: y + h); f.scaleX(by: 1, yBy: -1); f.concat()
        str.draw(in: NSRect(x: 0, y: 0, width: W, height: h))
        NSGraphicsContext.restoreGraphicsState()
    }
    text("Перетащите Persona в «Программы»", size: 19, weight: .semibold,
         color: NSColor(srgbRed: 0.11, green: 0.12, blue: 0.15, alpha: 1), y: 34)
    text("Только Mac на Apple Silicon · macOS 14 и новее", size: 11, weight: .regular,
         color: NSColor(srgbRed: 0.42, green: 0.44, blue: 0.50, alpha: 1), y: H - 30)

    // Стрелка между иконками: пунктирное тело + наконечник.
    let accent = NSColor(srgbRed: 0.24, green: 0.47, blue: 0.96, alpha: 0.85)
    let x0 = appX + 82, x1 = appsX - 82
    let body = NSBezierPath()
    body.move(to: NSPoint(x: x0, y: iconY)); body.line(to: NSPoint(x: x1 - 10, y: iconY))
    body.lineWidth = 3; body.lineCapStyle = .round
    body.setLineDash([2, 9], count: 2, phase: 0)
    accent.setStroke(); body.stroke()
    let head = NSBezierPath()
    head.move(to: NSPoint(x: x1 - 14, y: iconY - 9)); head.line(to: NSPoint(x: x1, y: iconY))
    head.line(to: NSPoint(x: x1 - 14, y: iconY + 9))
    head.lineWidth = 3; head.lineCapStyle = .round; head.lineJoinStyle = .round
    head.stroke()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
try render(scale: 1).write(to: out.appendingPathComponent("background.png"))
try render(scale: 2).write(to: out.appendingPathComponent("background@2x.png"))
