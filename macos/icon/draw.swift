// Рисует иконку приложения: swift icon/draw.swift выход.png
import AppKit

let size = 1024
let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
                    space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
func rgb(_ r: Int, _ g: Int, _ b: Int, _ a: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat(r) / 255, green: CGFloat(g) / 255, blue: CGFloat(b) / 255, alpha: a)
}
func gradient(_ colors: [CGColor]) -> CGGradient {
    CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB)!, colors: colors as CFArray, locations: nil)!
}
func rounded(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, _ r: CGFloat) -> CGPath {
    CGPath(roundedRect: CGRect(x: x, y: y, width: w, height: h), cornerWidth: r, cornerHeight: r, transform: nil)
}

// Подложка по сетке иконок macOS: 824 пункта с полями по 100.
let plate = rounded(100, 100, 824, 824, 185)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: rgb(0, 0, 0, 0.3))
ctx.addPath(plate); ctx.setFillColor(rgb(200, 20, 30)); ctx.fillPath()
ctx.restoreGState()
ctx.saveGState()
ctx.addPath(plate); ctx.clip()
ctx.drawLinearGradient(gradient([rgb(255, 150, 30), rgb(205, 12, 32)]),
                       start: CGPoint(x: 800, y: 924), end: CGPoint(x: 260, y: 100), options: [])
ctx.restoreGState()

// Ключ: головка — корона, ниже стержень и бородка.
let key = CGMutablePath()
let crown = CGMutablePath()
crown.addLines(between: [
    CGPoint(x: 332, y: 520), CGPoint(x: 292, y: 742), CGPoint(x: 418, y: 646), CGPoint(x: 512, y: 796),
    CGPoint(x: 606, y: 646), CGPoint(x: 732, y: 742), CGPoint(x: 692, y: 520),
])
crown.closeSubpath()
key.addPath(crown)
for (x, y) in [(292, 754), (512, 812), (732, 754)] as [(CGFloat, CGFloat)] {
    key.addEllipse(in: CGRect(x: x - 34, y: y - 34, width: 68, height: 68))
}
key.addPath(rounded(332, 436, 360, 58, 18))
key.addPath(rounded(472, 196, 80, 250, 24))
key.addPath(rounded(530, 212, 124, 58, 14))
key.addPath(rounded(530, 308, 92, 58, 14))

ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -8), blur: 18, color: rgb(90, 0, 10, 0.45))
ctx.beginTransparencyLayer(auxiliaryInfo: nil)
ctx.setFillColor(rgb(255, 255, 255)); ctx.setStrokeColor(rgb(255, 255, 255))
ctx.setLineJoin(.round); ctx.setLineWidth(20)
ctx.addPath(crown); ctx.strokePath()
ctx.addPath(key); ctx.fillPath(using: .winding)
ctx.endTransparencyLayer()
ctx.restoreGState()

let png = NSBitmapImageRep(cgImage: ctx.makeImage()!).representation(using: .png, properties: [:])!
try! png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
