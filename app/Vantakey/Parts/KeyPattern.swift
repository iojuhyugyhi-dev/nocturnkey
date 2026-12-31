import SwiftUI

/// The ring pattern drawn from a key's fingerprint. It helps people recognize a
/// key at a glance. It is never offered as proof: that is what checking is for.
struct KeyPattern: View {
    /// At least 12 bytes of the fingerprint.
    var bytes: [UInt8]
    var color: Color = .quantum
    var split: Color? = .split
    var dim: Color = .dim

    var body: some View {
        Canvas { context, size in
            guard bytes.count >= 12 else { return }
            let scale = min(size.width, size.height) / 184
            let center = CGPoint(x: size.width / 2, y: size.height / 2)
            let ring = StrokeStyle(lineWidth: 7 * scale)
            let lit = rings(lit: true, center: center, scale: scale)

            context.stroke(rings(lit: false, center: center, scale: scale), with: .color(dim), style: ring)
            if let split {
                var shifted = context
                shifted.translateBy(x: -1.8 * scale, y: 0.8 * scale)
                shifted.opacity = 0.85
                shifted.stroke(lit, with: .color(split), style: ring)
            }
            context.stroke(lit, with: .color(color), style: ring)

            let heart = core(center: center, scale: scale)
            context.fill(heart, with: .color(Color(hex: 0x0D222B)))
            context.stroke(heart, with: .color(.ink), lineWidth: 2.4 * scale)
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityHidden(true)
    }

    private func rings(lit: Bool, center: CGPoint, scale: CGFloat) -> Path {
        let radii: [CGFloat] = [82, 68, 54]
        let step = 2 * Double.pi / 16
        // Built with Core Graphics, because a SwiftUI path joins neighboring arcs
        // with thin lines that show up as spikes.
        let path = CGMutablePath()
        for (ring, radius) in radii.enumerated() {
            let gap = 0.05 + Double(ring) * 0.02
            for part in 0..<16 {
                let bit = (bytes[ring * 2 + part / 8] >> UInt8(part % 8)) & 1
                guard (bit == 1) == lit else { continue }
                let start = Double(part) * step + gap
                let end = Double(part + 1) * step - gap
                let piece = CGMutablePath()
                piece.addArc(center: center, radius: radius * scale, startAngle: start, endAngle: end, clockwise: false)
                path.addPath(piece)
            }
        }
        return Path(path)
    }

    private func core(center: CGPoint, scale: CGFloat) -> Path {
        let sides = 3 + Int(bytes[7] % 4)
        var path = Path()
        for corner in 0..<sides {
            let angle = -Double.pi / 2 + Double(corner) * 2 * Double.pi / Double(sides)
            let spot = point(center, 24 * scale, angle)
            if corner == 0 {
                path.move(to: spot)
            } else {
                path.addLine(to: spot)
            }
        }
        path.closeSubpath()
        return path
    }

    private func point(_ center: CGPoint, _ radius: CGFloat, _ angle: Double) -> CGPoint {
        CGPoint(x: center.x + radius * CGFloat(cos(angle)), y: center.y + radius * CGFloat(sin(angle)))
    }
}
