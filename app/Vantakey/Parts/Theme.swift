import SwiftUI

extension Color {
    /// Color always carries meaning here, and never stands alone without words.
    static let ground = Color(hex: 0x07080D)
    static let panel = Color(hex: 0x121823)
    static let line = Color(hex: 0x202A37)
    static let ink = Color(hex: 0xE9F1F2)
    static let quiet = Color(hex: 0xA9BAC1)
    static let quantum = Color(hex: 0x4DF3DC)
    static let quantumInk = Color(hex: 0x04110F)
    static let classic = Color(hex: 0xFFB238)
    static let danger = Color(hex: 0xFF5A7A)
    static let split = Color(hex: 0xFF3F8E)
    static let dim = Color(hex: 0x1B2532)

    init(hex: UInt32) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: 1
        )
    }
}

extension Font {
    static func display(_ size: CGFloat, relativeTo style: Font.TextStyle = .title) -> Font {
        .custom("ChakraPetch-Bold", size: size, relativeTo: style)
    }

    static func reading(_ size: CGFloat = 16, relativeTo style: Font.TextStyle = .body) -> Font {
        .custom("IBMPlexSans-Regular", size: size, relativeTo: style)
    }

    static func strong(_ size: CGFloat = 16, relativeTo style: Font.TextStyle = .body) -> Font {
        .custom("IBMPlexSans-SemiBold", size: size, relativeTo: style)
    }
}

/// A panel with its top left and bottom right corners cut off.
struct CutCorner: Shape {
    var cut: CGFloat = 14
    var topLeft = true

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX + (topLeft ? cut : 0), y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY - cut))
        path.addLine(to: CGPoint(x: rect.maxX - cut, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.minY + (topLeft ? cut : 0)))
        path.closeSubpath()
        return path
    }
}

struct MainButtonStyle: ButtonStyle {
    var fill: Color = .quantum
    var ink: Color = .quantumInk
    @Environment(\.isEnabled) var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.display(18, relativeTo: .headline))
            .foregroundStyle(ink)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, minHeight: 52)
            .background(fill)
            .clipShape(CutCorner())
            .contentShape(Rectangle())
            .opacity(!isEnabled ? 0.4 : configuration.isPressed ? 0.75 : 1)
    }
}
