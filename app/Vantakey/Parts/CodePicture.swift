import CoreGraphics
import Foundation

/// Turns the squares of a QR code into a small picture, one pixel each, with
/// the white border that cameras need.
enum CodePicture {
    private static let border = 4

    static func make(_ code: (width: Int, squares: Data)) throws -> CGImage {
        let side = code.width + 2 * border
        let squares = [UInt8](code.squares)
        guard squares.count == code.width * code.width else { throw EngineError.engineFailed }
        var pixels = [UInt8](repeating: 255, count: side * side)
        for y in 0..<code.width {
            for x in 0..<code.width where squares[y * code.width + x] == 1 {
                pixels[(y + border) * side + x + border] = 0
            }
        }
        guard let provider = CGDataProvider(data: Data(pixels) as CFData),
              let picture = CGImage(
                  width: side,
                  height: side,
                  bitsPerComponent: 8,
                  bitsPerPixel: 8,
                  bytesPerRow: side,
                  space: CGColorSpaceCreateDeviceGray(),
                  bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
                  provider: provider,
                  decode: nil,
                  shouldInterpolate: false,
                  intent: .defaultIntent
              )
        else { throw EngineError.engineFailed }
        return picture
    }
}
