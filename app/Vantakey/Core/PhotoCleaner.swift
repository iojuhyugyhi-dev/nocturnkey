import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

/// Makes a new copy of a photo with nothing in it but the picture. Location,
/// time, camera and edits all live next to the picture, so they stay behind.
enum PhotoCleaner {
    enum Failure: Error {
        case unreadable
    }

    static func clean(_ data: Data) throws -> Data {
        let quick = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(data as CFData, quick),
              let facts = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = facts[kCGImagePropertyPixelWidth] as? Int,
              let height = facts[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0, width * height <= 120_000_000
        else { throw Failure.unreadable }

        // The way the camera was held is stored next to the picture too, so turn
        // the picture itself.
        let whole = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: max(width, height),
        ] as CFDictionary
        guard let picture = CGImageSourceCreateThumbnailAtIndex(source, 0, whole) else { throw Failure.unreadable }

        let isPNG = CGImageSourceGetType(source) as String? == UTType.png.identifier
        let alpha: CGImageAlphaInfo = isPNG ? .premultipliedLast : .noneSkipLast
        guard let colors = CGColorSpace(name: CGColorSpace.sRGB),
              let canvas = CGContext(
                  data: nil, width: picture.width, height: picture.height, bitsPerComponent: 8,
                  bytesPerRow: 0, space: colors, bitmapInfo: alpha.rawValue
              )
        else { throw Failure.unreadable }
        canvas.draw(picture, in: CGRect(x: 0, y: 0, width: picture.width, height: picture.height))

        let out = NSMutableData()
        let type = isPNG ? UTType.png : UTType.jpeg
        guard let clean = canvas.makeImage(),
              let writer = CGImageDestinationCreateWithData(out, type.identifier as CFString, 1, nil)
        else { throw Failure.unreadable }
        CGImageDestinationAddImage(writer, clean, [kCGImageDestinationLossyCompressionQuality: 0.9] as CFDictionary)
        guard CGImageDestinationFinalize(writer) else { throw Failure.unreadable }
        return out as Data
    }

    /// A copy that is small enough to show.
    static func preview(_ data: Data, side: Int = 1600) throws -> CGImage {
        let options = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: side,
        ] as CFDictionary
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let picture = CGImageSourceCreateThumbnailAtIndex(source, 0, options)
        else { throw Failure.unreadable }
        return picture
    }

    /// Everything stored next to the picture that could say where, when or by
    /// whom it was made.
    static func leftovers(in data: Data) -> [String] {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let facts = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        else { return ["unreadable"] }
        var found: [String] = []
        for (key, name) in [
            (kCGImagePropertyGPSDictionary, "location"),
            (kCGImagePropertyMakerAppleDictionary, "Apple details"),
            (kCGImagePropertyIPTCDictionary, "caption"),
        ] where facts[key] != nil {
            found.append(name)
        }
        let exif = facts[kCGImagePropertyExifDictionary] as? [CFString: Any] ?? [:]
        let tiff = facts[kCGImagePropertyTIFFDictionary] as? [CFString: Any] ?? [:]
        if exif[kCGImagePropertyExifDateTimeOriginal] != nil || tiff[kCGImagePropertyTIFFDateTime] != nil {
            found.append("time")
        }
        if tiff[kCGImagePropertyTIFFModel] != nil || tiff[kCGImagePropertyTIFFMake] != nil
            || exif[kCGImagePropertyExifLensModel] != nil {
            found.append("camera")
        }
        if let words = CGImageSourceCopyMetadataAtIndex(source, 0, nil),
           let tags = CGImageMetadataCopyTags(words) as? [CGImageMetadataTag] {
            let harmless: Set<String> = [
                "ColorSpace", "PixelXDimension", "PixelYDimension", "Orientation", "ResolutionUnit",
                "XResolution", "YResolution", "InterlaceType",
            ]
            for tag in tags {
                guard let name = CGImageMetadataTagCopyName(tag) as String?, !harmless.contains(name) else { continue }
                found.append(name)
            }
        }
        return found
    }
}
