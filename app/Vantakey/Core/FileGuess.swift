import Foundation

/// What a file seems to be, going by how it starts. Filenames are never sent
/// along, so this is how an opened file gets its ending back.
struct FileGuess: Equatable {
    enum Kind {
        case photo, animation, video, sound, document, text, other
    }

    var kind: Kind
    var ending: String?

    /// Photos that `PhotoCleaner` can make a clean copy of.
    var canBeCleaned: Bool { kind == .photo }

    init(_ data: Data) {
        (kind, ending) = Self.look(at: data)
    }

    var title: String {
        switch kind {
        case .photo: "Photo"
        case .animation: "Animation"
        case .video: "Video"
        case .sound: "Sound"
        case .document: "Document"
        case .text: "Text"
        case .other: "File"
        }
    }

    var symbol: String {
        switch kind {
        case .photo, .animation: "photo"
        case .video: "film"
        case .sound: "waveform"
        case .document, .text: "doc.text"
        case .other: "doc"
        }
    }

    private static func look(at data: Data) -> (Kind, String?) {
        let start = [UInt8](data.prefix(16))
        func has(_ bytes: [UInt8], at place: Int = 0) -> Bool {
            start.count >= place + bytes.count && Array(start[place..<place + bytes.count]) == bytes
        }
        func says(_ word: String, at place: Int = 0) -> Bool { has(Array(word.utf8), at: place) }

        if has([0xFF, 0xD8, 0xFF]) { return (.photo, "jpg") }
        if has([0x89, 0x50, 0x4E, 0x47]) { return (.photo, "png") }
        if says("GIF8") { return (.animation, "gif") }
        if says("RIFF"), says("WEBP", at: 8) { return (.animation, "webp") }
        if says("RIFF"), says("WAVE", at: 8) { return (.sound, "wav") }
        if says("ID3") || has([0xFF, 0xFB]) { return (.sound, "mp3") }
        if says("ftyp", at: 4) {
            for brand in ["heic", "heix", "mif1", "heim", "heis"] where says(brand, at: 8) { return (.photo, "heic") }
            if says("M4A ", at: 8) { return (.sound, "m4a") }
            return (.video, says("qt  ", at: 8) ? "mov" : "mp4")
        }
        if says("%PDF") { return (.document, "pdf") }
        if says("{\\rtf") { return (.document, "rtf") }
        if has([0x50, 0x4B, 0x03, 0x04]) {
            // Office files are zip files. The list of what's inside is at the end.
            let list = data.suffix(64 * 1024)
            for (folder, ending) in [("word/document", "docx"), ("xl/workbook", "xlsx"), ("ppt/presentation", "pptx")]
            where list.range(of: Data(folder.utf8)) != nil {
                return (.document, ending)
            }
            return (.other, "zip")
        }
        // Reading a huge file as text just to name it would take too long.
        return data.count <= 2 * 1024 * 1024 && plainText(data) != nil ? (.text, "txt") : (.other, nil)
    }

    /// The text, if that's all there is.
    static func plainText(_ data: Data) -> String? {
        guard !data.contains(0) else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
