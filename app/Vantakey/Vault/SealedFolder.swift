import CryptoKit
import Foundation

/// A folder where every file is sealed to this iPhone's Secure Enclave. The
/// files are left out of backups and can't be read while the iPhone is locked.
struct SealedFolder {
    enum Failure: Error {
        case notSaved
        case stillThere
    }

    var name: String
    /// Goes into the file names, so a file of one kind can't pass for another.
    var label: String
    var lock = DeviceLock()

    func readAll() throws -> (items: [Data], unreadable: Int) {
        var items: [Data] = []
        var unreadable = 0
        let files = try FileManager.default.contentsOfDirectory(at: folder(), includingPropertiesForKeys: nil)
        for file in files where file.pathExtension == "vault" {
            do {
                items.append(try lock.open(Data(contentsOf: file), name: file.deletingPathExtension().lastPathComponent))
            } catch {
                unreadable += 1
            }
        }
        return (items, unreadable)
    }

    /// Saves, and reads it back to be sure.
    func write(_ data: Data, id: String) throws {
        let name = fileName(id)
        let file = try folder().appending(path: name + ".vault")
        try lock.seal(data, name: name).write(to: file, options: [.atomic, .completeFileProtection])
        guard try lock.open(Data(contentsOf: file), name: name) == data else { throw Failure.notSaved }
    }

    func delete(_ id: String) throws {
        let file = try folder().appending(path: fileName(id) + ".vault")
        if FileManager.default.fileExists(atPath: file.path) {
            try FileManager.default.removeItem(at: file)
        }
    }

    /// Deletes every file in here.
    func destroy() throws {
        let place = try folder()
        try FileManager.default.removeItem(at: place)
        guard !FileManager.default.fileExists(atPath: place.path) else { throw Failure.stillThere }
    }

    /// The file's name doesn't give away whose key it is.
    private func fileName(_ id: String) -> String {
        SHA256.hash(data: Data("\(label) \(id)".utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func folder() throws -> URL {
        let files = FileManager.default
        let support = try files.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        var folder = support.appending(path: name, directoryHint: .isDirectory)
        if !files.fileExists(atPath: folder.path) {
            try files.createDirectory(
                at: folder,
                withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.complete]
            )
        }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        return folder
    }
}
