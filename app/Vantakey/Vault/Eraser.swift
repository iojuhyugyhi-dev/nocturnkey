import Foundation

/// Removes everything the app has ever stored.
struct Eraser {
    struct Outcome: Equatable {
        /// Without the lock, the files on this iPhone are noise.
        var isLockGone = false
        var areFilesGone = false
        var isCloudGone = false
        /// iCloud and the user's other devices had copies, which they delete
        /// when they next hear from this iPhone.
        var hadCloudCopies = false

        var isComplete: Bool { isLockGone && areFilesGone && isCloudGone }
    }

    var lock = DeviceLock()
    var folders = [Vault().folder, ContactStore().folder]
    var cloud = Vault().cloud
    var small = [Keychain(service: "com.thejoshcook.vantakey.settings", synced: false)]
    var face = FaceUnlock()

    /// Never stops halfway: each part is tried, even when another one fails.
    func run() -> Outcome {
        var outcome = Outcome()
        // The lock goes first. From here on the files can't be opened, not even
        // if the battery dies before they are deleted.
        outcome.isLockGone = attempt { try lock.destroy() }
        let isFaceGone = attempt { try face.deleteAll() }
        let areSmallGone = small.map { keychain in attempt { try keychain.deleteAll() } }.allSatisfy { $0 }
        let areFoldersGone = folders.map { folder in attempt { try folder.destroy() } }.allSatisfy { $0 }
        outcome.areFilesGone = isFaceGone && areSmallGone && areFoldersGone
        // Not being able to tell counts as having had them.
        outcome.hadCloudCopies = (try? cloud.readAll().isEmpty) != true
        outcome.isCloudGone = attempt {
            try cloud.deleteAll()
            guard try cloud.readAll().isEmpty else { throw SealedFolder.Failure.stillThere }
        }
        return outcome
    }

    private func attempt(_ work: () throws -> Void) -> Bool {
        do {
            try work()
            return true
        } catch {
            return false
        }
    }
}

/// Copies that iOS makes when a file is saved or handed over.
enum Leftovers {
    /// Normally, a file that another app handed over within the last hour stays.
    /// It may have arrived this second, and `AppModel.opened` deletes it once it
    /// has been read.
    static func clear(all: Bool = false) {
        let files = FileManager.default
        let temporary = files.temporaryDirectory
        for file in contents(of: temporary) where !isInbox(file) {
            try? files.removeItem(at: file)
        }
        var inboxes = contents(of: temporary).filter(isInbox)
        if let documents = files.urls(for: .documentDirectory, in: .userDomainMask).first {
            inboxes.append(documents.appending(path: "Inbox", directoryHint: .isDirectory))
        }
        for file in inboxes.flatMap(contents) where all || isOld(file) {
            try? files.removeItem(at: file)
        }
    }

    /// iOS puts files from other apps in a folder with this kind of name.
    static func isInbox(_ folder: URL) -> Bool {
        folder.lastPathComponent.hasSuffix("Inbox")
    }

    private static func contents(of folder: URL) -> [URL] {
        (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
    }

    private static func isOld(_ file: URL) -> Bool {
        let values = try? file.resourceValues(forKeys: [.addedToDirectoryDateKey])
        guard let arrived = values?.addedToDirectoryDate else { return false }
        return Date().timeIntervalSince(arrived) > 3600
    }
}
