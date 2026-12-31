import CoreGraphics
import CoreImage
import Foundation
import ImageIO
import UniformTypeIdentifiers

/// Checks of the parts that aren't in the engine: storage, the moving code and
/// clean photos. They use names of their own, so they never touch real keys.
enum VaultCheck {
    struct Problem: Error {
        let note: String
        init(_ note: String) { self.note = note }
    }

    static let titles = [
        "This iPhone's lock", "Storing a key on this iPhone", "Storing a key in iCloud Keychain",
        "Storing a contact", "Moving code", "Cleaning a photo", "Erasing everything",
    ]

    static func run(_ index: Int) -> (passed: Bool, note: String) {
        do {
            switch index {
            case 0: return (true, try lockCheck())
            case 1: return (true, try storeCheck(.device))
            case 2: return (true, try storeCheck(.cloud))
            case 3: return (true, try contactCheck())
            case 4: return (true, try movingCheck())
            case 5: return (true, try photoCheck())
            default: return (true, try eraseCheck())
            }
        } catch let problem as Problem {
            return (false, problem.note)
        } catch let failure as Keychain.Failure {
            return (false, "Keychain error \(failure.code)")
        } catch {
            return (false, String(describing: error))
        }
    }

    private static func lockCheck() throws -> String {
        let lock = DeviceLock(account: "check-lock")
        try lock.destroy()
        defer { try? lock.destroy() }
        let secret = Data("The records are ready.".utf8)
        let sealed = try lock.seal(secret, name: "a")
        guard try lock.open(sealed, name: "a") == secret else { throw Problem("Came back different") }
        guard (try? lock.open(sealed, name: "b")) == nil else { throw Problem("Opened under the wrong name") }
        for place in [0, 5, 700, 1100, sealed.count - 1] {
            var bad = sealed
            bad[place] ^= 1
            guard (try? lock.open(bad, name: "a")) == nil else { throw Problem("Opened after a change") }
        }
        try lock.destroy()
        _ = try lock.seal(secret, name: "a")
        guard (try? lock.open(sealed, name: "a")) == nil else { throw Problem("Opened after the lock was destroyed") }
        #if targetEnvironment(simulator)
        return "Works. The simulator has no Secure Enclave, so run this on an iPhone too."
        #else
        return "Held in the Secure Enclave"
        #endif
    }

    private static func storeCheck(_ place: KeyPlace) throws -> String {
        let vault = Vault(
            folder: SealedFolder(name: "VaultCheck", label: "Check", lock: DeviceLock(account: "check-store")),
            cloud: Keychain(service: "com.thejoshcook.vantakey.check", synced: true)
        )
        let password = Data("velvet orbit cactus ninety lamp".utf8)
        let made = try Engine.makeKey(name: "Check", password: password, kind: .quantumResistant)
        let id = try Engine.inspect(made.publicKey).fingerprint
        defer {
            try? vault.delete(id)
            try? vault.folder.lock.destroy()
        }
        var key = StoredKey(
            id: id,
            secret: made.secret,
            publicKey: made.publicKey,
            emergencyNotice: try Engine.retire(made.secret, password: password, planned: false),
            added: Date(timeIntervalSince1970: 1_800_000_000),
            place: place
        )
        try vault.save(key)
        guard try vault.load().keys == [key] else { throw Problem("Came back different") }
        try Engine.checkPassword(password, for: key.secret)
        // Move it to the other place and back.
        key.place = place == .device ? .cloud : .device
        try vault.save(key)
        guard try vault.load().keys == [key] else { throw Problem("Lost when it was moved") }
        try vault.delete(id)
        guard try vault.load().keys.isEmpty else { throw Problem("Still there after deleting") }
        return "Saved, read, moved and deleted"
    }

    private static func contactCheck() throws -> String {
        let store = ContactStore(
            folder: SealedFolder(name: "ContactCheck", label: "Check", lock: DeviceLock(account: "check-contact"))
        )
        let password = Data("velvet orbit cactus ninety lamp".utf8)
        let made = try Engine.makeKey(name: "Check", password: password, kind: .quantumResistant)
        let id = try Engine.inspect(made.publicKey).fingerprint
        defer {
            try? store.delete(id)
            try? store.folder.lock.destroy()
        }
        var contact = StoredContact(
            id: id,
            name: "Check",
            publicKey: try Engine.contactKey(made.publicKey),
            check: .words,
            checkedAt: Date(timeIntervalSince1970: 1_800_000_000),
            added: Date(timeIntervalSince1970: 1_800_000_000)
        )
        try store.save(contact)
        guard try store.load().contacts == [contact] else { throw Problem("Came back different") }

        guard (try? Engine.contactKey(made.secret)) == nil else { throw Problem("Accepted a private key") }
        let words = try Engine.safetyWords(for: contact.publicKey)
        guard words.count == 12 else { throw Problem("Got \(words.count) safety words") }

        // A notice from the owner retires the key, and an old copy can't undo it.
        let notice = try Engine.retire(made.secret, password: password, planned: false)
        contact.publicKey = try Engine.merge(contact.publicKey, with: notice)
        contact.publicKey = try Engine.merge(contact.publicKey, with: made.publicKey)
        guard try Engine.inspect(contact.publicKey).revoked else { throw Problem("A retired key came back") }
        guard try Engine.safetyWords(for: contact.publicKey) == words else { throw Problem("The words changed") }
        try store.save(contact)
        guard try store.load().contacts == [contact] else { throw Problem("The change wasn't saved") }
        try store.delete(id)
        guard try store.load().contacts.isEmpty else { throw Problem("Still there after deleting") }
        return "Saved, retired and deleted"
    }

    /// Draws the codes as the Share screen does, and has Apple's reader read them.
    private static func movingCheck() throws -> String {
        let password = Data("velvet orbit cactus ninety lamp".utf8)
        let key = try Engine.makeKey(name: "Check", password: password, kind: .quantumResistant).publicKey
        guard let reader = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]) else {
            throw Problem("Apple's code reader isn't available")
        }
        var notes: [String] = []
        for easier in [false, true] {
            let code = try Engine.MovingCode(key, easier: easier)
            let collector = Engine.Collector()
            var used = 0
            var result: Data?
            // Skips every fourth frame, as a camera would miss some.
            for index in 0..<code.parts * 2 where index % 4 != 3 {
                let picture = CIImage(cgImage: try CodePicture.make(code.frame(index)))
                    .samplingNearest()
                    .transformed(by: CGAffineTransform(scaleX: 6, y: 6))
                let texts = reader.features(in: picture).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
                guard texts.count == 1 else { throw Problem("Frame \(index) couldn't be read") }
                used += 1
                if case .complete(let data) = collector.add(texts[0]) {
                    result = data
                    break
                }
            }
            guard result == key else { throw Problem("The key didn't arrive") }
            notes.append("\(used) codes")
        }
        return "Arrived in \(notes.joined(separator: ", or ")) with some missed"
    }

    /// Fills a store of its own, erases it, and tries to get something back.
    private static func eraseCheck() throws -> String {
        let lock = DeviceLock(account: "check-erase")
        let folder = SealedFolder(name: "EraseCheck", label: "Check", lock: lock)
        let cloud = Keychain(service: "com.thejoshcook.vantakey.check.erase", synced: true)
        let small = Keychain(service: "com.thejoshcook.vantakey.check.settings", synced: false)
        let face = FaceUnlock(service: "com.thejoshcook.vantakey.check.face")
        let eraser = Eraser(lock: lock, folders: [folder], cloud: cloud, small: [small], face: face)
        _ = eraser.run()
        defer { _ = eraser.run() }

        let secret = Data("The records are ready.".utf8)
        try folder.write(secret, id: "one")
        try folder.write(secret, id: "two")
        try cloud.write(secret, "one")
        try small.write(secret, "one")
        let copied = try lock.seal(secret, name: "copy")

        var note = "Erased, and a copied file can't be opened any more"
        if let name = FaceUnlock.name {
            try face.save(secret, for: "one")
            guard face.has("one") else { throw Problem("\(name) didn't keep the password") }
            #if !targetEnvironment(simulator)
            guard !face.opensAlone("one") else { throw Problem("The password opened without \(name)") }
            #endif
            note += ". \(name) works too"
        }

        let outcome = eraser.run()
        guard outcome.isComplete else { throw Problem("Something couldn't be deleted") }
        guard outcome.hadCloudCopies else { throw Problem("Missed the iCloud copy") }
        guard (try? lock.open(copied, name: "copy")) == nil else { throw Problem("A copied file still opens") }
        let left = try folder.readAll()
        guard left.items.isEmpty, left.unreadable == 0 else { throw Problem("Files are still there") }
        guard try cloud.readAll().isEmpty, try small.read("one") == nil, !face.has("one") else {
            throw Problem("Something is still in the keychain")
        }
        return note
    }

    /// Makes a photo that says where it was taken, and cleans it.
    private static func photoCheck() throws -> String {
        guard let colors = CGColorSpace(name: CGColorSpace.displayP3),
              let canvas = CGContext(
                  data: nil, width: 60, height: 40, bitsPerComponent: 8, bytesPerRow: 0,
                  space: colors, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
              )
        else { throw Problem("Couldn't draw a picture") }
        canvas.setFillColor(red: 0.9, green: 0.1, blue: 0.1, alpha: 1)
        canvas.fill(CGRect(x: 0, y: 0, width: 60, height: 40))
        let details: [CFString: Any] = [
            // Held upright, so the picture has to be turned.
            kCGImagePropertyOrientation: 6,
            kCGImagePropertyGPSDictionary: [
                kCGImagePropertyGPSLatitude: 38.25, kCGImagePropertyGPSLatitudeRef: "N",
                kCGImagePropertyGPSLongitude: 85.76, kCGImagePropertyGPSLongitudeRef: "W",
            ],
            kCGImagePropertyTIFFDictionary: [
                kCGImagePropertyTIFFMake: "Check", kCGImagePropertyTIFFModel: "Checkphone",
                kCGImagePropertyTIFFDateTime: "2026:01:02 03:04:05",
            ],
            kCGImagePropertyExifDictionary: [kCGImagePropertyExifLensModel: "Checklens"],
            kCGImagePropertyIPTCDictionary: [kCGImagePropertyIPTCByline: "Checkname"],
        ]
        var kinds: [String] = []
        for type in [UTType.jpeg, .png, .heic] {
            let made = NSMutableData()
            guard let picture = canvas.makeImage(),
                  let writer = CGImageDestinationCreateWithData(made, type.identifier as CFString, 1, nil)
            else { continue }
            CGImageDestinationAddImage(writer, picture, details as CFDictionary)
            guard CGImageDestinationFinalize(writer) else { continue }
            let before = made as Data
            guard PhotoCleaner.leftovers(in: before).contains("location") else {
                throw Problem("The test photo had no location")
            }
            guard FileGuess(before).canBeCleaned else { throw Problem("Didn't recognize a photo") }
            guard Engine.identify(before) == .unknown else { throw Problem("Took a photo for a message") }
            let after = try PhotoCleaner.clean(before)
            let left = PhotoCleaner.leftovers(in: after)
            guard left.isEmpty else { throw Problem("Left behind: \(left.joined(separator: ", "))") }
            for word in ["Checkphone", "Checklens", "Checkname", "2026:01:02"] where after.range(of: Data(word.utf8)) != nil {
                throw Problem("\(word) is still in there")
            }
            let shown = try PhotoCleaner.preview(after)
            guard shown.width == 40, shown.height == 60 else { throw Problem("The picture isn't upright") }
            kinds.append(type.preferredFilenameExtension?.uppercased() ?? "?")
        }
        guard kinds.count >= 2 else { throw Problem("Couldn't make a test photo") }
        return "Location, time and camera removed (\(kinds.formatted(.list(type: .and))))"
    }
}
