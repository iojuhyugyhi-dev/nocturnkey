import LocalAuthentication
import SwiftUI
import UIKit

/// What the app knows while it runs. The password is only held while the app is
/// unlocked, and is wiped when it locks.
@MainActor
@Observable
final class AppModel {
    enum Stage {
        case starting
        /// The storage couldn't be read. Never shown as "no keys", which would
        /// look as if everything had been lost.
        case unavailable
        case noKeys
        case locked
        case open
    }

    struct Item: Identifiable, Equatable {
        var key: StoredKey
        var facts: KeyFacts
        var id: String { key.id }
    }

    /// Tasks that cover the whole screen. Locking the app closes them.
    enum Flow: String, Identifiable {
        case making
        case importing
        case sharing
        case addingContact
        case encrypting
        case decrypting
        case signing
        case verifying
        /// Another app handed over a file that could be for any of these jobs.
        case handed
        case forgotten
        case erasing
        var id: String { rawValue }
    }

    var flow: Flow? {
        didSet {
            someoneIsHere()
            // A file that came in while something else was on the screen.
            guard flow == nil, openedFile != nil else { return }
            Task {
                try? await Task.sleep(for: .milliseconds(700))
                showOpenedFile()
            }
        }
    }
    private(set) var stage: Stage = .starting
    private(set) var items: [Item] = []
    private(set) var unreadable = 0
    private(set) var activeID: String?

    let contacts = ContactBook()
    /// A PGP file that was tapped in another app. It waits until the app is unlocked.
    private(set) var openedFile: OpenedFile?

    struct OpenedFile: Equatable {
        let file: PickedFile
        let contents: Contents
    }

    /// Why a file from another app couldn't be taken in.
    var fileProblem: String?
    private(set) var safety = SafetySettings()
    /// Shown as a countdown shortly before the app locks.
    private(set) var secondsLeft: Int?

    @ObservationIgnored private var lastSeen = ContinuousClock.now
    @ObservationIgnored private var watching: Task<Void, Never>?
    @ObservationIgnored private var patience: Set<UUID> = []
    @ObservationIgnored private var password = Data()
    @ObservationIgnored private var leftAt: ContinuousClock.Instant?
    @ObservationIgnored private var leaving: Task<Void, Never>?

    @ObservationIgnored private var background = UIBackgroundTaskIdentifier.invalid

    private nonisolated static let vault = Vault()
    private nonisolated static let settings = Keychain(service: "com.thejoshcook.vantakey.settings", synced: false)
    private nonisolated static let face = FaceUnlock()
    private nonisolated static let grace: Duration = .seconds(20)
    private nonisolated static let patientLimit = 300
    private nonisolated static let warningTime = 15
    /// Even with Face ID, the password is asked for once a week. There is no way
    /// to reset it, so it has to stay in the user's head.
    private nonisolated static let passwordEvery: TimeInterval = 7 * 24 * 3600

    var active: Item? {
        items.first { $0.id == activeID } ?? items.first
    }

    func item(_ id: String) -> Item? {
        items.first { $0.id == id }
    }

    // MARK: Opening and locking

    func start() async {
        guard stage == .starting else { return }
        await reload()
    }

    func reload() async {
        stage = .starting
        let loaded = try? await offMain { () -> ([Item], Int, String?, SafetySettings) in
            let contents = try Self.vault.load()
            var items: [Item] = []
            var unreadable = contents.unreadable
            for key in contents.keys {
                if let facts = try? Engine.inspect(key.publicKey) {
                    items.append(Item(key: key, facts: facts))
                } else {
                    unreadable += 1
                }
            }
            let active = try? Self.settings.read("active")
            let safety = (try? Self.settings.read("safety")).flatMap { data in
                try? PropertyListDecoder().decode(SafetySettings.self, from: data)
            }
            return (items, unreadable, active.map { String(decoding: $0, as: UTF8.self) }, safety ?? SafetySettings())
        }
        guard let loaded else {
            stage = .unavailable
            return
        }
        items = loaded.0
        unreadable = loaded.1
        activeID = loaded.2 ?? items.first?.id
        safety = loaded.3
        PrivacyShield.isOn = safety.hidesPreview
        lock()
    }

    func unlock(_ text: String) async throws {
        guard let active else { return }
        let attempt = Data(text.utf8)
        try await offMain { try Engine.checkPassword(attempt, for: active.key.secret) }
        open(active.id, password: attempt)
    }

    /// Shows a key as the one in use. Call it only with a password that worked.
    func open(_ id: String, password: Data, wasTyped: Bool = true) {
        setActive(id)
        self.password = password
        stage = .open
        watchForSilence()
        if wasTyped, safety.usesFace {
            Task { try? await offMain { try Self.remember(password, for: id) } }
        }
        Task {
            await contacts.open()
            showOpenedFile()
        }
    }

    func lock() {
        if stage == .open {
            Task { try? await offMain { Leftovers.clear() } }
        }
        password.resetBytes(in: 0..<password.count)
        password = Data()
        watching?.cancel()
        watching = nil
        secondsLeft = nil
        patience = []
        contacts.close()
        flow = nil
        guard stage != .unavailable else { return }
        stage = items.isEmpty ? .noKeys : .locked
    }

    /// Picks another key. Each key has its own password, so this locks the app.
    func switchTo(_ id: String) {
        setActive(id)
        lock()
    }

    private func setActive(_ id: String) {
        activeID = id
        let data = Data(id.utf8)
        Task { try? await offMain { try Self.settings.write(data, "active") } }
    }

    // MARK: Locking when nobody is there

    func someoneIsHere() {
        lastSeen = ContinuousClock.now
        if secondsLeft != nil { secondsLeft = nil }
    }

    /// See `staysOpenLonger`.
    func setPatience(_ isOn: Bool, for id: UUID) {
        let changed = isOn ? patience.insert(id).inserted : patience.remove(id) != nil
        if changed { someoneIsHere() }
    }

    private func watchForSilence() {
        someoneIsHere()
        watching?.cancel()
        watching = Task { [weak self] in
            var hadPanel = false
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, let self, self.stage == .open else { return }
                let hasPanel = ApplePanel.isShown
                // Somebody just closed it.
                if hadPanel, !hasPanel { self.someoneIsHere() }
                hadPanel = hasPanel
                let isBusy = !self.patience.isEmpty || hasPanel
                let limit = isBusy ? max(self.safety.lockAfter, Self.patientLimit) : self.safety.lockAfter
                let silent = Int(self.lastSeen.duration(to: ContinuousClock.now).components.seconds)
                let left = limit - silent
                if left <= 0 {
                    self.lock()
                    return
                }
                let shown = left <= Self.warningTime ? left : nil
                if shown != self.secondsLeft { self.secondsLeft = shown }
            }
        }
    }

    // MARK: Safety settings

    func changeSafety(_ edit: (inout SafetySettings) -> Void) {
        edit(&safety)
        PrivacyShield.isOn = safety.hidesPreview
        let new = safety
        Task {
            try? await offMain { try Self.settings.write(PropertyListEncoder().encode(new), "safety") }
        }
    }

    enum FaceState: Equatable {
        case off
        case ready(String)
        /// It works, but it's time to type the password again.
        case passwordFirst(String)
    }

    /// What Face ID can do for the key that is locked now.
    func faceState() async -> FaceState {
        guard safety.usesFace, let id = active?.id, let name = FaceUnlock.name else { return .off }
        let state = try? await offMain { () -> FaceState in
            guard Self.face.has(id) else { return .off }
            let typed = try Self.settings.read("typed-\(id)").flatMap { Double(String(decoding: $0, as: UTF8.self)) }
            let age = Date().timeIntervalSince1970 - (typed ?? 0)
            // A clock that was turned back doesn't buy extra time.
            return age >= 0 && age < Self.passwordEvery ? .ready(name) : .passwordFirst(name)
        }
        return state ?? .off
    }

    func turnFaceOn() async throws {
        guard let me = keyInUse else { throw MessageProblem.locked }
        _ = try await FaceUnlock.ask("Unlock Nocturnkey with your face")
        try await offMain { try Self.remember(me.password, for: me.item.id) }
        changeSafety { $0.usesFace = true }
    }

    func turnFaceOff() async throws {
        try await offMain { try Self.face.deleteAll() }
        changeSafety { $0.usesFace = false }
    }

    func unlockWithFace() async throws {
        guard let active, case .ready = await faceState() else { throw FaceUnlock.Failure.gone }
        let yes = try await FaceUnlock.ask("Unlock \(active.facts.name)")
        let saved = try await offMain { () -> Data in
            let saved = try Self.face.password(for: active.id, yes)
            try Engine.checkPassword(saved, for: active.key.secret)
            return saved
        }
        open(active.id, password: saved, wasTyped: false)
    }

    private nonisolated static func remember(_ password: Data, for id: String) throws {
        try face.save(password, for: id)
        try settings.write(Data(String(Date().timeIntervalSince1970).utf8), "typed-\(id)")
    }

    /// Works while the app is locked too, for when the password is lost or
    /// there's no time.
    func eraseEverything() async -> Eraser.Outcome {
        password.resetBytes(in: 0..<password.count)
        password = Data()
        watching?.cancel()
        watching = nil
        secondsLeft = nil
        contacts.close()
        openedFile = nil
        Clipboard.clearOurs()
        let outcome = (try? await offMain { () -> Eraser.Outcome in
            // Files that other apps handed over, and copies made while saving.
            let outcome = Eraser().run()
            Leftovers.clear(all: true)
            return outcome
        }) ?? Eraser.Outcome()
        items = []
        unreadable = 0
        activeID = nil
        safety = SafetySettings()
        PrivacyShield.isOn = safety.hidesPreview
        stage = .noKeys
        return outcome
    }

    // MARK: Leaving the app

    /// The person switched to another app. Wipe the password soon after.
    func leftApp() {
        guard stage == .open else { return }
        leftAt = ContinuousClock.now
        leaving?.cancel()
        endBackgroundTime()
        background = UIApplication.shared.beginBackgroundTask { [weak self] in
            MainActor.assumeIsolated {
                self?.lock()
                self?.endBackgroundTime()
            }
        }
        leaving = Task { [weak self] in
            do {
                try await Task.sleep(for: Self.grace)
            } catch {
                return
            }
            self?.lock()
            self?.endBackgroundTime()
        }
    }

    private func endBackgroundTime() {
        guard background != .invalid else { return }
        UIApplication.shared.endBackgroundTask(background)
        background = .invalid
    }

    func cameBack() {
        leaving?.cancel()
        leaving = nil
        endBackgroundTime()
        if stage == .open, let leftAt, leftAt.duration(to: ContinuousClock.now) > Self.grace {
            lock()
        }
        leftAt = nil
    }

    // MARK: Files from other apps

    func opened(_ url: URL) {
        Task {
            let file: OpenedFile
            do {
                file = try await offMain { () -> OpenedFile in
                    // Some apps can only hand over a copy. Don't keep it.
                    defer {
                        if Leftovers.isInbox(url.deletingLastPathComponent()) {
                            try? FileManager.default.removeItem(at: url)
                        }
                    }
                    let data = try KeyFile.read(url, limit: KeyFile.largestFile)
                    return OpenedFile(
                        file: PickedFile(data: data, name: url.lastPathComponent),
                        contents: Engine.identify(data)
                    )
                }
            } catch KeyFile.Failure.tooBig {
                fileProblem = "It's too big. The most Nocturnkey can handle is 100 MB."
                return
            } catch {
                fileProblem = "It couldn't be read."
                return
            }
            openedFile = file
            showOpenedFile()
        }
    }

    private func showOpenedFile() {
        guard let openedFile, stage == .open, flow == nil, contacts.state == .ready else { return }
        switch openedFile.contents {
        case .lockedMessage, .openMessage: flow = .decrypting
        case .signature: flow = .verifying
        case .publicKey, .privateKey: flow = .addingContact
        case .unknown: flow = .handed
        }
    }

    func takeOpenedFile() -> PickedFile? {
        defer { openedFile = nil }
        return openedFile?.file
    }

    func dropOpenedFile() {
        openedFile = nil
    }

    /// Closes what is on the screen and shows this key instead.
    func addContact(from key: Data) {
        openedFile = OpenedFile(file: PickedFile(data: key, name: ""), contents: .publicKey)
        flow = .addingContact
    }

    /// The key in use and its password, for one job at a time.
    var keyInUse: (item: Item, password: Data)? {
        guard stage == .open, let active else { return nil }
        return (active, password)
    }

    // MARK: Changing keys

    func makeKey(name: String, kind: KeyKind, place: KeyPlace, password: String) async throws -> Item {
        let pw = Data(password.utf8)
        let item = try await offMain { () -> Item in
            let made = try Engine.makeKey(name: name, password: pw, kind: kind)
            return try Self.stored(secret: made.secret, publicKey: made.publicKey, password: pw, place: place)
        }
        items.append(item)
        return item
    }

    enum ImportProblem: Error {
        case publicOnly
        case alreadyHere
    }

    /// Looks at a file before asking for its password.
    func preview(_ file: Data) async throws -> KeyFacts {
        let facts = try await offMain { try Engine.inspect(file) }
        guard facts.holdsSecret else { throw ImportProblem.publicOnly }
        guard item(facts.fingerprint) == nil else { throw ImportProblem.alreadyHere }
        return facts
    }

    func importKey(_ file: Data, oldPassword: String, newPassword: String, place: KeyPlace) async throws -> Item {
        let old = Data(oldPassword.utf8), new = Data(newPassword.utf8)
        let item = try await offMain { () -> Item in
            let secret = try Engine.relock(file, from: old, to: new)
            return try Self.stored(secret: secret, publicKey: try Engine.publicPart(of: secret), password: new, place: place)
        }
        items.append(item)
        return item
    }

    func changePassword(of id: String, from old: String, to new: String) async throws {
        guard var item = item(id) else { return }
        let oldData = Data(old.utf8), newData = Data(new.utf8)
        let before = item.key
        item.key = try await offMain {
            var key = before
            key.secret = try Engine.relock(before.secret, from: oldData, to: newData)
            try Self.vault.save(key)
            return key
        }
        replace(item)
        if id == activeID, stage == .open {
            password = newData
        }
        if safety.usesFace {
            try? await offMain { try Self.remember(newData, for: id) }
        }
    }

    func move(_ id: String, to place: KeyPlace) async throws {
        guard var item = item(id), item.key.place != place else { return }
        item.key.place = place
        let key = item.key
        try await offMain { try Self.vault.save(key) }
        replace(item)
    }

    /// Marks the user's own copy as retired and returns the notice to send out.
    func retire(_ id: String, password: String) async throws -> Data {
        guard var item = item(id) else { throw EngineError.engineFailed }
        let pw = Data(password.utf8)
        let before = item.key
        let result = try await offMain { () -> (StoredKey, KeyFacts) in
            var key = before
            key.publicKey = try Engine.retire(before.secret, password: pw, planned: true)
            let facts = try Engine.inspect(key.publicKey)
            try Self.vault.save(key)
            return (key, facts)
        }
        item.key = result.0
        item.facts = result.1
        replace(item)
        return result.0.publicKey
    }

    func exportSecret(_ id: String, password: String, forOlderSoftware: Bool) async throws -> Data {
        guard let item = item(id) else { throw EngineError.engineFailed }
        let pw = Data(password.utf8)
        return try await offMain {
            try Engine.exportSecret(item.key.secret, password: pw, forOlderSoftware: forOlderSoftware)
        }
    }

    func delete(_ id: String) async throws {
        try await offMain {
            try Self.vault.delete(id)
            try? Self.face.delete(id)
            try? Self.settings.delete("typed-\(id)")
        }
        items.removeAll { $0.id == id }
        if activeID == id || items.isEmpty {
            activeID = items.first?.id
            lock()
        }
    }

    private func replace(_ item: Item) {
        if let index = items.firstIndex(where: { $0.id == item.id }) {
            items[index] = item
        }
    }

    private nonisolated static func stored(secret: Data, publicKey: Data, password: Data, place: KeyPlace) throws -> Item {
        let facts = try Engine.inspect(publicKey)
        let key = StoredKey(
            id: facts.fingerprint,
            secret: secret,
            publicKey: publicKey,
            emergencyNotice: try Engine.retire(secret, password: password, planned: false),
            added: Date(),
            place: place
        )
        try Vault().save(key)
        return Item(key: key, facts: facts)
    }
}

/// Any error, in words a person can use.
func plainWords(_ error: Error) -> String {
    switch error {
    case let error as EngineError:
        error.message
    case AppModel.ImportProblem.publicOnly:
        "That's a public key, so it belongs to someone you know. Add it under Contacts."
    case AppModel.ImportProblem.alreadyHere:
        "You already have this key."
    case ContactBook.Problem.ownKey:
        "That's your own key."
    case ContactBook.Problem.privateKey:
        "This holds a private key, which should never be sent to anyone. If it's yours, bring it in under Keys. If someone sent it to you, tell them that key isn't safe any more."
    case ContactBook.Problem.retired:
        "The owner has retired this key, so there's no use in adding it. Ask them for their new one."
    case KeyFile.Failure.tooBig:
        "That file is too big."
    case PhotoCleaner.Failure.unreadable:
        "That photo couldn't be read."
    case MessageProblem.locked:
        "The app was locked. Unlock it and try again."
    case DeviceLock.Failure.noSecureEnclave:
        "This iPhone has no Secure Enclave, so the key can't be kept safely here."
    case FaceUnlock.Failure.gone:
        "Type your password this time. After that, it works again."
    case LAError.biometryLockout:
        "It's switched off after too many tries. Type your password."
    case is LAError, FaceUnlock.Failure.refused:
        "That didn't work. Type your password."
    case let failure as Keychain.Failure:
        "The iPhone's keychain refused (\(failure.code)). Nothing was changed."
    default:
        "That didn't work. Nothing was changed."
    }
}
