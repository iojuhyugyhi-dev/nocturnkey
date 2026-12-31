import Foundation

enum MessageProblem: Error {
    /// The app locked itself before the work could start.
    case locked
}

/// Who signed something, as far as this iPhone knows.
enum Sender: Equatable {
    case nobody
    /// Signed with a key that isn't here, so the signature can't be checked.
    case stranger
    case me(KeyFacts)
    case contact(ContactBook.Contact)
}

/// Something that was opened or checked. It's only ever held in memory.
struct Reading: Equatable {
    enum Inside: Equatable {
        case text(String)
        case file(Data, FileGuess)
        /// A file that was checked against a separate signature.
        case checked(String)
    }

    var inside: Inside
    var sender: Sender
    /// Going by the signer's own clock.
    var signedAt: Date?
    var isForOthers: Bool
    var wasLocked: Bool
}

/// Something ready to send.
struct Package: Equatable {
    var data: Data
    var fileName: String
    /// Set when it can also go out as the text of a message.
    var text: String?
    /// Belongs to a file that has to be sent as well.
    var isSignature = false
}

extension AppModel {
    /// Longer texts are treated as files, because the screen can't show them well.
    nonisolated static let longestText = 200_000

    func encrypt(_ data: Data, to recipients: [Data], sign: Bool, hide: Bool, asText: Bool) async throws -> Package {
        guard let me = keyInUse else { throw MessageProblem.locked }
        let signer = sign ? (secret: me.item.key.secret, password: me.password) : nil
        let locked = try await offMain {
            try Engine.encrypt(data, to: recipients, signedBy: signer, hideRecipients: hide, asText: asText)
        }
        return Package(
            data: locked,
            fileName: asText ? "Locked message.asc" : "Locked file.pgp",
            text: asText ? String(decoding: locked, as: UTF8.self) : nil
        )
    }

    /// Text that anyone can read, with a signature under it.
    func sign(_ text: String) async throws -> Package {
        guard let me = keyInUse else { throw MessageProblem.locked }
        let signed = try await offMain {
            try Engine.signText(text, with: me.item.key.secret, password: me.password)
        }
        return Package(data: signed, fileName: "Signed message.asc", text: String(decoding: signed, as: UTF8.self))
    }

    /// A small file to send along with the one that was signed.
    func sign(_ file: PickedFile) async throws -> Package {
        guard let me = keyInUse else { throw MessageProblem.locked }
        let signature = try await offMain {
            try Engine.sign(file.data, with: me.item.key.secret, password: me.password)
        }
        return Package(data: signature, fileName: "\(file.name).asc", text: nil, isSignature: true)
    }

    /// Opens a message with the key in use, and checks who signed it.
    func read(_ message: Data, isLocked: Bool) async throws -> Reading {
        guard let me = keyInUse else { throw MessageProblem.locked }
        let known = Known(self)
        let result = try await offMain { () -> (Opened, Reading.Inside) in
            let opened = isLocked
                ? try Engine.decrypt(message, with: me.item.key.secret, password: me.password, known: known.keys)
                : try Engine.openSigned(message, known: known.keys)
            if opened.data.count <= Self.longestText, let text = FileGuess.plainText(opened.data) {
                return (opened, .text(text))
            }
            return (opened, .file(opened.data, FileGuess(opened.data)))
        }
        return known.reading(result.0, result.1, wasLocked: isLocked)
    }

    /// Checks a file against a signature that came separately.
    func verify(_ file: PickedFile, signature: Data) async throws -> Reading {
        let known = Known(self)
        let opened = try await offMain {
            try Engine.verify(file.data, signature: signature, known: known.keys)
        }
        return known.reading(opened, .checked(file.name), wasLocked: false)
    }
}

/// Every key that a signature could be from: my own first, then my contacts'.
private struct Known: Sendable {
    let mine: [AppModel.Item]
    let theirs: [ContactBook.Contact]

    @MainActor
    init(_ model: AppModel) {
        mine = model.items
        theirs = model.contacts.contacts
    }

    var keys: [Data] {
        mine.map(\.key.publicKey) + theirs.map(\.stored.publicKey)
    }

    func reading(_ opened: Opened, _ inside: Reading.Inside, wasLocked: Bool) -> Reading {
        let sender: Sender = switch opened.signer {
        case .nobody: .nobody
        case .unknown: .stranger
        case .known(let place) where place < mine.count: .me(mine[place].facts)
        case .known(let place) where place - mine.count < theirs.count: .contact(theirs[place - mine.count])
        case .known: .stranger
        }
        return Reading(
            inside: inside,
            sender: sender,
            signedAt: opened.signedAt,
            isForOthers: opened.isForOthers,
            wasLocked: wasLocked
        )
    }
}
