import Foundation

/// Whether the user made sure that a key really belongs to the person.
enum ContactCheck: String, Codable {
    case none
    case inPerson
    case words
    /// The words didn't match, so the key may belong to somebody else.
    case mismatch
}

/// Someone else's public key, and what the user knows about it.
struct StoredContact: Identifiable, Codable, Equatable {
    /// The fingerprint.
    var id: String
    /// The user's own name for this person. The key may say something else.
    var name: String
    var publicKey: Data
    var check: ContactCheck
    var checkedAt: Date?
    var added: Date
}

/// Contacts stay on this iPhone. Who someone talks to can matter as much as
/// what they say, so the list gets the same seal as private keys do.
struct ContactStore {
    // Never change this text, or the app can't open what it saved before. Vantakey was the app's first name.
    var folder = SealedFolder(name: "Contacts", label: "Vantakey contact")

    func load() throws -> (contacts: [StoredContact], unreadable: Int) {
        let files = try folder.readAll()
        let contacts = files.items.compactMap { try? PropertyListDecoder().decode(StoredContact.self, from: $0) }
        return (contacts, files.unreadable + files.items.count - contacts.count)
    }

    func save(_ contact: StoredContact) throws {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        try folder.write(encoder.encode(contact), id: contact.id)
    }

    func delete(_ id: String) throws {
        try folder.delete(id)
    }
}
