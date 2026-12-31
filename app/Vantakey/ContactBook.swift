import Foundation

/// Other people's keys, while the app is unlocked. Emptied when it locks.
@MainActor
@Observable
final class ContactBook {
    struct Contact: Identifiable, Equatable {
        var stored: StoredContact
        var facts: KeyFacts
        var id: String { stored.id }
        var name: String { stored.name }

        /// Safe to offer when locking a message.
        var isUsable: Bool {
            stored.check != .mismatch && !facts.revoked && !facts.expired && facts.canEncrypt
        }
    }

    /// A key that just arrived and isn't saved yet.
    struct Incoming: Equatable {
        var publicKey: Data
        var facts: KeyFacts
        var wasScanned: Bool
        /// The contact who already has this key, if there is one.
        var known: Contact?
        /// The new copy says something the saved one didn't.
        var hasNews: Bool
    }

    enum State {
        case closed, loading, ready, unavailable
    }

    enum Problem: Error {
        case ownKey, privateKey, retired
    }

    private(set) var state: State = .closed
    private(set) var contacts: [Contact] = []
    private(set) var unreadable = 0

    @ObservationIgnored private var round = 0
    private nonisolated static let store = ContactStore()

    func contact(_ id: String) -> Contact? {
        contacts.first { $0.id == id }
    }

    func open() async {
        round += 1
        let current = round
        state = .loading
        let loaded = try? await offMain { () -> ([Contact], Int) in
            let saved = try Self.store.load()
            let contacts = saved.contacts.compactMap { stored in
                (try? Engine.inspect(stored.publicKey)).map { Contact(stored: stored, facts: $0) }
            }
            return (contacts, saved.unreadable + saved.contacts.count - contacts.count)
        }
        // The app may have been locked in the meantime.
        guard current == round else { return }
        guard let loaded else {
            state = .unavailable
            return
        }
        contacts = Self.sorted(loaded.0)
        unreadable = loaded.1
        state = .ready
    }

    func close() {
        round += 1
        contacts = []
        unreadable = 0
        state = .closed
    }

    // MARK: Adding

    /// Reads a key and works out what it means, without saving anything.
    func look(at data: Data, wasScanned: Bool, ownKeys: Set<String>) async throws -> Incoming {
        let read = try await offMain { () -> (Data, KeyFacts) in
            guard try !Engine.inspect(data).holdsSecret else { throw Problem.privateKey }
            let key = try Engine.contactKey(data)
            return (key, try Engine.inspect(key))
        }
        guard !ownKeys.contains(read.1.fingerprint) else { throw Problem.ownKey }
        guard let known = contact(read.1.fingerprint) else {
            guard !read.1.revoked else { throw Problem.retired }
            return Incoming(publicKey: read.0, facts: read.1, wasScanned: wasScanned, known: nil, hasNews: true)
        }
        let merged = try await offMain { () -> (Data, KeyFacts) in
            let key = try Engine.merge(known.stored.publicKey, with: read.0)
            return (key, try Engine.inspect(key))
        }
        return Incoming(
            publicKey: merged.0,
            facts: merged.1,
            wasScanned: wasScanned,
            known: known,
            hasNews: merged.0 != known.stored.publicKey
        )
    }

    /// Someone else in the list with this name, whose key is a different one.
    func namesake(of name: String, not id: String) -> Contact? {
        let wanted = Self.plain(name)
        return contacts.first { $0.id != id && Self.plain($0.name) == wanted }
    }

    func save(_ incoming: Incoming, name: String, inPerson: Bool) async throws -> Contact {
        var stored = incoming.known?.stored ?? StoredContact(
            id: incoming.facts.fingerprint,
            name: name,
            publicKey: incoming.publicKey,
            check: .none,
            checkedAt: nil,
            added: Date()
        )
        stored.publicKey = incoming.publicKey
        if inPerson {
            stored.check = .inPerson
            stored.checkedAt = Date()
        }
        return try await write(stored)
    }

    // MARK: Changing

    func setCheck(_ check: ContactCheck, for id: String) async throws {
        guard var stored = contact(id)?.stored else { return }
        stored.check = check
        stored.checkedAt = check == .none ? nil : Date()
        _ = try await write(stored)
    }

    func rename(_ id: String, to name: String) async throws {
        guard var stored = contact(id)?.stored, !name.isEmpty else { return }
        stored.name = name
        _ = try await write(stored)
    }

    func delete(_ id: String) async throws {
        try await offMain { try Self.store.delete(id) }
        contacts.removeAll { $0.id == id }
    }

    private func write(_ stored: StoredContact) async throws -> Contact {
        let current = round
        let facts = try await offMain { () -> KeyFacts in
            let facts = try Engine.inspect(stored.publicKey)
            try Self.store.save(stored)
            return facts
        }
        let contact = Contact(stored: stored, facts: facts)
        if current == round, state == .ready {
            contacts = Self.sorted(contacts.filter { $0.id != contact.id } + [contact])
        }
        return contact
    }

    private static func sorted(_ contacts: [Contact]) -> [Contact] {
        contacts.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    private static func plain(_ name: String) -> String {
        name.folding(options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive], locale: nil)
            .filter { !$0.isWhitespace }
    }
}
