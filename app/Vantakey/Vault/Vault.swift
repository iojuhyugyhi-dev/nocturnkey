import Foundation

enum KeyPlace: String, Codable {
    case device
    case cloud

    var title: String {
        switch self {
        case .device: "On this iPhone only"
        case .cloud: "Backed up to iCloud"
        }
    }
}

/// One of the user's own keys, as it is stored. `secret` is always locked with
/// the user's password, wherever it is kept.
struct StoredKey: Identifiable, Codable, Equatable {
    /// The fingerprint.
    var id: String
    var secret: Data
    var publicKey: Data
    /// Made together with the key, for when the key or password is lost.
    var emergencyNotice: Data
    var added: Date
    var place: KeyPlace
}

/// Where keys live. Slow: never call this on the main thread.
struct Vault {
    struct Contents {
        var keys: [StoredKey]
        /// Files that are there but can't be opened.
        var unreadable: Int
    }

    // Never change this text, or the app can't open what it saved before. Vantakey was the app's first name.
    var folder = SealedFolder(name: "Vault", label: "Vantakey file")
    var cloud = Keychain(service: "com.thejoshcook.vantakey.keys", synced: true)

    func load() throws -> Contents {
        var keys: [StoredKey] = []
        let files = try folder.readAll()
        var unreadable = files.unreadable
        for data in files.items {
            if let key = try? PropertyListDecoder().decode(StoredKey.self, from: data) {
                keys.append(key)
            } else {
                unreadable += 1
            }
        }
        for data in try cloud.readAll() {
            guard var key = try? PropertyListDecoder().decode(StoredKey.self, from: data) else {
                unreadable += 1
                continue
            }
            // A copy on this iPhone wins over a synced one.
            guard !keys.contains(where: { $0.id == key.id }) else { continue }
            if key.publicKey.isEmpty {
                guard let publicKey = try? Engine.publicPart(of: key.secret) else {
                    unreadable += 1
                    continue
                }
                key.publicKey = publicKey
            }
            keys.append(key)
        }
        return Contents(keys: keys.sorted { $0.added < $1.added }, unreadable: unreadable)
    }

    /// Saves, reads it back to be sure, and only then removes a copy elsewhere.
    func save(_ key: StoredKey) throws {
        switch key.place {
        case .device:
            try folder.write(Self.encode(key), id: key.id)
            try cloud.delete(key.id)
        case .cloud:
            // The public half can be worked out again, so it isn't sent along
            // unless it has changed, which happens when a key is retired.
            var small = key
            if (try? Engine.publicPart(of: key.secret)) == key.publicKey {
                small.publicKey = Data()
            }
            let data = try Self.encode(small)
            try cloud.write(data, key.id)
            guard try cloud.read(key.id) == data else { throw SealedFolder.Failure.notSaved }
            try folder.delete(key.id)
        }
    }

    func delete(_ id: String) throws {
        try folder.delete(id)
        try cloud.delete(id)
    }

    private static func encode(_ key: StoredKey) throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return try encoder.encode(key)
    }
}
