import Foundation
import Security

/// A small wrapper around the iPhone's keychain.
struct Keychain {
    struct Failure: Error {
        let code: OSStatus
    }

    let service: String
    /// Synced items go to iCloud Keychain. The rest never leave this iPhone.
    let synced: Bool

    func read(_ account: String) throws -> Data? {
        var query = base(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        let code = SecItemCopyMatching(query as CFDictionary, &found)
        if code == errSecItemNotFound { return nil }
        guard code == errSecSuccess, let data = found as? Data else { throw Failure(code: code) }
        return data
    }

    func readAll() throws -> [Data] {
        var query = base(nil)
        query[kSecReturnData as String] = true
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var found: CFTypeRef?
        let code = SecItemCopyMatching(query as CFDictionary, &found)
        if code == errSecItemNotFound { return [] }
        guard code == errSecSuccess, let rows = found as? [[String: Any]] else { throw Failure(code: code) }
        return rows.compactMap { $0[kSecValueData as String] as? Data }
    }

    func write(_ data: Data, _ account: String) throws {
        let change: [String: Any] = [kSecValueData as String: data]
        var code = SecItemUpdate(base(account) as CFDictionary, change as CFDictionary)
        if code == errSecItemNotFound {
            var item = base(account)
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = synced
                ? kSecAttrAccessibleWhenUnlocked
                : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            code = SecItemAdd(item as CFDictionary, nil)
        }
        guard code == errSecSuccess else { throw Failure(code: code) }
    }

    func delete(_ account: String) throws {
        let code = SecItemDelete(base(account) as CFDictionary)
        guard code == errSecSuccess || code == errSecItemNotFound else { throw Failure(code: code) }
    }

    func deleteAll() throws {
        let code = SecItemDelete(base(nil) as CFDictionary)
        guard code == errSecSuccess || code == errSecItemNotFound else { throw Failure(code: code) }
    }

    private func base(_ account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: synced,
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        return query
    }
}
