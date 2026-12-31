import Foundation
import LocalAuthentication
import Security

/// Lets Face ID or Touch ID stand in for typing the password.
///
/// The password is kept in the keychain, in an item that only opens for a face
/// or finger that was set up at the time. If someone adds another face later,
/// iOS throws the item away and the password has to be typed again.
struct FaceUnlock {
    enum Failure: Error {
        /// There is nothing saved, or iOS threw it away.
        case gone
        case refused
    }

    /// Proof that the right face was just there.
    struct Yes: @unchecked Sendable {
        fileprivate let context: LAContext
    }

    var service = "com.thejoshcook.vantakey.face"

    /// "Face ID" or "Touch ID", or nil if neither is set up on this iPhone.
    static var name: String? {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        return switch context.biometryType {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        default: nil
        }
    }

    /// Shows Apple's own prompt.
    @MainActor
    static func ask(_ reason: String) async throws -> Yes {
        let context = LAContext()
        // Without this, iOS offers the iPhone's passcode as a way around.
        context.localizedFallbackTitle = ""
        guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) else {
            throw Failure.refused
        }
        return Yes(context: context)
    }

    /// Whether the person, or iOS, closed the prompt.
    static func wasCanceled(_ error: Error) -> Bool {
        [.userCancel, .appCancel, .systemCancel].contains((error as? LAError)?.code)
    }

    func save(_ password: Data, for id: String) throws {
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil
        ) else { throw Failure.refused }
        try delete(id)
        var item = base(id)
        item[kSecValueData as String] = password
        item[kSecAttrAccessControl as String] = access
        let code = SecItemAdd(item as CFDictionary, nil)
        guard code == errSecSuccess else { throw Keychain.Failure(code: code) }
    }

    func password(for id: String, _ yes: Yes) throws -> Data {
        try read(id, yes.context)
    }

    /// Whether the password could be read with nobody there. It must not be.
    func opensAlone(_ id: String) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        return (try? read(id, context)) != nil
    }

    func has(_ id: String) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query = base(id)
        query[kSecUseAuthenticationContext as String] = context
        query[kSecReturnAttributes as String] = true
        let code = SecItemCopyMatching(query as CFDictionary, nil)
        return code == errSecSuccess || code == errSecInteractionNotAllowed
    }

    func delete(_ id: String) throws {
        try remove(base(id))
    }

    func deleteAll() throws {
        try remove(base(nil))
    }

    private func read(_ id: String, _ context: LAContext) throws -> Data {
        var query = base(id)
        query[kSecUseAuthenticationContext as String] = context
        query[kSecReturnData as String] = true
        var found: CFTypeRef?
        let code = SecItemCopyMatching(query as CFDictionary, &found)
        if code == errSecItemNotFound { throw Failure.gone }
        guard code == errSecSuccess, let data = found as? Data else { throw Keychain.Failure(code: code) }
        return data
    }

    private func remove(_ query: [String: Any]) throws {
        let code = SecItemDelete(query as CFDictionary)
        guard code == errSecSuccess || code == errSecItemNotFound else { throw Keychain.Failure(code: code) }
    }

    private func base(_ id: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        if let id { query[kSecAttrAccount as String] = id }
        return query
    }
}
