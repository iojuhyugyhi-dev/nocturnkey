import CryptoKit
import Foundation
import Security

/// The second lock on keys marked "This iPhone only".
///
/// The iPhone's Secure Enclave makes a quantum-resistant key that can never
/// leave it. Everything stored on the phone is sealed to that key, so a copied
/// file is useless anywhere else, even to someone who knows the password.
struct DeviceLock {
    enum Failure: Error {
        case noSecureEnclave
        case damaged
        case missing
    }

    var account = "device-lock"

    private static let keychain = Keychain(service: "com.thejoshcook.vantakey.lock", synced: false)
    private static let version: UInt8 = 1
    private static let ciphertextSize = 1088

    /// `name` is tied to the contents, so files can't be swapped for each other.
    func seal(_ data: Data, name: String) throws -> Data {
        let made = try lockKey(create: true).publicKey.encapsulate()
        guard made.encapsulated.count == Self.ciphertextSize else { throw Failure.damaged }
        let key = Self.fileKey(made.sharedSecret, name: name)
        guard let box = try AES.GCM.seal(data, using: key, authenticating: Data(name.utf8)).combined else {
            throw Failure.damaged
        }
        return Data([Self.version]) + made.encapsulated + box
    }

    func open(_ file: Data, name: String) throws -> Data {
        guard file.count > 1 + Self.ciphertextSize, file.first == Self.version else { throw Failure.damaged }
        let encapsulated = Data(file.dropFirst().prefix(Self.ciphertextSize))
        let box = Data(file.dropFirst(1 + Self.ciphertextSize))
        let shared = try lockKey(create: false).open(encapsulated)
        let key = Self.fileKey(shared, name: name)
        return try AES.GCM.open(AES.GCM.SealedBox(combined: box), using: key, authenticating: Data(name.utf8))
    }

    /// After this, nothing that was sealed can ever be opened again.
    func destroy() throws {
        try Self.keychain.delete(account)
    }

    private static func fileKey(_ shared: SymmetricKey, name: String) -> SymmetricKey {
        // Never change this text, or the app can't open what it saved before. Vantakey was the app's first name.
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: shared,
            info: Data("Vantakey device lock 1 \(name)".utf8),
            outputByteCount: 32
        )
    }

    private struct LockKey {
        let publicKey: MLKEM768.PublicKey
        let open: (Data) throws -> SymmetricKey
    }

    private func lockKey(create: Bool) throws -> LockKey {
        let saved = try Self.keychain.read(account)
        guard saved != nil || create else { throw Failure.missing }

        #if targetEnvironment(simulator)
        // The simulator has no Secure Enclave. This branch is never in the real app.
        let key: MLKEM768.PrivateKey
        if let saved {
            key = try MLKEM768.PrivateKey(seedRepresentation: saved, publicKey: nil)
        } else {
            key = try MLKEM768.PrivateKey()
            try Self.keychain.write(key.seedRepresentation, account)
        }
        #else
        let key: SecureEnclave.MLKEM768.PrivateKey
        if let saved {
            key = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: saved, authenticationContext: nil)
        } else {
            guard SecureEnclave.isAvailable,
                  let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [], nil)
            else { throw Failure.noSecureEnclave }
            key = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access, authenticationContext: nil)
            // Not the key itself: only the Secure Enclave that made it can use this.
            try Self.keychain.write(key.dataRepresentation, account)
        }
        #endif

        return LockKey(publicKey: key.publicKey) { try key.decapsulate($0) }
    }
}
