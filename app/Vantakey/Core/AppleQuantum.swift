import CryptoKit
import Foundation
import VantakeyCore

/// Hands Apple's quantum code to the engine.
///
/// The engine calls these six functions with raw memory of a fixed size. Each
/// returns 0 for success. Anything that goes wrong is reported as a failure,
/// and the engine then refuses to go on. It never swaps in other code.
enum AppleQuantum {
    private static let kemSeed = 64
    private static let kemPublic = 1184
    private static let kemCiphertext = 1088
    private static let dsaSeed = 32
    private static let dsaPublic = 1952
    private static let dsaSignature = 3309
    private static let sharedSecret = 32

    private static let failed: Int32 = -1
    private static let badSignature: Int32 = 1

    static let provider = VkQuantumProvider(
        kem_public: { seed, publicKey in
            AppleQuantum.attempt {
                let key = try AppleQuantum.kemKey(seed)
                return AppleQuantum.write(key.publicKey.rawRepresentation, to: publicKey, count: AppleQuantum.kemPublic)
            }
        },
        kem_encapsulate: { publicKey, ciphertext, shared in
            AppleQuantum.attempt {
                let raw = UnsafeRawBufferPointer(start: publicKey, count: AppleQuantum.kemPublic)
                let result = try MLKEM768.PublicKey(rawRepresentation: raw).encapsulate()
                guard AppleQuantum.write(result.sharedSecret, to: shared) == 0 else { return AppleQuantum.failed }
                return AppleQuantum.write(result.encapsulated, to: ciphertext, count: AppleQuantum.kemCiphertext)
            }
        },
        kem_decapsulate: { seed, ciphertext, shared in
            AppleQuantum.attempt {
                let raw = UnsafeRawBufferPointer(start: ciphertext, count: AppleQuantum.kemCiphertext)
                let secret = try AppleQuantum.kemKey(seed).decapsulate(raw)
                return AppleQuantum.write(secret, to: shared)
            }
        },
        dsa_public: { seed, publicKey in
            AppleQuantum.attempt {
                let key = try AppleQuantum.dsaKey(seed)
                return AppleQuantum.write(key.publicKey.rawRepresentation, to: publicKey, count: AppleQuantum.dsaPublic)
            }
        },
        dsa_sign: { seed, message, messageCount, signature in
            AppleQuantum.attempt {
                let raw = UnsafeRawBufferPointer(start: message, count: messageCount)
                let made = try AppleQuantum.dsaKey(seed).signature(for: raw)
                return AppleQuantum.write(made, to: signature, count: AppleQuantum.dsaSignature)
            }
        },
        dsa_verify: { publicKey, message, messageCount, signature in
            AppleQuantum.attempt {
                let rawKey = UnsafeRawBufferPointer(start: publicKey, count: AppleQuantum.dsaPublic)
                let rawMessage = UnsafeRawBufferPointer(start: message, count: messageCount)
                let rawSignature = UnsafeRawBufferPointer(start: signature, count: AppleQuantum.dsaSignature)
                let key = try MLDSA65.PublicKey(rawRepresentation: rawKey)
                let valid = key.isValidSignature(rawSignature, for: rawMessage)
                return valid ? 0 : AppleQuantum.badSignature
            }
        }
    )

    private static func kemKey(_ seed: UnsafePointer<UInt8>) throws -> MLKEM768.PrivateKey {
        let raw = UnsafeRawBufferPointer(start: seed, count: kemSeed)
        return try MLKEM768.PrivateKey(seedRepresentation: raw, publicKey: nil)
    }

    private static func dsaKey(_ seed: UnsafePointer<UInt8>) throws -> MLDSA65.PrivateKey {
        let raw = UnsafeRawBufferPointer(start: seed, count: dsaSeed)
        return try MLDSA65.PrivateKey(seedRepresentation: raw, publicKey: nil)
    }

    private static func attempt(_ work: () throws -> Int32) -> Int32 {
        do {
            return try work()
        } catch {
            return failed
        }
    }

    private static func write(_ data: Data, to target: UnsafeMutablePointer<UInt8>, count: Int) -> Int32 {
        guard data.count == count else { return failed }
        data.copyBytes(to: target, count: count)
        return 0
    }

    private static func write(_ key: SymmetricKey, to target: UnsafeMutablePointer<UInt8>) -> Int32 {
        key.withUnsafeBytes { raw -> Int32 in
            guard raw.count == sharedSecret, let start = raw.baseAddress else { return failed }
            UnsafeMutableRawPointer(target).copyMemory(from: start, byteCount: raw.count)
            return 0
        }
    }
}
