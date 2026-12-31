import Foundation
import VantakeyCore

/// Runs slow work away from the main thread, so the screen stays responsive.
func offMain<Value>(_ work: @escaping @Sendable () throws -> Value) async throws -> Value {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                continuation.resume(returning: try work())
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

/// Why the engine refused. The numbers match `Error` in core/src/engine.rs.
enum EngineError: Int32, Error {
    case malformed = 1
    case wrongPassword = 2
    case notForYou = 3
    case altered = 4
    case unsupported = 5
    case engineFailed = 6
    case tooLarge = 7
    case keyExpired = 8
    case keyRevoked = 9
    case cannotEncryptTo = 10
    case notEncrypted = 11
    case stopped = 12
    case weakPassword = 13
    case differentKey = 14

    /// What to tell the person, in plain words.
    var message: String {
        switch self {
        case .malformed: "That isn't a PGP key or message, or part of it is missing."
        case .wrongPassword: "That password isn't right."
        case .notForYou: "This wasn't locked for your key."
        case .altered: "This was changed after it was made, so it can't be trusted."
        case .unsupported: "Nocturnkey doesn't support this kind of key or message."
        case .engineFailed, .stopped: "Something went wrong in the encryption engine. Nothing was changed."
        case .tooLarge: "That file is too big."
        case .keyExpired: "This key has expired."
        case .keyRevoked: "This key was retired by its owner."
        case .cannotEncryptTo: "This key can't be used to lock messages."
        case .notEncrypted: "This isn't locked."
        case .weakPassword: "That password is too easy to guess."
        case .differentKey: "That's a different key."
        }
    }
}

enum KeyKind: Int32 {
    case quantumResistant = 0
    case classic = 1
}

struct KeyFacts: Equatable {
    var name: String
    var fingerprint: String
    var created: Date
    var quantumEncryption: Bool
    var quantumSigning: Bool
    var canEncrypt: Bool
    var expired: Bool
    var revoked: Bool
    var holdsSecret: Bool

    /// Only a key that is quantum-resistant for both jobs earns the label.
    var quantumResistant: Bool { quantumEncryption && quantumSigning }
}

enum Signer: Equatable {
    case nobody
    /// Position in the list of known keys that was passed in.
    case known(Int)
    case unknown

    fileprivate init(_ number: Int32) {
        switch number {
        case VK_UNSIGNED: self = .nobody
        case VK_UNKNOWN_SIGNER: self = .unknown
        default: self = .known(Int(number))
        }
    }
}

/// What was inside a message, or what a separate signature says.
struct Opened: Equatable {
    /// Empty when a separate signature was checked.
    var data: Data
    var signer: Signer
    /// By the signer's own clock.
    var signedAt: Date?
    /// The signer wrote it for somebody else, who then passed it on.
    var isForOthers: Bool
}

/// What kind of PGP data something is. The numbers match core/src/what.rs.
enum Contents: Int32 {
    case unknown = 0
    case publicKey = 1
    case privateKey = 2
    case lockedMessage = 3
    /// Readable by anyone. It may be signed.
    case openMessage = 4
    /// Only the signature. The file it belongs to is somewhere else.
    case signature = 5
}

/// The only place in the app that talks to the Rust engine. These calls can
/// take a second or more, so never make them on the main thread.
enum Engine {
    /// Call once, before anything else.
    static func start() {
        var provider = AppleQuantum.provider
        vk_set_quantum_provider(&provider)
    }

    static func makeKey(name: String, password: Data, kind: KeyKind, memory: UInt8 = 16) throws -> (secret: Data, publicKey: Data) {
        var secret = VkBuf(), publicKey = VkBuf()
        try check(withSlices([Data(name.utf8), password]) { items, _ in
            vk_make_key(items[0], items[1], kind.rawValue, memory, &secret, &publicKey)
        })
        return (take(secret), take(publicKey))
    }

    static func checkPassword(_ password: Data, for secret: Data) throws {
        try check(withSlices([secret, password]) { items, _ in
            vk_check_password(items[0], items[1])
        })
    }

    /// Changes the password. Also gives a key from another program our strong lock.
    static func relock(_ secret: Data, from old: Data, to new: Data, memory: UInt8 = 16) throws -> Data {
        var out = VkBuf()
        try check(withSlices([secret, old, new]) { items, _ in
            vk_relock(items[0], items[1], items[2], memory, &out)
        })
        return take(out)
    }

    /// The public key with a notice that nobody should use it any more.
    static func retire(_ secret: Data, password: Data, planned: Bool) throws -> Data {
        var out = VkBuf()
        try check(withSlices([secret, password]) { items, _ in
            vk_retire(items[0], items[1], planned, &out)
        })
        return take(out)
    }

    /// The private key as text, still locked with its password.
    static func exportSecret(_ secret: Data, password: Data, forOlderSoftware: Bool) throws -> Data {
        var out = VkBuf()
        try check(withSlices([secret, password]) { items, _ in
            vk_export_secret(items[0], items[1], forOlderSoftware, &out)
        })
        return take(out)
    }

    static func publicPart(of secret: Data) throws -> Data {
        var out = VkBuf()
        try check(withSlices([secret]) { items, _ in vk_public_part(items[0], &out) })
        return take(out)
    }

    static func randomWords(_ count: Int = 6) -> String {
        text(vk_random_words(count))
    }

    /// How many guesses a password would take, as a power of ten.
    static func rate(_ password: String, about name: String) -> Double {
        withSlices([Data(password.utf8), Data(name.utf8)]) { items, _ in
            vk_rate_password(items[0], items[1])
        }
    }

    static var weakestAllowed: Double { vk_weakest_allowed() }

    static func inspect(_ key: Data) throws -> KeyFacts {
        var info = VkKeyInfo()
        try check(withSlices([key]) { items, _ in vk_inspect(items[0], &info) })
        return KeyFacts(
            name: tidy(text(info.name)),
            fingerprint: text(info.fingerprint),
            created: Date(timeIntervalSince1970: TimeInterval(info.created)),
            quantumEncryption: info.quantum_encryption,
            quantumSigning: info.quantum_signing,
            canEncrypt: info.can_encrypt,
            expired: info.expired,
            revoked: info.revoked,
            holdsSecret: info.holds_secret
        )
    }

    /// The text form of a public key, for pasting or saving.
    static func armor(publicKey: Data) throws -> String {
        var out = VkBuf()
        try check(withSlices([publicKey]) { items, _ in vk_armor_public(items[0], &out) })
        return text(out)
    }

    /// Someone else's public key, ready to store: only what its owner signed.
    static func contactKey(_ key: Data) throws -> Data {
        var out = VkBuf()
        try check(withSlices([key]) { items, _ in vk_contact_key(items[0], &out) })
        return take(out)
    }

    /// Joins two copies of the same public key. A retired key stays retired.
    static func merge(_ old: Data, with new: Data) throws -> Data {
        var out = VkBuf()
        try check(withSlices([old, new]) { items, _ in vk_merge_keys(items[0], items[1], &out) })
        return take(out)
    }

    /// Twelve words that stand for one public key.
    static func safetyWords(for key: Data) throws -> [String] {
        var out = VkBuf()
        try check(withSlices([key]) { items, _ in vk_safety_words(items[0], &out) })
        return text(out).split(separator: " ").map(String.init)
    }

    static func encrypt(
        _ data: Data,
        to recipients: [Data],
        signedBy signer: (secret: Data, password: Data)?,
        hideRecipients: Bool,
        asText: Bool
    ) throws -> Data {
        var out = VkBuf()
        let fixed = [data, signer?.secret ?? Data(), signer?.password ?? Data()]
        try check(withSlices(fixed + recipients) { items, count in
            vk_encrypt(items[0], items + 3, count - 3, items[1], items[2], hideRecipients, asText, &out)
        })
        return take(out)
    }

    static func identify(_ data: Data) -> Contents {
        Contents(rawValue: withSlices([data]) { items, _ in vk_identify(items[0]) }) ?? .unknown
    }

    static func decrypt(_ message: Data, with secret: Data, password: Data, known: [Data]) throws -> Opened {
        var out = VkOpened()
        try check(withSlices([message, secret, password] + known) { items, count in
            vk_decrypt(items[0], items[1], items[2], items + 3, count - 3, &out)
        })
        return opened(out)
    }

    /// Reads a message that isn't locked, and checks its signature.
    static func openSigned(_ message: Data, known: [Data]) throws -> Opened {
        var out = VkOpened()
        try check(withSlices([message] + known) { items, count in
            vk_open_signed(items[0], items + 1, count - 1, &out)
        })
        return opened(out)
    }

    /// Text that stays readable, with a signature under it.
    static func signText(_ text: String, with secret: Data, password: Data) throws -> Data {
        var out = VkBuf()
        try check(withSlices([Data(text.utf8), secret, password]) { items, _ in
            vk_sign_text(items[0], items[1], items[2], &out)
        })
        return take(out)
    }

    /// A separate signature for a file.
    static func sign(_ data: Data, with secret: Data, password: Data) throws -> Data {
        var out = VkBuf()
        try check(withSlices([data, secret, password]) { items, _ in
            vk_sign(items[0], items[1], items[2], &out)
        })
        return take(out)
    }

    static func verify(_ data: Data, signature: Data, known: [Data]) throws -> Opened {
        var out = VkOpened()
        try check(withSlices([data, signature] + known) { items, count in
            vk_verify(items[0], items[1], items + 2, count - 2, &out)
        })
        return opened(out)
    }

    // MARK: Checks that run on the phone

    static var checkTitles: [String] {
        (0..<vk_selftest_count()).map { text(vk_selftest_title($0)) }
    }

    static func runCheck(_ index: Int) -> (passed: Bool, note: String) {
        var provider = AppleQuantum.provider
        var note = VkBuf()
        let passed = vk_selftest_run(index, &provider, &note)
        return (passed, text(note))
    }

    // MARK: Moving memory in and out

    private static func check(_ code: Int32) throws {
        guard code != 0 else { return }
        throw EngineError(rawValue: code) ?? .engineFailed
    }

    /// Copies what the engine gave us, then has the engine wipe its own copy.
    private static func take(_ buffer: VkBuf) -> Data {
        defer { vk_free(buffer) }
        guard let start = buffer.ptr, buffer.len > 0 else { return Data() }
        return Data(bytes: start, count: buffer.len)
    }

    private static func opened(_ result: VkOpened) -> Opened {
        Opened(
            data: take(result.data),
            signer: Signer(result.signer),
            signedAt: result.signed_at == 0 ? nil : Date(timeIntervalSince1970: TimeInterval(result.signed_at)),
            isForOthers: result.for_others
        )
    }

    private static func text(_ buffer: VkBuf) -> String {
        String(decoding: take(buffer), as: UTF8.self)
    }

    /// A key's name can hold anything, including characters that hide or
    /// reorder text to imitate another name. Those are taken out.
    private static func tidy(_ name: String) -> String {
        let kept = name.unicodeScalars.filter { letter in
            switch letter.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned: false
            default: true
            }
        }
        let tidied = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces).prefix(80)
        return tidied.isEmpty ? "No name" : String(tidied)
    }

    /// Lends the engine a copy of each item, and wipes the copies afterwards.
    private static func withSlices<Result>(_ items: [Data], _ body: (UnsafePointer<VkSlice>, Int) -> Result) -> Result {
        precondition(!items.isEmpty)
        let copies = items.map { item -> UnsafeMutableRawBufferPointer in
            let copy = UnsafeMutableRawBufferPointer.allocate(byteCount: max(item.count, 1), alignment: 1)
            item.copyBytes(to: copy)
            return copy
        }
        defer {
            for copy in copies {
                if let start = copy.baseAddress {
                    memset_s(start, copy.count, 0, copy.count)
                }
                copy.deallocate()
            }
        }
        let slices = zip(items, copies).map { item, copy in
            VkSlice(ptr: copy.baseAddress.map { UnsafePointer($0.assumingMemoryBound(to: UInt8.self)) }, len: item.count)
        }
        return slices.withUnsafeBufferPointer { buffer in
            body(buffer.baseAddress!, buffer.count)
        }
    }
}

// MARK: The moving code

extension Engine {
    /// A public key as an endless series of QR codes. Safe to use from any thread.
    final class MovingCode: @unchecked Sendable {
        /// The fewest frames that can carry the whole key.
        let parts: Int
        private let sender: OpaquePointer

        init(_ data: Data, easier: Bool) throws {
            var made: OpaquePointer?
            var count: UInt32 = 0
            try Engine.check(Engine.withSlices([data]) { items, _ in
                vk_sender_new(items[0], easier, &made, &count)
            })
            guard let made else { throw EngineError.engineFailed }
            sender = made
            parts = Int(count)
        }

        deinit { vk_sender_free(sender) }

        /// `squares` has `width` times `width` bytes, 1 for dark.
        func frame(_ index: Int) throws -> (width: Int, squares: Data) {
            var squares = VkBuf()
            var width: UInt32 = 0
            try Engine.check(vk_sender_frame(sender, UInt32(truncatingIfNeeded: index), &squares, &width))
            return (Int(width), Engine.take(squares))
        }
    }

    /// Puts a key together from the frames a camera sees. Use it from one
    /// thread at a time.
    final class Collector: @unchecked Sendable {
        enum Heard: Equatable {
            case notOurs
            case progress(have: Int, need: Int)
            case complete(Data)
        }

        private let collector = vk_collector_new()

        deinit { vk_collector_free(collector) }

        func add(_ text: String) -> Heard {
            var have: UInt32 = 0, need: UInt32 = 0
            let answer = Engine.withSlices([Data(text.utf8)]) { items, _ in
                vk_collector_add(collector, items[0], &have, &need)
            }
            switch answer {
            case 0:
                return .progress(have: Int(have), need: Int(need))
            case 1:
                var out = VkBuf()
                guard vk_collector_take(collector, &out) == 0 else { return .notOurs }
                return .complete(Engine.take(out))
            default:
                return .notOurs
            }
        }
    }
}
