import Foundation

/// What the user picked under Safety. If these can't be read, the app falls
/// back to the values here, which are the careful ones.
struct SafetySettings: Codable, Equatable {
    /// Seconds without a touch before the app locks.
    var lockAfter = 60
    /// Off, because someone could hold the phone up to the user's face.
    var usesFace = false
    var hidesPreview = true
    var clearsCopies = true
}
