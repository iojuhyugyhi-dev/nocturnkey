import Accessibility
import UIKit
import UniformTypeIdentifiers

@MainActor
enum Clipboard {
    private static var ours: Int?

    /// For text that anyone may see, like a public key or a locked message.
    static func copyOpenly(_ text: String) {
        UIPasteboard.general.string = text
        AccessibilityNotification.Announcement("Copied").post()
    }

    /// For text that should stay private. It never goes to the user's other devices.
    static func copy(_ text: String, clearsAfterAMinute: Bool = true) {
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if clearsAfterAMinute {
            options[.expirationDate] = Date().addingTimeInterval(60)
        }
        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: options)
        ours = UIPasteboard.general.changeCount
        AccessibilityNotification.Announcement("Copied").post()
    }

    /// Empties the clipboard, unless something else was copied since.
    static func clearOurs() {
        if let ours, UIPasteboard.general.changeCount == ours {
            UIPasteboard.general.items = []
        }
        ours = nil
    }
}
