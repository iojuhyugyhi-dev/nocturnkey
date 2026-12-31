import Accessibility
import PhotosUI
import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass

/// Notices that somebody is using the app: touches, typing, and moving around
/// with VoiceOver or Switch Control. It only knows that something happened,
/// never what or where.
@MainActor
final class TouchWatch: NSObject, UIGestureRecognizerDelegate {
    static let shared = TouchWatch()
    private var noticed: (() -> Void)?

    func start(_ noticed: @escaping () -> Void) {
        let isFirst = self.noticed == nil
        self.noticed = noticed
        guard isFirst else { return }
        let center = NotificationCenter.default
        for name in [
            UITextField.textDidChangeNotification, UITextView.textDidChangeNotification,
            UIAccessibility.elementFocusedNotification,
        ] {
            center.addObserver(self, selector: #selector(somethingHappened), name: name, object: nil)
        }
        center.addObserver(self, selector: #selector(windowAppeared(_:)), name: UIWindow.didBecomeKeyNotification, object: nil)
        for scene in UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }) {
            scene.windows.forEach(watch)
        }
    }

    @objc private func somethingHappened() {
        noticed?()
    }

    @objc private func windowAppeared(_ note: Notification) {
        if let window = note.object as? UIWindow { watch(window) }
    }

    private func watch(_ window: UIWindow) {
        guard window.gestureRecognizers?.contains(where: { $0 is AnyTouch }) != true else { return }
        let touch = AnyTouch(target: nil, action: nil)
        touch.noticed = { [weak self] in self?.noticed?() }
        touch.cancelsTouchesInView = false
        touch.delaysTouchesEnded = false
        touch.delegate = self
        window.addGestureRecognizer(touch)
    }

    func gestureRecognizer(
        _ recognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer
    ) -> Bool {
        true
    }
}

/// Sees every touch and claims none of them.
private final class AnyTouch: UIGestureRecognizer {
    var noticed: (() -> Void)?

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        noticed?()
        state = .failed
    }
}

/// The countdown before the app locks. It has a window of its own, so it shows
/// above everything else, and touches go right through it.
@MainActor
final class LockBanner {
    private var window: UIWindow?
    private var host: UIHostingController<LockBannerView>?

    func show(_ seconds: Int?) {
        guard let seconds else {
            window?.isHidden = true
            window = nil
            host = nil
            return
        }
        if let host {
            host.rootView = LockBannerView(seconds: seconds)
        } else {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            guard let scene = scenes.first(where: { $0.activationState == .foregroundActive }) else { return }
            let made = UIWindow(windowScene: scene)
            made.windowLevel = .alert
            made.isUserInteractionEnabled = false
            made.backgroundColor = .clear
            made.overrideUserInterfaceStyle = .dark
            let view = UIHostingController(rootView: LockBannerView(seconds: seconds))
            view.view.backgroundColor = .clear
            made.rootViewController = view
            made.isHidden = false
            window = made
            host = view
            AccessibilityNotification.Announcement("Locking in \(seconds) seconds. Touch the screen to stay.").post()
        }
    }
}

private struct LockBannerView: View {
    let seconds: Int

    var body: some View {
        VStack {
            HStack(spacing: 12) {
                Image(systemName: "lock.fill").foregroundStyle(Color.classic)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Locking in \(seconds)")
                        .font(.strong(16))
                        .monospacedDigit()
                        .foregroundStyle(Color.ink)
                    Text("Touch the screen to stay.")
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(Color(hex: 0x2B2415))
            .clipShape(CutCorner(cut: 12))
            .padding(.horizontal, 16)
            .padding(.top, 4)
            Spacer()
        }
        .dynamicTypeSize(...DynamicTypeSize.accessibility2)
        .accessibilityHidden(true)
    }
}

/// Apple's own panels for picking, saving and sharing run outside the app, so
/// touches in them can't be noticed.
@MainActor
enum ApplePanel {
    static var isShown: Bool {
        let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
        return windows.contains { window in
            var next = window.rootViewController
            while let shown = next {
                if isPanel(shown) { return true }
                next = shown.presentedViewController
            }
            return false
        }
    }

    private static func isPanel(_ screen: UIViewController) -> Bool {
        screen is UIActivityViewController || screen is UIDocumentPickerViewController
            || screen is PHPickerViewController || screen.children.contains(where: isPanel)
    }
}

extension View {
    /// For screens where people stop touching the phone for a good reason, like
    /// holding it up to be scanned. The app then waits at least five minutes.
    func staysOpenLonger(while isOn: Bool = true) -> some View {
        modifier(Patience(isOn: isOn))
    }
}

private struct Patience: ViewModifier {
    @Environment(AppModel.self) private var model
    @State private var id = UUID()
    let isOn: Bool

    func body(content: Content) -> some View {
        content
            .onAppear { model.setPatience(isOn, for: id) }
            .onChange(of: isOn) { _, new in model.setPatience(new, for: id) }
            .onDisappear { model.setPatience(false, for: id) }
    }
}
