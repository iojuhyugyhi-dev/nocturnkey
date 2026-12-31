import SwiftUI
import UIKit

@main
struct VantakeyApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = AppModel()

    init() {
        Engine.start()
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .preferredColorScheme(.dark)
                .tint(Color.quantum)
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate {
    private let shield = PrivacyShield()

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        shield.start()
        return true
    }

    /// Other companies' keyboards could record what is typed, so they stay off.
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier identifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        identifier != .keyboard
    }
}

/// Covers everything, sheets included, before iOS takes its picture of the app
/// for the app switcher.
@MainActor
final class PrivacyShield: NSObject {
    /// Set from the user's choice under Safety.
    static var isOn = true
    private var cover: UIWindow?

    func start() {
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(hide(_:)), name: UIScene.willDeactivateNotification, object: nil)
        center.addObserver(self, selector: #selector(show(_:)), name: UIScene.didActivateNotification, object: nil)
    }

    @objc private func hide(_ note: Notification) {
        guard Self.isOn, cover == nil, let scene = note.object as? UIWindowScene else { return }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        window.rootViewController = UIHostingController(rootView: CoverView())
        window.isHidden = false
        cover = window
    }

    @objc private func show(_ note: Notification) {
        cover?.isHidden = true
        cover = nil
    }
}

private struct CoverView: View {
    var body: some View {
        ZStack {
            Color.ground.ignoresSafeArea()
            Text("Nocturnkey")
                .font(.display(24))
                .foregroundStyle(Color.quiet)
        }
    }
}
