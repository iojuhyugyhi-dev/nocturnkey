import SwiftUI
import UIKit

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var phase
    @State private var banner = LockBanner()

    var body: some View {
        @Bindable var model = model
        ZStack {
            Color.ground.ignoresSafeArea()
            switch model.stage {
            case .starting:
                ProgressView().tint(Color.quantum)
            case .unavailable:
                UnavailableView()
            case .noKeys:
                WelcomeView()
            case .locked:
                LockedView()
            case .open:
                MainView()
            }
        }
        .fullScreenCover(item: $model.flow) { flow in
            Group {
                screen(for: flow)
            }
            .environment(\.isInFlow, true)
        }
        .task {
            TouchWatch.shared.start { model.someoneIsHere() }
            await model.start()
        }
        .alert(
            "That file didn't open",
            isPresented: Binding(get: { model.fileProblem != nil }, set: { if !$0 { model.fileProblem = nil } })
        ) {
            Button("OK") {}
        } message: {
            Text(model.fileProblem ?? "")
        }
        .onChange(of: model.secondsLeft) { _, left in banner.show(left) }
        .onOpenURL { model.opened($0) }
        .onChange(of: phase) { _, new in
            switch new {
            case .background: model.leftApp()
            case .active: model.cameBack()
            default: break
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)) { _ in
            // The iPhone itself is being locked.
            if model.stage == .open { model.lock() }
        }
    }

    @ViewBuilder private func screen(for flow: AppModel.Flow) -> some View {
        switch flow {
        case .making: NewKeyFlow()
        case .importing: ImportKeyFlow()
        case .sharing: ShareKeyView()
        case .addingContact: AddContactFlow()
        case .encrypting: EncryptFlow()
        case .decrypting: ReadFlow(purpose: .decrypt)
        case .signing: SignFlow()
        case .verifying: ReadFlow(purpose: .verify)
        case .handed: HandedView()
        case .forgotten: ForgottenView()
        case .erasing: EraseView()
        }
    }
}

private struct UnavailableView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Page {
            PageTitle("Can't reach your keys")
            Note("They haven't been deleted. The iPhone's storage didn't answer, which can happen right after a restart. Unlock the iPhone and try again.")
        } buttons: {
            Button("Try again") {
                Task { await model.reload() }
            }
            .buttonStyle(.main)
        }
    }
}

struct WelcomeView: View {
    @Environment(AppModel.self) private var model

    private let pattern: [UInt8] = [0xDB, 0xE2, 0xD9, 0x7B, 0x9B, 0x44, 0xC8, 0x2A, 0xB6, 0x44, 0xDD, 0x9F]

    var body: some View {
        Page {
            KeyPattern(bytes: pattern)
                .frame(maxWidth: 240)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            PageTitle("Your messages, locked by you")
            Note("Make a key. Give out the public half so people can lock messages for you. Only your private half, and your password, can open them.")
            if model.unreadable > 0 {
                UnreadableWarning(count: model.unreadable)
            }
            Warning("This app hasn't been independently audited yet. Don't rely on it if your safety depends on it.")
        } buttons: {
            Button("Make my key") { model.flow = .making }
                .buttonStyle(.main)
            Button("I already have a PGP key") { model.flow = .importing }
                .buttonStyle(.second)
        }
    }
}

struct UnreadableWarning: View {
    let count: Int

    var body: some View {
        Warning(
            count == 1
                ? "One stored key can't be opened. It may have been copied from another iPhone."
                : "\(count) stored keys can't be opened. They may have been copied from another iPhone.",
            color: .danger
        )
    }
}

struct LockedView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var problem: String?
    @State private var isWorking = false
    @State private var face: AppModel.FaceState = .off

    var body: some View {
        Page {
            if let active = model.active {
                KeyPattern(bytes: active.facts.fingerprintBytes, color: Color(hex: 0x3B4D5E), split: nil)
                    .frame(maxWidth: 230)
                    .frame(maxWidth: .infinity)
                    .padding(.top, 20)
                PageTitle("Locked")
                    .frame(maxWidth: .infinity)
                if model.openedFile != nil {
                    Note("Unlock to go on with your file.")
                }
                PasswordField(label: "Password for \(active.facts.name)", text: $password, submit: unlock)
                    .disabled(isWorking)
                ProblemNote(problem)
                if case .passwordFirst(let name) = face {
                    Note("Type your password this time. \(name) works again after that. This keeps you from forgetting it.")
                }
                if model.items.count > 1 {
                    Menu("Use a different key") {
                        ForEach(model.items) { item in
                            Button(item.facts.name) {
                                password = ""
                                problem = nil
                                model.switchTo(item.id)
                            }
                        }
                    }
                    .font(.strong(16))
                    .frame(minHeight: 44)
                }
                Button("Forgot your password?") { model.flow = .forgotten }
                    .font(.strong(16))
                    .multilineTextAlignment(.leading)
                    .frame(minHeight: 44)
            }
            if model.unreadable > 0 {
                UnreadableWarning(count: model.unreadable)
            }
        } buttons: {
            Button(isWorking ? "Unlocking" : "Unlock", action: unlock)
                .buttonStyle(.main)
                .disabled(password.isEmpty || isWorking)
            if case .ready(let name) = face {
                Button("Use \(name)", action: useFace)
                    .buttonStyle(.second)
                    .disabled(isWorking)
            }
        }
        .task(id: model.active?.id) { face = await model.faceState() }
    }

    private func useFace() {
        isWorking = true
        problem = nil
        Task {
            do {
                try await model.unlockWithFace()
            } catch where FaceUnlock.wasCanceled(error) {
                // They'd rather type.
            } catch {
                problem = plainWords(error)
                face = await model.faceState()
            }
            isWorking = false
        }
    }

    private func unlock() {
        guard !password.isEmpty, !isWorking else { return }
        isWorking = true
        problem = nil
        Task {
            do {
                try await model.unlock(password)
            } catch {
                problem = plainWords(error)
            }
            password = ""
            isWorking = false
        }
    }
}

struct MainView: View {
    enum Tab: String, CaseIterable {
        case home = "Home"
        case keys = "Keys"
        case contacts = "Contacts"
        case safety = "Safety"

        var symbol: String {
            switch self {
            case .home: "hexagon"
            case .keys: "key"
            case .contacts: "person"
            case .safety: "shield"
            }
        }
    }

    @Environment(AppModel.self) private var model
    @State private var tab: Tab = .home

    var body: some View {
        // Stacked rather than inset: an inset doesn't reach into a NavigationStack,
        // so the bar would cover the buttons at the bottom of a page.
        VStack(spacing: 0) {
            Group {
                switch tab {
                case .home: HomeView()
                case .keys: KeysView()
                case .contacts: ContactsView()
                case .safety: SafetyView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            HStack(spacing: 0) {
                ForEach(Tab.allCases, id: \.self) { item in
                    Button {
                        tab = item
                        model.someoneIsHere()
                    } label: {
                        VStack(spacing: 3) {
                            Image(systemName: item.symbol)
                                .font(.system(size: 20, weight: .semibold))
                                // The symbols differ in height, and the words below should line up.
                                .frame(height: 24)
                                .accessibilityHidden(true)
                            Text(item.rawValue)
                                .font(.strong(13, relativeTo: .caption))
                        }
                        .foregroundStyle(tab == item ? Color.quantum : Color.quiet)
                        .frame(maxWidth: .infinity, minHeight: 50)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(tab == item ? .isSelected : [])
                    .accessibilityShowsLargeContentViewer()
                }
            }
            .dynamicTypeSize(...DynamicTypeSize.xxLarge)
            .accessibilityElement(children: .contain)
            .accessibilityAddTraits(.isTabBar)
            .padding(.top, 6)
            .background(Color(hex: 0x0B0E15).ignoresSafeArea())
            .overlay(alignment: .top) {
                Rectangle().fill(Color.line).frame(height: 1)
            }
        }
    }
}
