import SwiftUI

/// Erases only after being held down, so it can't happen by accident. No
/// password is asked for, because there may be no time, or no password.
struct EraseButton: View {
    private let seconds = 3.0

    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isHeld = false
    @State private var letGo = false
    @State private var isAsking = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // The hint goes in here, so that nothing moves under the finger.
            Text(isHeld ? "Keep holding" : letGo ? "Hold it for 3 seconds" : "Hold to erase everything")
                .font(.display(18, relativeTo: .headline))
                .foregroundStyle(Color(hex: 0xFFC2CD))
                .multilineTextAlignment(.center)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, minHeight: 52)
                .background {
                    ZStack {
                        Color(hex: 0x33131F)
                        Color(hex: 0x7A1F38)
                            .scaleEffect(x: isHeld ? 1 : 0, anchor: .leading)
                            .animation(isHeld ? .linear(duration: seconds) : .easeOut(duration: 0.15), value: isHeld)
                            .opacity(reduceMotion ? 0 : 1)
                    }
                }
                .clipShape(CutCorner())
                .contentShape(Rectangle())
                .onLongPressGesture(minimumDuration: seconds, maximumDistance: 80) {
                    model.flow = .erasing
                } onPressingChanged: { pressing in
                    isHeld = pressing
                    letGo = !pressing
                }
                .sensoryFeedback(.impact(weight: .heavy), trigger: isHeld) { _, new in new }
                .accessibilityElement()
                .accessibilityLabel("Erase everything")
                .accessibilityAddTraits(.isButton)
                // Not everyone can hold a button, so this way asks first.
                .accessibilityAction { isAsking = true }
            Note("Deletes your keys, contacts and settings from this iPhone, and your keys from iCloud. This can't be undone.")
        }
        .task(id: letGo) {
            guard letGo else { return }
            try? await Task.sleep(for: .seconds(3))
            letGo = false
        }
        .confirmationDialog("Erase everything?", isPresented: $isAsking, titleVisibility: .visible) {
            Button("Erase everything", role: .destructive) { model.flow = .erasing }
        } message: {
            Text("Your keys, contacts and settings are deleted. This can't be undone.")
        }
    }
}

/// From the lock screen, for someone who can't get in.
struct ForgottenView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Page {
            PageTitle("If you forgot your password")
            Note("Nobody can reset it, including us. Without it, this key can't open anything, so keep trying if you might remember.")
            Note("If you saved the emergency notice for this key, send it to your contacts. It tells their apps to stop using the key.")
            VStack(alignment: .leading, spacing: 10) {
                FieldLabel("Start over")
                EraseButton()
            }
            .padding(.top, 8)
        } buttons: {
            Button("Back") { dismiss() }
                .buttonStyle(.main)
        }
    }
}

/// Erases as soon as it opens, and says what happened.
struct EraseView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var outcome: Eraser.Outcome?
    @State private var tries = 0

    var body: some View {
        Group {
            if let outcome {
                report(outcome)
            } else {
                WorkingView(text: "Erasing everything")
            }
        }
        .task(id: tries) {
            guard outcome == nil else { return }
            outcome = await model.eraseEverything()
        }
    }

    private func report(_ outcome: Eraser.Outcome) -> some View {
        Page {
            PageTitle(outcome.isComplete ? "Everything is erased" : "Not everything could be erased")
            if outcome.isLockGone, outcome.areFilesGone {
                Note("Your keys, contacts and settings are gone from this iPhone.")
            } else if outcome.isLockGone {
                Warning("Some files are still on this iPhone. Nobody can open them, because the lock they need is gone. Try again, or delete the app.")
            } else {
                Warning("The iPhone's storage didn't answer, so your keys may still be here. Try again.", color: .danger)
            }
            if !outcome.isCloudGone {
                Warning("Your iCloud backup may still be there. It stays locked with your password. Try again.", color: .danger)
            } else if outcome.hadCloudCopies {
                Warning("iCloud and your other Apple devices delete their copies too, but only once this iPhone and those devices are online. Nocturnkey can't see when that has happened.")
            }
            Note("Files you saved yourself, like an exported key or an opened photo, are still where you put them.")
        } buttons: {
            if outcome.isComplete {
                Button("Done") { dismiss() }
                    .buttonStyle(.main)
            } else {
                Button("Try again") {
                    self.outcome = nil
                    tries += 1
                }
                .buttonStyle(.main)
                Button("Close") { dismiss() }
                    .buttonStyle(.second)
            }
        }
    }
}
