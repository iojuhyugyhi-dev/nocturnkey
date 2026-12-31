import SwiftUI

struct SafetyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var phase
    @State private var faceName: String?
    @State private var isAskingFace = false
    @State private var problem: String?

    private let limits = [
        "Who you talk to, and when",
        "Anything on a phone that has been hacked, or that your employer manages",
        "What the other person does with your message",
    ]

    var body: some View {
        NavigationStack {
            Page {
                PageTitle("Safety")
                locking
                switches
                cannotHide
                Warning("Not independently audited yet. Don't rely on it if your safety depends on it.")
                Note("Other companies' keyboards are switched off here, because they could record what you type.")
                NavigationLink {
                    EngineCheckView()
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbarBackground(Color.ground, for: .navigationBar)
                } label: {
                    RowLabel(title: "Check this iPhone", symbol: "checklist")
                }
                .buttonStyle(.plain)
                EraseButton()
                    .padding(.top, 12)
            } buttons: {
                EmptyView()
            }
            .toolbar(.hidden, for: .navigationBar)
        }
        .onAppear { faceName = FaceUnlock.name }
        // They may have just set it up in Settings.
        .onChange(of: phase) { _, new in
            if new == .active { faceName = FaceUnlock.name }
        }
    }

    private var locking: some View {
        VStack(alignment: .leading, spacing: 8) {
            FieldLabel("Lock after")
            TwoWays(first: ("1 minute", 60), second: ("5 minutes", 300), choice: setting(\.lockAfter))
            Note("This is how long it waits when nobody touches the screen. It also locks 20 seconds after you leave the app, and as soon as you lock the iPhone.")
        }
    }

    private var switches: some View {
        VStack(alignment: .leading, spacing: 0) {
            let name = faceName ?? "Face ID"
            row {
                SwitchRow(
                    title: "Unlock with \(name)",
                    detail: faceName == nil && !model.safety.usesFace
                        ? "Set up \(name) in the iPhone's Settings first."
                        : name == "Touch ID"
                            ? "Off is safer. Someone could hold your finger to the phone. You still type your password once a week, so you don't forget it."
                            : "Off is safer. Someone could hold the phone up to your face. You still type your password once a week, so you don't forget it.",
                    isOn: Binding(get: { model.safety.usesFace }, set: setFace)
                )
                .disabled(isAskingFace || (faceName == nil && !model.safety.usesFace))
                ProblemNote(problem)
            }
            row {
                SwitchRow(
                    title: "Hide the app preview",
                    detail: "Shows a blank card when you switch apps.",
                    isOn: setting(\.hidesPreview)
                )
            }
            row {
                SwitchRow(
                    title: "Clear copied text",
                    detail: "After 60 seconds. Copied passwords are always cleared.",
                    isOn: setting(\.clearsCopies)
                )
            }
        }
    }

    private func row(@ViewBuilder _ content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8, content: content)
            .padding(.vertical, 12)
            .overlay(alignment: .top) {
                Rectangle().fill(Color.line).frame(height: 1)
            }
    }

    private var cannotHide: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("What Nocturnkey can't hide")
                .font(.display(19, relativeTo: .headline))
                .foregroundStyle(Color.ink)
                .accessibilityAddTraits(.isHeader)
            ForEach(limits, id: \.self) { limit in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Rectangle().fill(Color.classic).frame(width: 7, height: 7)
                    Note(limit)
                }
            }
            Note("Contacting a newsroom without being identified? Use its SecureDrop page.")
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.panel)
        .clipShape(CutCorner(cut: 14, topLeft: false))
    }

    private func setting<Value>(_ path: WritableKeyPath<SafetySettings, Value>) -> Binding<Value> {
        Binding(
            get: { model.safety[keyPath: path] },
            set: { new in model.changeSafety { $0[keyPath: path] = new } }
        )
    }

    private func setFace(_ isOn: Bool) {
        problem = nil
        isAskingFace = true
        Task {
            do {
                if isOn { try await model.turnFaceOn() } else { try await model.turnFaceOff() }
            } catch where FaceUnlock.wasCanceled(error) {
                // They changed their mind.
            } catch {
                problem = "\(faceName ?? "Face ID") couldn't be switched \(isOn ? "on" : "off"). Nothing was changed."
            }
            isAskingFace = false
        }
    }
}
