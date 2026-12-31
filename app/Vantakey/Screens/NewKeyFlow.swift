import SwiftUI

struct NewKeyFlow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Step {
        case details, password, making
        case done(AppModel.Item, String)
    }

    @State private var step: Step = .details
    @State private var name = ""
    @State private var kind: KeyKind = .quantumResistant
    @State private var place: KeyPlace = .device
    @State private var problem: String?

    var body: some View {
        switch step {
        case .details:
            details
        case .password:
            PasswordMaker(title: "Choose a password", name: trimmedName, button: "Make my key", done: make)
        case .making:
            WorkingView(text: "Making your key")
        case .done(let item, let password):
            KeyMadeView(item: item, title: "Your key is ready") {
                model.open(item.id, password: Data(password.utf8))
                dismiss()
            }
        }
    }

    private var details: some View {
        Page {
            PageTitle("Make a new key")
            VStack(alignment: .leading, spacing: 6) {
                FieldLabel("Name on the key").accessibilityHidden(true)
                TextField("Name on the key", text: $name, prompt: Text(""))
                    .autocorrectionDisabled()
                    .modifier(FieldBox())
                Text("A nickname is fine. Anyone with your public key can see it.")
                    .font(.reading(14, relativeTo: .subheadline))
                    .foregroundStyle(Color.quiet)
            }
            VStack(alignment: .leading, spacing: 8) {
                FieldLabel("Kind of key")
                ChoiceCard(
                    title: "Quantum-resistant",
                    detail: "Best choice. Works with up-to-date apps.",
                    color: .quantum,
                    isOn: kind == .quantumResistant
                ) { kind = .quantumResistant }
                ChoiceCard(
                    title: "Classic",
                    detail: "For people on older PGP software.",
                    tag: "Not quantum proof",
                    color: .classic,
                    isOn: kind == .classic
                ) { kind = .classic }
            }
            PlacePicker(place: $place)
            ProblemNote(problem)
        } buttons: {
            Button("Next") {
                problem = nil
                step = .password
            }
            .buttonStyle(.main)
            .disabled(trimmedName.isEmpty)
            Button("Cancel") { dismiss() }
                .buttonStyle(.second)
        }
    }

    private var trimmedName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func make(_ password: String) {
        step = .making
        Task {
            do {
                let item = try await model.makeKey(name: trimmedName, kind: kind, place: place, password: password)
                step = .done(item, password)
            } catch {
                problem = plainWords(error)
                step = .details
            }
        }
    }
}

struct WorkingView: View {
    let text: String

    var body: some View {
        VStack(spacing: 18) {
            ProgressView().controlSize(.large).tint(Color.quantum)
            Text(text)
                .font(.display(24))
                .foregroundStyle(Color.ink)
                .multilineTextAlignment(.center)
        }
        .padding(.horizontal, 20)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color.ground.ignoresSafeArea())
        .accessibilityElement(children: .combine)
    }
}

/// Shown once, right after a key is made or brought in.
struct KeyMadeView: View {
    let item: AppModel.Item
    let title: String
    let finish: () -> Void

    @State private var isSaving = false
    @State private var file: KeyFile?

    var body: some View {
        Page {
            KeyPattern(item.facts)
                .frame(maxWidth: 220)
                .frame(maxWidth: .infinity)
            PageTitle(title)
            Beside(spacing: 8) {
                KeyLabel(facts: item.facts)
                Text(item.key.place.title)
                    .font(.reading(15, relativeTo: .subheadline))
                    .foregroundStyle(Color.quiet)
            }
            Note("This pattern belongs to your key. It helps you spot it, but it isn't proof of anything.")
            VStack(alignment: .leading, spacing: 8) {
                FieldLabel("Optional: save an emergency notice")
                Note("If you ever lose this key or its password, sending this file to your contacts tells their apps to stop using it. Keep it somewhere other than this iPhone. Anyone who has it can cancel your key, but can't read your messages.")
            }
            .padding(14)
            .background(Color.panel)
            .clipShape(CutCorner(cut: 14, topLeft: false))
        } buttons: {
            Button("Done", action: finish)
                .buttonStyle(.main)
            Button("Save the emergency notice") {
                file = KeyFile(data: PublicKeyText.make(item.key.emergencyNotice))
                isSaving = true
            }
                .buttonStyle(.second)
        }
        .fileExporter(
            isPresented: $isSaving,
            document: file,
            contentType: .data,
            defaultFilename: "\(item.facts.fileTitle) emergency notice.asc"
        ) { _ in }
    }
}
