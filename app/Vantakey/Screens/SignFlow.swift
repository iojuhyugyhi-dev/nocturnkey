import SwiftUI

struct SignFlow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Way {
        case text, file
    }

    @State private var way: Way = .text
    @State private var text = ""
    @State private var file: PickedFile?
    @State private var isWorking = false
    @State private var package: Package?
    @State private var problem: String?
    @State private var hasStarted = false

    var body: some View {
        Group {
            if let package {
                SendView(
                    title: "It's signed",
                    note: package.text == nil
                        ? "The signature is a small file of its own. Send it together with the file you signed, and whoever has your public key can check them."
                        : "Anyone can read it, and whoever has your public key can check that it's from you.",
                    package: package
                ) { dismiss() }
            } else if isWorking {
                WorkingView(text: "Signing it")
            } else {
                write
            }
        }
        .onAppear {
            guard !hasStarted else { return }
            hasStarted = true
            if let handed = model.takeOpenedFile() {
                way = .file
                file = handed
            }
        }
    }

    private var write: some View {
        let isRetired = model.active.map { $0.facts.revoked || $0.facts.expired } ?? true
        return Page {
            PageTitle("Sign")
            Note("A signature proves that it's from you and that nobody changed it. It doesn't hide anything: anyone can read what you sign.")
            if isRetired {
                Warning("You retired this key, so it can't sign any more. Use another key, or make a new one under Keys.", color: .danger)
            } else {
                TwoWays(first: ("Text", .text), second: ("File", .file), choice: $way)
                if way == .text {
                    WritingBox(label: "Your text", text: $text)
                } else {
                    VStack(alignment: .leading, spacing: 10) {
                        FieldLabel("What to sign")
                        FileChooser(file: $file, allowsPhotos: false)
                        Note("The file isn't changed, so a photo keeps its location and a document keeps its author's name.")
                    }
                }
                Warning("You can't take a signature back. Anyone who gets this can prove that \(model.active?.facts.name ?? "this key") signed it.")
            }
            ProblemNote(problem)
        } buttons: {
            Beside {
                Button("Cancel") { dismiss() }
                    .buttonStyle(.second)
                Button("Sign", action: sign)
                    .buttonStyle(.main)
                    .disabled(
                        isRetired || (way == .text
                            ? text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            : file == nil)
                    )
            }
        }
    }

    private func sign() {
        problem = nil
        isWorking = true
        Task {
            do {
                if way == .text {
                    package = try await model.sign(text)
                } else if let file {
                    package = try await model.sign(file)
                }
                text = ""
                file = nil
            } catch {
                problem = plainWords(error)
            }
            isWorking = false
        }
    }
}
