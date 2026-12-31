import SwiftUI
import UniformTypeIdentifiers

struct ImportKeyFlow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Step {
        case pick, details, password, working
        case done(AppModel.Item, String)
    }

    @State private var step: Step = .pick
    @State private var isPicking = false
    @State private var file = Data()
    @State private var facts: KeyFacts?
    @State private var oldPassword = ""
    @State private var place: KeyPlace = .device
    @State private var problem: String?

    var body: some View {
        Group {
            switch step {
            case .pick:
                pick
            case .details:
                details
            case .password:
                PasswordMaker(title: "Choose a new password", name: facts?.name ?? "", button: "Bring in my key") { new in
                    bringIn(new)
                }
            case .working:
                WorkingView(text: "Bringing in your key")
            case .done(let item, let password):
                KeyMadeView(item: item, title: "Your key is here") {
                    model.open(item.id, password: Data(password.utf8))
                    dismiss()
                }
            }
        }
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [.item]) { result in
            read(result)
        }
    }

    private var pick: some View {
        Page {
            PageTitle("Bring in your key")
            Note("Export your private key from the other program as a file, get it onto this iPhone with AirDrop or a cable, and choose it here.")
            Note("If the file is protected by a password, Nocturnkey asks for it. Then it gives the key a stronger lock.")
            Warning("Delete the file afterwards, and empty Recently Deleted in Files.")
            ProblemNote(problem)
        } buttons: {
            Button("Choose a file") {
                problem = nil
                isPicking = true
            }
            .buttonStyle(.main)
            Button("Cancel") { dismiss() }
                .buttonStyle(.second)
        }
    }

    private var details: some View {
        Page {
            if let facts {
                Beside(spacing: 14) {
                    KeyPattern(facts).frame(width: 84)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(facts.name)
                            .font(.display(24))
                            .foregroundStyle(Color.ink)
                        KeyLabel(facts: facts)
                    }
                }
            }
            PasswordField(label: "The file's password", text: $oldPassword)
            Note("Leave this empty if the file has no password.")
            PlacePicker(place: $place)
            ProblemNote(problem)
        } buttons: {
            Button("Next") {
                problem = nil
                step = .password
            }
            .buttonStyle(.main)
            Button("Cancel") { dismiss() }
                .buttonStyle(.second)
        }
    }

    private func read(_ result: Result<URL, Error>) {
        guard case .success(let url) = result else { return }
        let data: Data
        do {
            data = try KeyFile.read(url)
        } catch KeyFile.Failure.tooBig {
            problem = plainWords(KeyFile.Failure.tooBig)
            return
        } catch {
            problem = "That file couldn't be read."
            return
        }
        Task {
            do {
                facts = try await model.preview(data)
                file = data
                step = .details
            } catch {
                problem = plainWords(error)
            }
        }
    }

    private func bringIn(_ new: String) {
        step = .working
        Task {
            do {
                let item = try await model.importKey(file, oldPassword: oldPassword, newPassword: new, place: place)
                step = .done(item, new)
            } catch {
                problem = (error as? EngineError) == .wrongPassword
                    ? "The file's password isn't right."
                    : plainWords(error)
                step = .details
            }
        }
    }
}
