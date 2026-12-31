import SwiftUI

/// Decrypt and Verify. Both take whatever PGP text or file they get, because
/// people can't always tell which one they were sent.
struct ReadFlow: View {
    enum Purpose {
        case decrypt, verify
    }

    let purpose: Purpose

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Step {
        case start
        case working
        case opened(Reading)
        case altered(Altered)
        /// A signature came in. The file it belongs to is still missing.
        case needsFile(Data)
        /// A plain file came in. Its signature is still missing.
        case needsSignature(PickedFile)
        case isKey(Data)
        case replying(String, Reading)
    }

    enum Altered {
        case locked, signed, separate
    }

    @State private var step: Step = .start
    @State private var file: PickedFile?
    @State private var problem: String?
    @State private var hasStarted = false

    var body: some View {
        Group {
            switch step {
            case .start: start
            case .working: WorkingView(text: purpose == .decrypt ? "Opening it" : "Checking it")
            case .opened(let reading):
                ReadingView(
                    reading: reading,
                    purpose: purpose,
                    reply: { step = .replying($0, reading) },
                    done: { dismiss() }
                )
            case .altered(let what): AlteredView(what: what, again: again, done: { dismiss() })
            case .needsFile(let signature): needsFile(signature)
            case .needsSignature(let picked): needsSignature(picked)
            case .isKey(let key): isKey(key)
            case .replying(let contact, let reading):
                EncryptFlow(replyingTo: contact) { step = .opened(reading) }
            }
        }
        .onAppear {
            guard !hasStarted else { return }
            hasStarted = true
            if let handed = model.takeOpenedFile() { look(at: handed.data, file: handed) }
        }
    }

    // MARK: Getting it

    private var start: some View {
        Page {
            PageTitle(purpose == .decrypt ? "Decrypt" : "Verify")
            Note(
                purpose == .decrypt
                    ? "Open something that was locked for your key, \(model.active?.facts.name ?? "")."
                    : "See who signed something, and that nobody changed it since."
            )
            ProblemNote(problem)
            VStack(alignment: .leading, spacing: 10) {
                FieldLabel(purpose == .decrypt ? "Did it come as text?" : "Is it signed text?")
                PasteText { look(at: $0) }
                Note("Copy the whole message first, from the line with BEGIN PGP to the line with END. The Paste button lights up when there is something to paste.")
            }
            VStack(alignment: .leading, spacing: 10) {
                FieldLabel("Is it a file?")
                FileChooser(file: $file, allowsPhotos: false)
                if purpose == .verify {
                    Note("If the signature is a separate file, choose either one first.")
                }
            }
            .padding(.top, 6)
        } buttons: {
            Button("Cancel") { dismiss() }
                .buttonStyle(.second)
        }
        .onChange(of: file) { _, picked in
            guard let picked else { return }
            file = nil
            look(at: picked.data, file: picked)
        }
    }

    private func again() {
        problem = nil
        file = nil
        step = .start
    }

    private func fail(_ error: Error) {
        if case EngineError.notForYou = error {
            problem = model.items.count > 1
                ? "This wasn't locked for the key you're using. It may be for one of your other keys. Switch to it under Keys and try again."
                : "This wasn't locked for your key. It may be meant for someone else, or for a key you no longer have."
        } else {
            problem = plainWords(error)
        }
        step = .start
    }

    private func look(at data: Data, file: PickedFile? = nil) {
        problem = nil
        step = .working
        Task {
            var contents = Contents.unknown
            do {
                contents = try await offMain { Engine.identify(data) }
                switch contents {
                case .lockedMessage, .openMessage:
                    step = .opened(try await model.read(data, isLocked: contents == .lockedMessage))
                case .signature:
                    step = .needsFile(data)
                case .publicKey:
                    step = .isKey(data)
                case .privateKey:
                    throw ContactBook.Problem.privateKey
                case .unknown:
                    guard purpose == .verify, let file else { throw EngineError.malformed }
                    step = .needsSignature(file)
                }
            } catch EngineError.altered {
                step = .altered(contents == .lockedMessage ? .locked : .signed)
            } catch {
                fail(error)
            }
        }
    }

    // MARK: A signature in a file of its own

    private func needsFile(_ signature: Data) -> some View {
        Page {
            PageTitle("Now the file itself")
            Note("What you picked is only the signature. Choose the file that came with it.")
            FileChooser(file: $file, allowsPhotos: false)
        } buttons: {
            Button("Back", action: again)
                .buttonStyle(.second)
        }
        .onChange(of: file) { _, picked in
            guard let picked else { return }
            file = nil
            check(picked, signature)
        }
    }

    private func needsSignature(_ picked: PickedFile) -> some View {
        Page {
            PageTitle("Now its signature")
            Note("There's no signature inside \(picked.name). Choose the small file that came with it. It usually ends in .asc or .sig.")
            ProblemNote(problem)
            FileChooser(file: $file, title: "Choose the signature", allowsPhotos: false)
        } buttons: {
            Button("Back", action: again)
                .buttonStyle(.second)
        }
        .onChange(of: file) { _, signature in
            guard let signature else { return }
            file = nil
            problem = nil
            Task {
                let contents = try? await offMain { Engine.identify(signature.data) }
                if contents == .signature {
                    check(picked, signature.data)
                } else {
                    problem = "That isn't a signature."
                }
            }
        }
    }

    private func check(_ picked: PickedFile, _ signature: Data) {
        step = .working
        Task {
            do {
                step = .opened(try await model.verify(picked, signature: signature))
            } catch EngineError.altered {
                step = .altered(.separate)
            } catch {
                fail(error)
            }
        }
    }

    private func isKey(_ key: Data) -> some View {
        Page {
            PageTitle("That's a public key")
            Note("It isn't a message. It belongs with your contacts, so you can lock things for its owner and check what they sign.")
        } buttons: {
            Button("Look at the key") { model.addContact(from: key) }
                .buttonStyle(.main)
            Button("Back", action: again)
                .buttonStyle(.second)
        }
    }
}

/// Nothing inside is shown, not even a little.
private struct AlteredView: View {
    let what: ReadFlow.Altered
    let again: () -> Void
    let done: () -> Void

    var body: some View {
        Page {
            Image(systemName: "xmark.shield")
                .font(.system(size: 64, weight: .semibold))
                .foregroundStyle(Color.danger)
                .accessibilityHidden(true)
                .padding(.top, 20)
            PageTitle(title)
            Note(detail, color: .ink)
            VStack(alignment: .leading, spacing: 6) {
                FieldLabel("What to do")
                Note("Ask for it again a different way.")
                Note("If it fails twice, call the person before you reply.")
            }
            .padding(.top, 4)
        } buttons: {
            Beside {
                Button("Try another", action: again)
                    .buttonStyle(.second)
                Button("Close", action: done)
                    .buttonStyle(.main)
            }
        }
    }

    private var title: String {
        switch what {
        case .locked: "This was changed after it was locked"
        case .signed: "This was changed after it was signed"
        case .separate: "The file and the signature don't match"
        }
    }

    private var detail: String {
        switch what {
        case .locked, .signed:
            "It could be damage from copying, or someone may have altered it. Nothing inside is shown, because none of it can be trusted."
        case .separate:
            "The file was changed after it was signed, or this signature belongs to a different file. Don't trust the file."
        }
    }
}
