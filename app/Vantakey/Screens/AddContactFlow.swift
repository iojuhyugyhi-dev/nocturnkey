import SwiftUI

struct AddContactFlow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Step {
        case choose, scan, paste, looking
        case review(ContactBook.Incoming)
        case done(ContactBook.Contact, String)
    }

    @State private var step: Step = .choose
    @State private var isPicking = false
    @State private var name = ""
    @State private var inPerson: Bool?
    @State private var isSaving = false
    @State private var isComparing = false
    @State private var problem: String?
    @State private var hasStarted = false

    var body: some View {
        Group {
            switch step {
            case .choose: choose
            case .scan:
                ScanView(found: { look(at: $0, wasScanned: true) }, cancel: { step = .choose })
            case .paste: paste
            case .looking: WorkingView(text: "Reading the key")
            case .review(let incoming): review(incoming)
            case .done(let contact, let title): done(contact, title)
            }
        }
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [.item]) { result in
            guard case .success(let url) = result else { return }
            do {
                look(at: try KeyFile.read(url), wasScanned: false)
            } catch {
                problem = "That file couldn't be read."
            }
        }
        .onAppear {
            guard !hasStarted else { return }
            hasStarted = true
            if let handed = model.takeOpenedFile() { look(at: handed.data, wasScanned: false) }
        }
    }

    // MARK: Getting the key

    private var choose: some View {
        Page {
            PageTitle("Add someone's key")
            Note("A public key lets you lock messages for one person, and see whether a message is really from them.")
            ProblemNote(problem)
            ChoiceButton(
                title: "Scan their code",
                detail: "Best. You're together, so you know it's them.",
                symbol: "qrcode.viewfinder"
            ) { go(.scan) }
            ChoiceButton(
                title: "Choose a file",
                detail: "A key they sent you. It usually ends in .asc, .pgp or .gpg.",
                symbol: "doc"
            ) {
                problem = nil
                isPicking = true
            }
            ChoiceButton(
                title: "Paste the text",
                detail: "From a message or a website.",
                symbol: "doc.on.clipboard"
            ) { go(.paste) }
        } buttons: {
            Button("Cancel") { dismiss() }
                .buttonStyle(.second)
        }
    }

    private var paste: some View {
        Page {
            PageTitle("Paste the text")
            Note("Copy the whole key first, from the line with BEGIN PGP PUBLIC KEY BLOCK to the line with END. The Paste button lights up when there is something to paste.")
            PasteText { look(at: $0, wasScanned: false) }
        } buttons: {
            Button("Back") { step = .choose }
                .buttonStyle(.second)
        }
    }

    private func go(_ next: Step) {
        problem = nil
        step = next
    }

    private func look(at data: Data, wasScanned: Bool) {
        problem = nil
        step = .looking
        Task {
            do {
                let own = Set(model.items.map(\.id))
                let incoming = try await model.contacts.look(at: data, wasScanned: wasScanned, ownKeys: own)
                name = incoming.known?.name ?? incoming.facts.name
                inPerson = wasScanned ? nil : false
                step = .review(incoming)
            } catch {
                problem = plainWords(error)
                step = .choose
            }
        }
    }

    // MARK: Deciding what to do with it

    private func review(_ incoming: ContactBook.Incoming) -> some View {
        let typed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let namesake = incoming.known == nil ? model.contacts.namesake(of: typed, not: incoming.facts.fingerprint) : nil
        return Page {
            Beside(spacing: 14) {
                KeyPattern(incoming.facts).frame(width: 92)
                VStack(alignment: .leading, spacing: 4) {
                    PageTitle(incoming.known?.name ?? incoming.facts.name)
                    KeyLabel(facts: incoming.facts)
                }
            }
            if let known = incoming.known {
                Note(
                    !incoming.hasNews ? "You already have this key, and it's up to date."
                        : incoming.facts.revoked && !known.facts.revoked ? "\(known.name) has retired this key. Save the change, so it isn't used by mistake."
                        : "You already have this key. This copy is newer."
                )
            } else {
                KeyCautions(facts: incoming.facts)
                VStack(alignment: .leading, spacing: 6) {
                    FieldLabel("Name").accessibilityHidden(true)
                    TextField("Name", text: $name, prompt: Text(""))
                        .textInputAutocapitalization(.words)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .modifier(FieldBox())
                    Text("Only you see this name. Change it to whatever helps you.")
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
                }
            }
            if let namesake {
                Warning(
                    "You already have a different key for \(namesake.name). People do get new keys, but an impostor would send you one too. Check this one with them before you use it. Your saved key stays as it is.",
                    color: .danger
                )
            }
            if incoming.wasScanned {
                VStack(alignment: .leading, spacing: 8) {
                    FieldLabel("Whose screen did you scan?")
                    ChoiceCard(
                        title: "Their own phone, in person",
                        detail: "You know them, and they showed it to you.",
                        isOn: inPerson == true
                    ) { inPerson = true }
                    ChoiceCard(
                        title: "Somewhere else",
                        detail: "A website, a printout, a video call or someone else's phone.",
                        isOn: inPerson == false
                    ) { inPerson = false }
                }
            }
            ProblemNote(problem)
        } buttons: {
            if incoming.hasNews || inPerson == true {
                Button(isSaving ? "Saving" : incoming.known == nil ? "Add to contacts" : "Save the change") {
                    save(incoming, name: typed)
                }
                .buttonStyle(.main)
                .disabled(isSaving || typed.isEmpty || (incoming.wasScanned && inPerson == nil))
            }
            Button(incoming.hasNews ? "Cancel" : "Close") { dismiss() }
                .buttonStyle(.second)
                .disabled(isSaving)
        }
    }

    private func save(_ incoming: ContactBook.Incoming, name: String) {
        isSaving = true
        problem = nil
        Task {
            do {
                let contact = try await model.contacts.save(incoming, name: name, inPerson: inPerson == true)
                step = .done(contact, incoming.known == nil ? "\(contact.name) is in your contacts" : "Saved")
            } catch {
                problem = plainWords(error)
            }
            isSaving = false
        }
    }

    // MARK: Afterwards

    private func done(_ added: ContactBook.Contact, _ title: String) -> some View {
        // Shows the newest version, because comparing words changes it.
        let contact = model.contacts.contact(added.id) ?? added
        let needsCheck = contact.stored.check == .none && !contact.facts.revoked
        return Page {
            KeyPattern(contact.facts)
                .frame(maxWidth: 200)
                .frame(maxWidth: .infinity)
            PageTitle(contact.stored.check == .mismatch ? "Don't use this key" : title)
            VStack(alignment: .leading, spacing: 4) {
                KeyLabel(facts: contact.facts)
                CheckLabel(check: contact.stored.check)
            }
            if needsCheck {
                Note("Anyone can put any name on a key. Compare 12 words with \(contact.name) by phone, to be sure this one is theirs.")
            } else if contact.stored.check == .mismatch {
                Warning("This key may belong to someone else. Don't use it. Get their key again, in person if you can.", color: .danger)
            }
        } buttons: {
            if needsCheck {
                Button("Check it now") { isComparing = true }
                    .buttonStyle(.main)
                Button("Later") { dismiss() }
                    .buttonStyle(.second)
            } else {
                Button("Done") { dismiss() }
                    .buttonStyle(.main)
            }
        }
        .sheet(isPresented: $isComparing) { CompareView(contact: contact) }
    }
}

private struct ChoiceButton: View {
    let title: String
    let detail: String
    let symbol: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: symbol)
                    .font(.system(size: 24, weight: .semibold))
                    .foregroundStyle(Color.quantum)
                    .frame(width: 34)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.display(19, relativeTo: .headline))
                        .foregroundStyle(Color.ink)
                    Text(detail)
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 76)
            .background(Color.panel)
            .clipShape(CutCorner(cut: 14, topLeft: false))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
