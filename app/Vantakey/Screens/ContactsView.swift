import SwiftUI

extension ContactCheck {
    var title: String {
        switch self {
        case .none: "Not checked yet"
        case .inPerson: "Checked in person"
        case .words: "Words matched"
        case .mismatch: "Didn't match. Don't use it."
        }
    }

    var symbol: String {
        switch self {
        case .none: "exclamationmark.triangle"
        case .inPerson, .words: "checkmark"
        case .mismatch: "xmark.octagon.fill"
        }
    }

    var color: Color {
        switch self {
        case .none: Color(hex: 0xFFD08A)
        case .inPerson, .words: Color(hex: 0xC3D1D6)
        case .mismatch: .danger
        }
    }
}

struct CheckLabel: View {
    let check: ContactCheck

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: check.symbol)
                .font(.system(size: 12, weight: .bold))
                .accessibilityHidden(true)
            Text(check.title)
                .font(.reading(15, relativeTo: .subheadline))
        }
        .foregroundStyle(check.color)
    }
}

struct ContactsView: View {
    @Environment(AppModel.self) private var model
    @State private var search = ""

    private var book: ContactBook { model.contacts }

    private var shown: [ContactBook.Contact] {
        let wanted = search.trimmingCharacters(in: .whitespaces)
        guard !wanted.isEmpty else { return book.contacts }
        return book.contacts.filter {
            $0.name.localizedStandardContains(wanted) || $0.facts.name.localizedStandardContains(wanted)
        }
    }

    var body: some View {
        NavigationStack {
            Page {
                PageTitle("Contacts")
                switch book.state {
                case .closed, .loading:
                    ProgressView().tint(Color.quantum).frame(maxWidth: .infinity).padding(.top, 40)
                case .unavailable:
                    Warning("Your contacts can't be read right now. They haven't been deleted.", color: .danger)
                    Button("Try again") { Task { await book.open() } }
                        .buttonStyle(.second)
                case .ready:
                    list
                }
            } buttons: {
                if book.state == .ready {
                    Button("Add someone's key") { model.flow = .addingContact }
                        .buttonStyle(.main)
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: String.self) { ContactDetailView(id: $0) }
        }
    }

    @ViewBuilder private var list: some View {
        if book.contacts.isEmpty {
            Note("Nobody here yet. To lock a message for someone, you need their public key. Scan their code, open a key file they sent you, or paste the text.")
        } else {
            TextField("Search", text: $search, prompt: Text("Search").foregroundStyle(Color.quiet))
                .autocorrectionDisabled()
                .modifier(FieldBox())
            ForEach(shown) { contact in
                NavigationLink(value: contact.id) {
                    ContactRow(contact: contact)
                }
                .buttonStyle(.plain)
            }
            if shown.isEmpty {
                Note("No contact with that name.")
            }
        }
        if book.unreadable > 0 {
            Warning(
                book.unreadable == 1
                    ? "One contact can't be opened. It may have been copied from another iPhone."
                    : "\(book.unreadable) contacts can't be opened. They may have been copied from another iPhone.",
                color: .danger
            )
        }
    }
}

private struct ContactRow: View {
    let contact: ContactBook.Contact

    var body: some View {
        HStack(spacing: 12) {
            Beside(spacing: 12) {
                KeyPattern(contact.facts)
                    .frame(width: 66)
                VStack(alignment: .leading, spacing: 2) {
                    Text(contact.name)
                        .font(.display(19, relativeTo: .headline))
                        .foregroundStyle(Color.ink)
                    KeyLabel(facts: contact.facts)
                    CheckLabel(check: contact.stored.check)
                }
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right")
                .foregroundStyle(Color.quiet)
                .accessibilityHidden(true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, minHeight: 88)
        .background(Color.panel)
        .clipShape(CutCorner(cut: 14, topLeft: false))
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

/// What a person should know about a key before they rely on it.
struct KeyCautions: View {
    let facts: KeyFacts

    var body: some View {
        if facts.revoked {
            Warning("The owner has retired this key. Ask them for their new one.", color: .danger)
        } else if facts.expired {
            Warning("This key has expired. Ask them for a newer copy.", color: .danger)
        } else if !facts.canEncrypt {
            Warning("This key can only be used to check signatures. You can't lock messages for it.")
        } else if !facts.quantumResistant {
            Warning("This key is not quantum proof. Someone who saves your messages today may be able to open them with a future quantum computer.")
        }
    }
}

struct ContactDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let id: String

    @State private var isComparing = false
    @State private var isRenaming = false
    @State private var isDeleting = false
    @State private var isSaving = false
    @State private var newName = ""
    @State private var problem: String?

    var body: some View {
        if let contact = model.contacts.contact(id) {
            content(contact)
        } else {
            Color.ground.ignoresSafeArea()
        }
    }

    private func content(_ contact: ContactBook.Contact) -> some View {
        Page {
            KeyPattern(contact.facts)
                .frame(maxWidth: 170)
                .frame(maxWidth: .infinity)
            PageTitle(contact.name)
            VStack(alignment: .leading, spacing: 4) {
                KeyLabel(facts: contact.facts)
                CheckLabel(check: contact.stored.check)
                if let date = contact.stored.checkedAt {
                    Text(date.formatted(date: .long, time: .omitted))
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
                }
            }
            if contact.facts.name != contact.name {
                Note("The key itself says: \(contact.facts.name)")
            }
            KeyCautions(facts: contact.facts)
            switch contact.stored.check {
            case .none:
                Note("Anyone can put any name on a key. Until you check it, you can't be sure this one belongs to \(contact.name).")
                if model.contacts.namesake(of: contact.name, not: contact.id) != nil {
                    Warning("You have another key with this name. If you didn't expect that, one of them may be an impostor's.", color: .danger)
                }
            case .mismatch:
                Warning("The words didn't match, so this key may belong to someone else. Get their key again, in person if you can, and delete this one.", color: .danger)
            case .inPerson, .words:
                EmptyView()
            }
            ProblemNote(problem)

            VStack(spacing: 8) {
                if contact.stored.check != .none {
                    ActionRow("Check it again", "text.word.spacing") { isComparing = true }
                }
                ActionRow("Change the name", "pencil") {
                    newName = contact.name
                    isRenaming = true
                }
                ActionRow("Save their public key", "square.and.arrow.down") { isSaving = true }
                ActionRow("Delete this contact", "trash", color: Color.danger) { isDeleting = true }
            }
            FingerprintView(facts: contact.facts)
        } buttons: {
            if contact.stored.check == .none, !contact.facts.revoked {
                Button("Check it's really them") { isComparing = true }
                    .buttonStyle(.main)
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(Color.ground, for: .navigationBar)
        .sheet(isPresented: $isComparing) { CompareView(contact: contact) }
        .alert("Change the name", isPresented: $isRenaming) {
            TextField("Name", text: $newName)
            Button("Save") { rename() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Only you see this name.")
        }
        .fileExporter(
            isPresented: $isSaving,
            document: isSaving ? KeyFile(data: PublicKeyText.make(contact.stored.publicKey)) : nil,
            contentType: .data,
            defaultFilename: "\(contact.facts.fileTitle) public key.asc"
        ) { _ in }
        .confirmationDialog("Delete \(contact.name)?", isPresented: $isDeleting, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { delete() }
        } message: {
            Text("You'd need to get and check their key again.")
        }
    }

    private func rename() {
        let name = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        run { try await model.contacts.rename(id, to: name) }
    }

    private func delete() {
        run {
            try await model.contacts.delete(id)
            dismiss()
        }
    }

    private func run(_ work: @escaping () async throws -> Void) {
        problem = nil
        Task {
            do {
                try await work()
            } catch {
                problem = plainWords(error)
            }
        }
    }
}
