import SwiftUI

struct KeysView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            Page {
                PageTitle("Your keys")
                ForEach(model.items) { item in
                    NavigationLink(value: item.id) {
                        KeyRow(item: item, isActive: item.id == model.active?.id)
                    }
                    .buttonStyle(.plain)
                }
                if model.unreadable > 0 {
                    UnreadableWarning(count: model.unreadable)
                }
            } buttons: {
                Button("Make a new key") { model.flow = .making }
                    .buttonStyle(.main)
                Button("Bring in a key") { model.flow = .importing }
                    .buttonStyle(.second)
            }
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: String.self) { KeyDetailView(id: $0) }
        }
    }
}

private struct KeyRow: View {
    let item: AppModel.Item
    let isActive: Bool

    var body: some View {
        HStack(spacing: 12) {
            Beside(spacing: 12) {
                KeyPattern(item.facts)
                    .frame(width: 66)
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.facts.name)
                        .font(.display(19, relativeTo: .headline))
                        .foregroundStyle(Color.ink)
                    KeyLabel(facts: item.facts)
                    Text(isActive ? "In use" : item.key.place.title)
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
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

struct KeyDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let id: String

    private enum Ask: String, Identifiable {
        case changePassword, export, exportOlder, retire
        var id: String { rawValue }
    }

    @State private var ask: Ask?
    @State private var isDeleting = false
    @State private var saving: Saving?
    @State private var isSaving = false
    @State private var problem: String?

    private struct Saving {
        let data: Data
        let title: String
    }

    var body: some View {
        if let item = model.item(id) {
            content(item)
        } else {
            Color.ground.ignoresSafeArea()
        }
    }

    private func content(_ item: AppModel.Item) -> some View {
        Page {
            KeyPattern(item.facts)
                .frame(maxWidth: 170)
                .frame(maxWidth: .infinity)
            PageTitle(item.facts.name)
            Beside(spacing: 8) {
                KeyLabel(facts: item.facts)
                Text(item.key.place.title)
                    .font(.reading(15, relativeTo: .subheadline))
                    .foregroundStyle(Color.quiet)
            }
            if item.facts.revoked {
                Note("You retired this key. It can still open old messages.")
            }
            ProblemNote(problem)

            FingerprintView(facts: item.facts)

            VStack(spacing: 8) {
                if model.active?.id != id {
                    ActionRow("Use this key", "key") { model.switchTo(id) }
                }
                ActionRow("Save public key", "square.and.arrow.down") {
                    save(PublicKeyText.make(item.key.publicKey), item.facts.revoked ? "retired public key" : "public key")
                }
                ActionRow("Change password", "lock.rotation") { ask = .changePassword }
                if item.key.place == .device {
                    ActionRow("Back up to iCloud", "icloud") { move(to: .cloud) }
                } else {
                    ActionRow("Keep on this iPhone only", "iphone") { move(to: .device) }
                }
                ActionRow("Save private key to a file", "square.and.arrow.up") { ask = .export }
                if !item.facts.quantumSigning {
                    ActionRow("Save private key for GnuPG", "terminal") { ask = .exportOlder }
                }
                ActionRow("Save emergency notice", "exclamationmark.bubble") {
                    save(PublicKeyText.make(item.key.emergencyNotice), "emergency notice")
                }
                if !item.facts.revoked {
                    ActionRow("Retire this key", "archivebox") { ask = .retire }
                }
                ActionRow("Delete this key", "trash", color: Color.danger) { isDeleting = true }
            }
        } buttons: {
            EmptyView()
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(Color.ground, for: .navigationBar)
        .sheet(item: $ask) { ask in
            question(ask, item)
        }
        .fileExporter(
            isPresented: $isSaving,
            document: saving.map { KeyFile(data: $0.data) },
            contentType: .data,
            defaultFilename: "\(item.facts.fileTitle) \(saving?.title ?? "key").asc"
        ) { _ in saving = nil }
        .confirmationDialog("Delete \(item.facts.name)?", isPresented: $isDeleting, titleVisibility: .visible) {
            Button("Delete forever", role: .destructive) { delete() }
        } message: {
            Text(
                item.key.place == .cloud
                    ? "It is removed from this iPhone, iCloud and your other Apple devices. Messages locked for it can never be opened again, unless you saved the private key somewhere else."
                    : "Messages locked for it can never be opened again, unless you saved the private key somewhere else."
            )
        }
    }

    @ViewBuilder private func question(_ ask: Ask, _ item: AppModel.Item) -> some View {
        switch ask {
        case .changePassword:
            ChangePasswordView(item: item)
        case .export:
            PasswordPrompt(
                title: "Save private key",
                note: "The file stays locked with your password. Anyone who gets it can try to guess that password for as long as they like, so store it carefully.",
                button: "Save the file"
            ) { password in
                let data = try await model.exportSecret(id, password: password, forOlderSoftware: false)
                later { save(data, "private key") }
            }
        case .exportOlder:
            PasswordPrompt(
                title: "Save for GnuPG",
                note: "GnuPG can't read our strong password lock, so this file gets an older one that is much easier to guess against. Import it into GnuPG, then delete the file.",
                button: "Save the file"
            ) { password in
                let data = try await model.exportSecret(id, password: password, forOlderSoftware: true)
                later { save(data, "private key for GnuPG") }
            }
        case .retire:
            PasswordPrompt(
                title: "Retire this key",
                note: "This can't be undone. You get a notice to send to your contacts, so their apps stop using this key. You can still open old messages.",
                button: "Retire it",
                isHarmful: true
            ) { password in
                let notice = try await model.retire(id, password: password)
                later { save(PublicKeyText.make(notice), "retired public key") }
            }
        }
    }

    /// Lets the sheet close first, because iOS shows only one at a time.
    private func later(_ work: @escaping () -> Void) {
        ask = nil
        Task {
            try? await Task.sleep(for: .seconds(0.6))
            work()
        }
    }

    private func save(_ data: Data, _ title: String) {
        saving = Saving(data: data, title: title)
        isSaving = true
    }

    private func move(to place: KeyPlace) {
        problem = nil
        Task {
            do {
                try await model.move(id, to: place)
            } catch {
                problem = plainWords(error)
            }
        }
    }

    private func delete() {
        Task {
            do {
                try await model.delete(id)
                dismiss()
            } catch {
                problem = plainWords(error)
            }
        }
    }
}

/// Asks for the key's password again before something sensitive.
struct PasswordPrompt: View {
    let title: String
    let note: String
    let button: String
    var isHarmful = false
    let action: (String) async throws -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var problem: String?
    @State private var isWorking = false

    var body: some View {
        Page {
            PageTitle(title)
            Note(note)
            PasswordField(label: "Your password", text: $password)
            ProblemNote(problem)
        } buttons: {
            Button(isWorking ? "Working" : button, action: go)
                .buttonStyle(isHarmful ? MainButtonStyle.harmful : MainButtonStyle.main)
                .disabled(password.isEmpty || isWorking)
            Button("Cancel") { dismiss() }
                .buttonStyle(.second)
                .disabled(isWorking)
        }
        .interactiveDismissDisabled(isWorking)
    }

    private func go() {
        isWorking = true
        problem = nil
        Task {
            do {
                try await action(password)
            } catch {
                problem = plainWords(error)
            }
            password = ""
            isWorking = false
        }
    }
}

struct ChangePasswordView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let item: AppModel.Item

    private enum Step {
        case old, new, working, done
    }

    @State private var step: Step = .old
    @State private var old = ""
    @State private var problem: String?

    var body: some View {
        switch step {
        case .old:
            Page {
                PageTitle("Change password")
                PasswordField(label: "Your password now", text: $old)
                Note("Files you saved earlier keep the old password.")
                ProblemNote(problem)
            } buttons: {
                Button("Next") {
                    problem = nil
                    step = .new
                }
                .buttonStyle(.main)
                .disabled(old.isEmpty)
                Button("Cancel") { dismiss() }
                    .buttonStyle(.second)
            }
        case .new:
            PasswordMaker(title: "Choose a new password", name: item.facts.name, button: "Change it", done: change)
        case .working:
            WorkingView(text: "Changing the password")
                .interactiveDismissDisabled()
        case .done:
            Page {
                PageTitle("Password changed")
                Note("Use the new one from now on.")
            } buttons: {
                Button("Done") { dismiss() }
                    .buttonStyle(.main)
            }
        }
    }

    private func change(_ new: String) {
        step = .working
        Task {
            do {
                try await model.changePassword(of: item.id, from: old, to: new)
                step = .done
            } catch {
                problem = plainWords(error)
                step = .old
            }
            old = ""
        }
    }
}
