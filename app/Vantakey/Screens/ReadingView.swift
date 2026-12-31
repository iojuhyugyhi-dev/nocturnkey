import SwiftUI

/// What was inside, and who it's from. It's gone when this screen closes.
struct ReadingView: View {
    let reading: Reading
    let purpose: ReadFlow.Purpose
    let reply: (String) -> Void
    let done: () -> Void

    @Environment(AppModel.self) private var model
    @State private var hasCopied = false
    @State private var isSaving = false
    @State private var picture: CGImage?
    @State private var problem: String?

    private var writer: ContactBook.Contact? {
        if case .contact(let contact) = reading.sender, contact.isUsable { return contact }
        return nil
    }

    var body: some View {
        Page {
            PageTitle(title)
            SenderCard(sender: reading.sender, signedAt: reading.signedAt)
            if reading.isForOthers {
                Warning(
                    "This was written for someone else and then passed on to you. Don't assume the person who signed it knows that you have it.",
                    color: .danger
                )
            }
            if !reading.wasLocked, purpose == .decrypt {
                Warning("This wasn't locked. Anyone who saw it on the way could read it.")
            }
            inside
        } buttons: {
            Beside {
                if case .text(let text) = reading.inside {
                    Button(hasCopied ? "Copied" : "Copy") {
                        Clipboard.copy(text, clearsAfterAMinute: model.safety.clearsCopies)
                        hasCopied = true
                    }
                    .buttonStyle(.second)
                }
                if let writer {
                    Button("Reply") { reply(writer.id) }
                        .buttonStyle(.second)
                }
                Button("Done", action: done)
                    .buttonStyle(.main)
            }
        }
    }

    private var title: String {
        if reading.wasLocked { return "Opened" }
        switch reading.sender {
        case .nobody: return "Not signed"
        case .stranger: return "Couldn't be checked"
        case .me, .contact: return "Checked"
        }
    }

    @ViewBuilder
    private var inside: some View {
        switch reading.inside {
        case .text(let text):
            Text(text)
                .font(.reading(19))
                .lineSpacing(5)
                .foregroundStyle(Color.ink)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.vertical, 4)
            VStack(alignment: .leading, spacing: 8) {
                small("clock", "This isn't saved. It's gone when you leave this screen or the app locks.")
                small(
                    "doc.on.clipboard",
                    model.safety.clearsCopies
                        ? "Copied text clears itself after 60 seconds and stays on this iPhone."
                        : "Copied text stays on this iPhone, but other apps can see it until you copy something else."
                )
            }
            .padding(.top, 4)
        case .file(let data, let guess):
            file(data, guess)
        case .checked(let name):
            HStack(spacing: 14) {
                Image(systemName: "doc")
                    .foregroundStyle(Color.quantum)
                    .accessibilityHidden(true)
                Text(name)
                    .font(.strong(16))
                    .foregroundStyle(Color.ink)
                Spacer(minLength: 0)
            }
            .padding(14)
            .background(Color.panel)
            .clipShape(CutCorner(cut: 10, topLeft: false))
            if reading.sender != .stranger, reading.sender != .nobody {
                Note("This is exactly the file that was signed. Nothing in it was changed.")
            }
        }
    }

    @ViewBuilder
    private func file(_ data: Data, _ guess: FileGuess) -> some View {
        let name = "Opened \(guess.title.lowercased())" + (guess.ending.map { ".\($0)" } ?? "")
        HStack(spacing: 14) {
            Image(systemName: guess.symbol)
                .foregroundStyle(Color.quantum)
                .frame(width: 26)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(guess.title + (guess.ending.map { " (\($0))" } ?? ""))
                    .font(.strong(16))
                    .foregroundStyle(Color.ink)
                Text(Int64(data.count).formatted(.byteCount(style: .file)))
                    .font(.reading(14, relativeTo: .subheadline))
                    .foregroundStyle(Color.quiet)
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .background(Color.panel)
        .clipShape(CutCorner(cut: 10, topLeft: false))

        if let picture {
            Image(decorative: picture, scale: 1)
                .resizable()
                .scaledToFit()
                .frame(maxWidth: .infinity)
                .accessibilityElement()
                .accessibilityLabel("The picture that was inside")
        } else if guess.canBeCleaned {
            ActionRow("Show the picture", "eye") { show(data) }
        }
        ActionRow("Save it to Files", "square.and.arrow.down") { isSaving = true }
            .fileExporter(
                isPresented: $isSaving,
                document: KeyFile(data: data),
                contentType: .data,
                defaultFilename: name
            ) { _ in }
        ProblemNote(problem)
        VStack(alignment: .leading, spacing: 8) {
            small("clock", "This isn't kept here. Once you save it, it's no longer locked.")
            small("exclamationmark.shield", "Pictures and documents can carry attacks. Only open them if you were expecting them.")
            if guess.ending == nil {
                small("questionmark.folder", "The filename is left out when something is locked, and this kind of file isn't one Nocturnkey knows. Ask the sender what it should end in.")
            }
        }
        .padding(.top, 4)
    }

    private func small(_ symbol: String, _ text: String) -> some View {
        Beside(alignment: .firstTextBaseline) {
            Image(systemName: symbol)
                .foregroundStyle(Color.quiet)
                .frame(minWidth: 20)
                .accessibilityHidden(true)
            Text(text)
                .font(.reading(15, relativeTo: .subheadline))
                .foregroundStyle(Color.quiet)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func show(_ data: Data) {
        problem = nil
        Task {
            do {
                picture = try await offMain { try PhotoCleaner.preview(data) }
            } catch {
                problem = plainWords(error)
            }
        }
    }
}

/// Who signed it, and how sure you can be.
private struct SenderCard: View {
    let sender: Sender
    let signedAt: Date?

    private struct Words {
        var title: String
        var detail: String
        var color: Color
        var symbol: String
        var facts: KeyFacts?
    }

    var body: some View {
        let words = words
        Beside(spacing: 14) {
            if let facts = words.facts {
                KeyPattern(facts).frame(width: 84)
            }
            VStack(alignment: .leading, spacing: 4) {
                Label(words.title, systemImage: words.symbol)
                    .font(.display(21, relativeTo: .headline))
                    .foregroundStyle(words.color)
                    .fixedSize(horizontal: false, vertical: true)
                Text(words.detail)
                    .font(.reading(15, relativeTo: .subheadline))
                    .foregroundStyle(Color.ink)
                    .fixedSize(horizontal: false, vertical: true)
                if let facts = words.facts, !facts.quantumResistant, !facts.revoked, !facts.expired {
                    KeyLabel(facts: facts)
                }
                if let signedAt, words.facts != nil {
                    Text("Signed \(signedAt.formatted(date: .long, time: .shortened)), going by the signer's clock.")
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(words.color.opacity(0.13))
        .clipShape(CutCorner(cut: 16))
        .accessibilityElement(children: .combine)
    }

    private var words: Words {
        switch sender {
        case .nobody:
            Words(
                title: "Nobody signed this",
                detail: "Anyone could have sent it. Don't rely on who it seems to be from.",
                color: .classic, symbol: "questionmark"
            )
        case .stranger:
            Words(
                title: "Unknown signature",
                detail: "It's signed with a key that isn't in your contacts, so there's no telling who it's from. Get their key first, and then try this again.",
                color: .classic, symbol: "questionmark"
            )
        case .me(let facts):
            Words(
                title: "Signed by you",
                detail: "With your key \(facts.name). Nothing was changed since.",
                color: .quantum, symbol: "checkmark", facts: facts
            )
        case .contact(let contact):
            describe(contact)
        }
    }

    private func describe(_ contact: ContactBook.Contact) -> Words {
        let name = contact.name, facts = contact.facts
        if contact.stored.check == .mismatch {
            return Words(
                title: "Don't trust this",
                detail: "It's signed with the key saved as \(name), and that key failed your check. It may be from an impostor.",
                color: .danger, symbol: "xmark", facts: facts
            )
        }
        if facts.revoked {
            return Words(
                title: "Signed with a retired key",
                detail: "\(name) retired this key, so someone else may have used it. Ask \(name) another way before you rely on this.",
                color: .danger, symbol: "exclamationmark", facts: facts
            )
        }
        if facts.expired {
            return Words(
                title: "Signed with an expired key",
                detail: "It's the key of \(name), but it's out of date. Ask \(name) for a newer copy.",
                color: .classic, symbol: "exclamationmark", facts: facts
            )
        }
        switch contact.stored.check {
        case .inPerson, .words:
            return Words(
                title: "From \(name)",
                detail: contact.stored.check == .inPerson
                    ? "Signed with the key you checked in person. Nothing was changed on the way."
                    : "Signed with the key you checked by comparing words. Nothing was changed on the way.",
                color: .quantum, symbol: "checkmark", facts: facts
            )
        case .none, .mismatch:
            return Words(
                title: "Signed as \(name)",
                detail: "You haven't checked that this key really belongs to \(name). Compare the 12 words under Contacts to be sure.",
                color: .classic, symbol: "questionmark", facts: facts
            )
        }
    }
}
