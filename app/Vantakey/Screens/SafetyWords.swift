import SwiftUI

/// The twelve words of one key, numbered so that both people keep their place.
struct WordGrid: View {
    let publicKey: Data

    @Environment(\.dynamicTypeSize) private var size
    @State private var words: [String] = []
    @State private var problem: String?

    var body: some View {
        Group {
            if problem != nil {
                ProblemNote(problem)
            } else {
                LazyVGrid(columns: size.columns(2), spacing: 8) {
                    ForEach(0..<12, id: \.self) { index in
                        HStack(spacing: 10) {
                            Text("\(index + 1)")
                                .font(.system(.footnote, design: .monospaced))
                                .foregroundStyle(Color.quiet)
                                .frame(minWidth: 20, alignment: .trailing)
                            Text(index < words.count ? words[index] : " ")
                                .font(.strong(19))
                                .foregroundStyle(Color.ink)
                                .lineLimit(1)
                                .minimumScaleFactor(0.6)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 10)
                        .frame(minHeight: 48)
                        .background(Color.panel)
                        .clipShape(CutCorner(cut: 10, topLeft: false))
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        }
        .task(id: publicKey) {
            let key = publicKey
            do {
                words = try await offMain { try Engine.safetyWords(for: key) }
            } catch {
                problem = plainWords(error)
            }
        }
    }
}

/// The user's own words, to read out to someone who has their key.
struct MyWordsView: View {
    let facts: KeyFacts
    let publicKey: Data

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Page {
            PageTitle("My 12 words")
            Note("Call the person who has your key, or meet up, and read these to them. If their screen shows the same words, they have your real key.")
            WordGrid(publicKey: publicKey)
            Note("These words aren't secret. They can't open anything.")
            FingerprintView(facts: facts)
            Note("Someone who uses another PGP program won't see any words. Read them the fingerprint instead.")
        } buttons: {
            Button("Done") { dismiss() }
                .buttonStyle(.main)
        }
        .staysOpenLonger()
    }
}

/// Finding out whether a key really belongs to the person it names.
struct CompareView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let contact: ContactBook.Contact

    @State private var usesFingerprint = false
    @State private var isWorking = false
    @State private var problem: String?

    var body: some View {
        Page {
            PageTitle("Check it's really \(contact.name)")
            Beside(spacing: 14) {
                KeyPattern(contact.facts).frame(width: 84)
                Note(
                    usesFingerprint
                        ? "Call them, or meet up. Have them read out the fingerprint of their key, and follow along here."
                        : "Call them, or meet up. Have them tap Share my public key, then My 12 words, and read them out. Follow along here."
                )
            }
            if usesFingerprint {
                FingerprintView(facts: contact.facts)
            } else {
                WordGrid(publicKey: contact.stored.publicKey)
            }
            Note("All of it has to match. Don't do this over a chat, where someone could be pretending to be them.")
            Beside(spacing: 8) {
                Button(usesFingerprint ? "Compare the 12 words" : "They don't use Nocturnkey") {
                    usesFingerprint.toggle()
                }
                .frame(minHeight: 44)
                Spacer(minLength: 0)
                Button("Not now") { dismiss() }
                    .frame(minHeight: 44)
            }
            .font(.strong(16))
            .disabled(isWorking)
            ProblemNote(problem)
        } buttons: {
            Button("It all matches") { finish(.words) }
                .buttonStyle(.main)
                .disabled(isWorking)
            Button("Something's different") { finish(.mismatch) }
                .buttonStyle(.harmful)
                .disabled(isWorking)
        }
        .staysOpenLonger()
    }

    private func finish(_ check: ContactCheck) {
        isWorking = true
        problem = nil
        Task {
            do {
                try await model.contacts.setCheck(check, for: contact.id)
                dismiss()
            } catch {
                problem = plainWords(error)
            }
            isWorking = false
        }
    }
}
