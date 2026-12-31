import SwiftUI

/// Picking a password and typing it a second time. Used for new keys, imported
/// keys and password changes.
struct PasswordMaker: View {
    let title: String
    /// The name on the key, which an attacker would try first.
    let name: String
    let button: String
    let done: (String) -> Void

    private enum Way {
        case words, own
    }

    @Environment(\.dynamicTypeSize) private var size
    @State private var way: Way = .words
    @State private var words = Engine.randomWords()
    @State private var own = ""
    @State private var rating = 0.0
    @State private var chosen: String?
    @State private var again = ""
    @State private var doesNotMatch = false
    @State private var wasCopied = false

    var body: some View {
        if let chosen {
            confirm(chosen)
        } else {
            choose
        }
    }

    private var choose: some View {
        Page {
            PageTitle(title)
            TwoWays(first: ("Six random words", .words), second: ("My own", .own), choice: $way)
            if way == .words {
                wordList
                Note("Six random words are far harder to guess than most passwords, and easier to remember. Write them down and keep the paper somewhere safe.")
                Beside {
                    Button("Different words") {
                        words = Engine.randomWords()
                        wasCopied = false
                    }
                    .buttonStyle(.second)
                    Button(wasCopied ? "Copied for 1 minute" : "Copy") { copy() }
                        .buttonStyle(.second)
                }
            } else {
                PasswordField(label: "Password", text: $own)
                StrengthBar(rating: own.isEmpty ? 0 : rating)
                Note("Use at least five unrelated words, or 14 or more random characters. Don't reuse a password from anywhere else.")
            }
            Warning("Nobody can reset this password, including us. If you forget it, the key is lost.")
        } buttons: {
            Button("Next") {
                chosen = way == .words ? words : own
                again = ""
                doesNotMatch = false
            }
            .buttonStyle(.main)
            .disabled(way == .own && rating < Engine.weakestAllowed)
        }
        .task(id: own) {
            let typed = own
            let about = name
            rating = (try? await offMain { Engine.rate(typed, about: about) }) ?? 0
        }
    }

    private func confirm(_ password: String) -> some View {
        Page {
            PageTitle("Type it again")
            Note(way == .words ? "This makes sure you have it. Type the dashes too." : "This makes sure you have it.")
            PasswordField(label: "Password", text: $again, submit: { check(password) })
                .onChange(of: again) { doesNotMatch = false }
            ProblemNote(doesNotMatch ? "That's not the same password." : nil)
        } buttons: {
            Button(button) { check(password) }
                .buttonStyle(.main)
                .disabled(again.isEmpty)
            Button("Back") { chosen = nil }
                .buttonStyle(.second)
        }
    }

    private func check(_ password: String) {
        doesNotMatch = again != password
        if !doesNotMatch { done(password) }
    }

    private var wordList: some View {
        let list = words.split(separator: "-").map(String.init)
        return VStack(alignment: .leading, spacing: 12) {
            LazyVGrid(columns: size.columns(2), spacing: 8) {
                ForEach(Array(list.enumerated()), id: \.offset) { index, word in
                    HStack(spacing: 10) {
                        Text("\(index + 1)")
                            .font(.reading(14, relativeTo: .subheadline))
                            .foregroundStyle(Color.quiet)
                        Text(word)
                            .font(.strong(19, relativeTo: .title3))
                            .foregroundStyle(Color.ink)
                    }
                    .frame(maxWidth: .infinity, minHeight: 46, alignment: .leading)
                    .padding(.horizontal, 12)
                    .background(Color.panel)
                    .clipShape(CutCorner(cut: 10, topLeft: false))
                }
            }
            Text(words)
                .font(.strong(16))
                .foregroundStyle(Color.quantum)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityHidden(true)
        }
    }

    /// Stays on this iPhone and disappears after a minute.
    private func copy() {
        Clipboard.copy(words)
        wasCopied = true
    }
}

struct StrengthBar: View {
    let rating: Double

    var body: some View {
        Beside {
            HStack(spacing: 4) {
                ForEach(0..<5, id: \.self) { step in
                    Rectangle()
                        .fill(step < lit ? color : Color.line)
                        .frame(height: 5)
                }
            }
            Text(words)
                .font(.strong(14, relativeTo: .subheadline))
                .foregroundStyle(color)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Strength: \(words)")
    }

    private var lit: Int {
        if rating < 1 { return 0 }
        if rating < 9 { return 1 }
        if rating < Engine.weakestAllowed { return 2 }
        return rating < 16 ? 4 : 5
    }

    private var words: String {
        if rating < 1 { return "Not rated yet" }
        if rating < Engine.weakestAllowed { return "Too easy to guess" }
        return rating < 16 ? "Strong" : "Very strong"
    }

    private var color: Color {
        if rating < 1 { return .quiet }
        return rating < Engine.weakestAllowed ? .danger : .quantum
    }
}
