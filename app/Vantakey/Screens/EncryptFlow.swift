import SwiftUI

struct EncryptFlow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Way {
        case text, file
    }

    @State private var way: Way = .text
    /// Fingerprints of contacts, and of my own key.
    @State private var chosen: [String]
    @State private var text = ""
    @State private var file: PickedFile?
    @State private var cleans = true
    @State private var signs = true
    @State private var hides = true
    @State private var isChoosing = false
    @State private var isWorking = false
    @State private var package: Package?
    @State private var problem: String?
    @State private var hasStarted = false

    /// Set when this is a reply, to go back to the message.
    private let goBack: (() -> Void)?

    init(replyingTo contact: String? = nil, goBack: (() -> Void)? = nil) {
        _chosen = State(initialValue: contact.map { [$0] } ?? [])
        self.goBack = goBack
    }

    var body: some View {
        Group {
            if let package {
                SendView(
                    title: "It's locked",
                    note: "Only \(names) can open it. Now send it whichever way you like.",
                    package: package
                ) { dismiss() }
            } else if isWorking {
                WorkingView(text: "Locking it")
            } else {
                write
            }
        }
        .onAppear {
            guard !hasStarted, goBack == nil else { return }
            hasStarted = true
            if let handed = model.takeOpenedFile() {
                way = .file
                file = handed
            }
        }
    }

    // MARK: Who it's for

    private var people: [ContactBook.Contact] {
        chosen.filter { $0 != model.active?.id }.compactMap { model.contacts.contact($0) }.filter(\.isUsable)
    }

    private var me: AppModel.Item? {
        model.active.flatMap { chosen.contains($0.id) ? $0 : nil }
    }

    private var names: String {
        (people.map(\.name) + (me == nil ? [] : ["you"])).formatted(.list(type: .and))
    }

    private var isMineUsable: Bool {
        model.active.map { !$0.facts.revoked && !$0.facts.expired } ?? false
    }

    private var weakest: String? {
        let weak = people.filter { !$0.facts.quantumResistant }.map(\.name)
        let isMineWeak = me.map { !$0.facts.quantumResistant } ?? false
        let what = way == .text ? "message" : "file"
        let whose: String
        if weak.isEmpty {
            guard isMineWeak else { return nil }
            whose = "Your own key is"
        } else {
            let names = weak + (isMineWeak ? ["you"] : [])
            whose = names.count == 1 ? "\(names[0])'s key is" : "The keys of \(names.formatted(.list(type: .and))) are"
        }
        return "\(whose) not quantum proof, so this \(what) isn't either. Someone who saves it today may be able to open it with a future quantum computer."
    }

    private var isReady: Bool {
        guard !people.isEmpty || me != nil else { return false }
        return way == .text ? !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty : file != nil
    }

    private var write: some View {
        Page {
            PageTitle("Encrypt")
            TwoWays(first: ("Text", .text), second: ("File", .file), choice: $way)

            VStack(alignment: .leading, spacing: 8) {
                FieldLabel("Who can open it")
                Wrapping(spacing: 8) {
                    ForEach(people) { person in
                        chip(person.name, facts: person.facts, id: person.id)
                    }
                    if let me {
                        chip("You", facts: me.facts, id: me.id)
                    }
                    Button {
                        isChoosing = true
                    } label: {
                        Label("Add", systemImage: "plus")
                            .font(.strong(16))
                            .foregroundStyle(Color.quantum)
                            .padding(.horizontal, 14)
                            .frame(minHeight: 48)
                            .background(Color.panel)
                            .clipShape(CutCorner(cut: 10, topLeft: false))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Add someone")
                }
                let unchecked = people.filter { $0.stored.check == .none }
                if !unchecked.isEmpty {
                    Warning(
                        "You haven't checked the key of \(unchecked.map(\.name).formatted(.list(type: .and))) yet. Compare the 12 words under Contacts before you send anything that matters."
                    )
                }
                if let weakest {
                    Warning(weakest)
                }
            }

            if way == .text {
                WritingBox(label: "Your message", text: $text)
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    FieldLabel("What to lock")
                    FileChooser(file: $file)
                    if let file {
                        FileCautions(guess: file.guess, cleans: $cleans)
                    } else {
                        Note("The file's name is always left out.")
                    }
                }
            }

            VStack(alignment: .leading, spacing: 14) {
                if isMineUsable, let active = model.active {
                    SwitchRow(
                        title: "Sign as \(active.facts.name)",
                        detail: people.isEmpty && me != nil
                            ? "Shows later that it's from you."
                            : "Proves you wrote it, to \(people.count == 1 ? people[0].name : "them") and to anyone they show.",
                        isOn: $signs
                    )
                } else {
                    Warning("You retired this key, so it can't sign any more. They won't be able to tell that this is from you.")
                }
                SwitchRow(
                    title: "Hide who it's for",
                    detail: "Leaves their key off the outside.",
                    isOn: $hides
                )
            }
            .padding(.top, 4)

            ProblemNote(problem)
        } buttons: {
            Beside {
                Button(goBack == nil ? "Cancel" : "Back") {
                    if let goBack { goBack() } else { dismiss() }
                }
                .buttonStyle(.second)
                Button("Encrypt", action: encrypt)
                    .buttonStyle(.main)
                    .disabled(!isReady)
            }
        }
        .sheet(isPresented: $isChoosing) {
            PeoplePicker(chosen: $chosen, includesMe: isMineUsable)
        }
    }

    private func chip(_ name: String, facts: KeyFacts, id: String) -> some View {
        Button {
            chosen.removeAll { $0 == id }
        } label: {
            HStack(spacing: 8) {
                KeyPattern(facts).frame(width: 36)
                Text(name)
                    .font(.strong(16))
                    .foregroundStyle(Color.ink)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(Color.quiet)
            }
            .padding(.leading, 6)
            .padding(.trailing, 14)
            .frame(minHeight: 48)
            .background(Color(hex: 0x12302F))
            .clipShape(CutCorner(cut: 10, topLeft: false))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(name). Tap to take them off.")
    }

    private func encrypt() {
        let keys = people.map(\.stored.publicKey) + (me.map { [$0.key.publicKey] } ?? [])
        let isText = way == .text
        let words = text, picked = file, cleans = cleans
        let signs = signs && isMineUsable, hides = hides
        problem = nil
        isWorking = true
        Task {
            do {
                let data = try await offMain { () -> Data in
                    if isText { return Data(words.utf8) }
                    guard let picked else { throw EngineError.malformed }
                    return picked.guess.canBeCleaned && cleans ? try PhotoCleaner.clean(picked.data) : picked.data
                }
                package = try await model.encrypt(data, to: keys, sign: signs, hide: hides, asText: isText)
                text = ""
                file = nil
            } catch {
                problem = plainWords(error)
            }
            isWorking = false
        }
    }
}

/// What a file could give away besides what it shows.
private struct FileCautions: View {
    let guess: FileGuess
    @Binding var cleans: Bool

    var body: some View {
        switch guess.kind {
        case .photo:
            SwitchRow(
                title: "Remove location and camera details",
                detail: "Makes a clean copy first. The picture itself can still give things away, like faces, signs and reflections.",
                isOn: $cleans
            )
        case .video, .sound, .animation:
            Warning("This can hold the place and time it was made, and Nocturnkey can't take that out. Whoever opens it will be able to see it.")
        case .document:
            Warning("Documents often hold the author's name and when they were changed. Nocturnkey can't take that out. Whoever opens it will be able to see it.")
        case .text:
            Note("The file's name is left out.")
        case .other:
            Warning("Files like this can hold details about you, and Nocturnkey can't take them out. Whoever opens it will be able to see them.")
        }
    }
}

/// The contacts who can be sent something, to pick one or more.
private struct PeoplePicker: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Binding var chosen: [String]
    let includesMe: Bool

    var body: some View {
        let others = model.contacts.contacts.filter { $0.id != model.active?.id }
        let usable = others.filter(\.isUsable)
        let left = others.count - usable.count
        Page {
            PageTitle("Who can open it")
            if usable.isEmpty {
                Note(
                    left > 0
                        ? "None of your contacts has a key that you can use right now. Ask for a new one."
                        : "You don't have a key for anyone yet. To lock something for someone, you need their public key first."
                )
                ActionRow("Add someone's key", "person.badge.plus") { model.flow = .addingContact }
            }
            ForEach(usable) { person in
                ChoiceCard(
                    title: person.name,
                    detail: person.stored.check.title,
                    tag: person.facts.quantumResistant ? nil : "Not quantum proof",
                    color: person.facts.quantumResistant ? .quantum : .classic,
                    isOn: chosen.contains(person.id)
                ) { flip(person.id) }
            }
            if includesMe, let active = model.active {
                ChoiceCard(
                    title: "You",
                    detail: "So you can open it again later. Anyone who gets hold of your key and password could too.",
                    tag: active.facts.quantumResistant ? nil : "Not quantum proof",
                    color: active.facts.quantumResistant ? .quantum : .classic,
                    isOn: chosen.contains(active.id)
                ) { flip(active.id) }
            }
            if left > 0 {
                Note(
                    left == 1
                        ? "One contact isn't listed, because their key is retired, expired, failed your check or can't lock messages."
                        : "\(left) contacts aren't listed, because their keys are retired, expired, failed your check or can't lock messages."
                )
            }
        } buttons: {
            Button("Done") { dismiss() }
                .buttonStyle(.main)
        }
        .presentationBackground(Color.ground)
    }

    private func flip(_ id: String) {
        if chosen.contains(id) {
            chosen.removeAll { $0 == id }
        } else {
            chosen.append(id)
        }
    }
}

/// Puts views next to each other and starts a new line when one is full.
struct Wrapping: Layout {
    var spacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        let places = arrange(subviews, in: width)
        let right = places.map(\.maxX).max() ?? 0
        return CGSize(width: width.isFinite ? width : right, height: places.map(\.maxY).max() ?? 0)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (view, place) in zip(subviews, arrange(subviews, in: bounds.width)) {
            view.place(
                at: CGPoint(x: bounds.minX + place.minX, y: bounds.minY + place.minY),
                proposal: ProposedViewSize(place.size)
            )
        }
    }

    private func arrange(_ subviews: Subviews, in width: CGFloat) -> [CGRect] {
        var places: [CGRect] = []
        var x: CGFloat = 0, y: CGFloat = 0, tallest: CGFloat = 0
        for view in subviews {
            var size = view.sizeThatFits(.unspecified)
            if size.width > width {
                size = view.sizeThatFits(ProposedViewSize(width: width, height: nil))
            }
            if x > 0, x + size.width > width {
                x = 0
                y += tallest + spacing
                tallest = 0
            }
            places.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            x += size.width + spacing
            tallest = max(tallest, size.height)
        }
        return places
    }
}
