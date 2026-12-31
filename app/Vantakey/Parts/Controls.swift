import Accessibility
import SwiftUI
import UniformTypeIdentifiers

extension EnvironmentValues {
    /// True on screens that cover the tabs and lead from one page to the next.
    @Entry var isInFlow = false
}

/// A page with scrolling content and buttons that stay at the bottom.
struct Page<Content: View, Buttons: View>: View {
    @ViewBuilder var content: Content
    @ViewBuilder var buttons: Buttons

    @Environment(\.isInFlow) private var isInFlow
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                content
                // With very large text, pinned buttons would leave no room to read.
                if size.isAccessibilitySize {
                    VStack(spacing: 10) {
                        buttons
                    }
                    .padding(.top, 8)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 20)
            .padding(.top, 12)
            .padding(.bottom, 24)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(Color.ground.ignoresSafeArea())
        .keepsClockReadable()
        .safeAreaInset(edge: .bottom) {
            Group(subviews: buttons) { items in
                // Without this, a page with no buttons gets an empty dark box.
                if !items.isEmpty, !size.isAccessibilitySize {
                    VStack(spacing: 10) {
                        items
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 12)
                    .frame(maxWidth: .infinity)
                    .background(Color.ground)
                }
            }
        }
        .onAppear {
            // Moves VoiceOver to the top of the new page.
            if isInFlow { AccessibilityNotification.ScreenChanged().post() }
        }
    }
}

extension View {
    /// Stops text from sliding under the clock at the top of the screen.
    func keepsClockReadable() -> some View {
        safeAreaInset(edge: .top, spacing: 0) {
            Color.clear.frame(height: 0).background(Color.ground, ignoresSafeAreaEdges: .top)
        }
    }
}

/// Side by side, or below each other when the text is very large.
struct Beside<Content: View>: View {
    var alignment: VerticalAlignment = .center
    var spacing: CGFloat = 10
    @ViewBuilder var content: Content

    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout = size.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: spacing))
            : AnyLayout(HStackLayout(alignment: alignment, spacing: spacing))
        layout { content }
    }
}

extension DynamicTypeSize {
    /// Columns for a grid, or a single one when the text is very large.
    func columns(_ usual: Int, spacing: CGFloat = 8) -> [GridItem] {
        Array(repeating: GridItem(.flexible(), spacing: spacing), count: isAccessibilitySize ? 1 : usual)
    }
}

struct PageTitle: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.display(30))
            .foregroundStyle(Color.ink)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }
}

struct Note: View {
    let text: String
    var color: Color = .quiet

    init(_ text: String, color: Color = .quiet) {
        self.text = text
        self.color = color
    }

    var body: some View {
        Text(text)
            .font(.reading(16))
            .foregroundStyle(color)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A warning or an error, always with an icon as well as a color.
struct Warning: View {
    let text: String
    var color: Color = .classic

    init(_ text: String, color: Color = .classic) {
        self.text = text
        self.color = color
    }

    var body: some View {
        Beside(alignment: .firstTextBaseline) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(color)
                .accessibilityHidden(true)
            Text(text)
                .font(.reading(15, relativeTo: .callout))
                .foregroundStyle(Color.ink)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// What just went wrong, if anything did. VoiceOver reads it out right away.
struct ProblemNote: View {
    let text: String?

    init(_ text: String?) {
        self.text = text
    }

    var body: some View {
        if let text {
            Warning(text, color: .danger)
                .onAppear { AccessibilityNotification.Announcement(text).post() }
        }
    }
}

/// The two labels a key can have. The words are the same everywhere.
struct KeyLabel: View {
    let facts: KeyFacts

    var body: some View {
        Text(facts.revoked ? "Retired" : facts.expired ? "Expired" : facts.quantumResistant ? "Quantum-resistant" : "Not quantum proof")
            .font(.strong(15, relativeTo: .subheadline))
            .foregroundStyle(color)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var color: Color {
        if facts.revoked || facts.expired { return .danger }
        return facts.quantumResistant ? .quantum : .classic
    }
}

struct FieldLabel: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.strong(15, relativeTo: .subheadline))
            .foregroundStyle(Color.ink)
    }
}

struct FieldBox: ViewModifier {
    func body(content: Content) -> some View {
        content
            .font(.reading(17))
            .foregroundStyle(Color.ink)
            .padding(.horizontal, 14)
            .frame(minHeight: 50)
            .background(Color.panel)
            .overlay(Rectangle().stroke(Color.line, lineWidth: 1))
    }
}

/// A password box with a button to show what was typed.
struct PasswordField: View {
    let label: String
    @Binding var text: String
    var submit: () -> Void = {}

    @State private var isShown = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label).accessibilityHidden(true)
            HStack(spacing: 8) {
                Group {
                    if isShown {
                        TextField(label, text: $text, prompt: Text(""))
                    } else {
                        SecureField(label, text: $text, prompt: Text(""))
                    }
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($isFocused)
                .submitLabel(.done)
                .onSubmit(submit)

                Button {
                    isShown.toggle()
                    isFocused = true
                } label: {
                    Image(systemName: isShown ? "eye.slash" : "eye")
                        .foregroundStyle(Color.quiet)
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(isShown ? "Hide password" : "Show password")
            }
            .modifier(FieldBox())
        }
    }
}

struct ChoiceCard: View {
    let title: String
    let detail: String
    var tag: String?
    var color: Color = .ink
    let isOn: Bool
    let pick: () -> Void

    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        Button(action: pick) {
            HStack(alignment: size.isAccessibilitySize ? .top : .center, spacing: 12) {
                Rectangle()
                    .stroke(color, lineWidth: 2)
                    .frame(width: 20, height: 20)
                    .overlay {
                        if isOn {
                            Rectangle().fill(color).padding(5)
                        }
                    }
                VStack(alignment: .leading, spacing: 2) {
                    Beside(alignment: .firstTextBaseline, spacing: 2) {
                        Text(title)
                            .font(.strong(16))
                            .foregroundStyle(Color.ink)
                            .multilineTextAlignment(.leading)
                        Spacer(minLength: 0)
                        if let tag {
                            Text(tag)
                                .font(.strong(14, relativeTo: .subheadline))
                                .foregroundStyle(color)
                        }
                    }
                    Text(detail)
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(Color.quiet)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: 68, alignment: .leading)
            .background(isOn ? Color(hex: 0x1A2433) : Color(hex: 0x0F141D))
            .clipShape(CutCorner(cut: 12, topLeft: false))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

struct PlacePicker: View {
    @Binding var place: KeyPlace

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            FieldLabel("Where to keep it")
            ChoiceCard(
                title: "This iPhone only",
                detail: "Safest. If you lose the phone, the key is gone.",
                isOn: place == .device
            ) { place = .device }
            ChoiceCard(
                title: "Back up to iCloud",
                detail: "Kept in iCloud Keychain, so it also copies to your other Apple devices. It stays locked with your password.",
                isOn: place == .cloud
            ) { place = .cloud }
        }
    }
}

/// Two ways to do something, side by side.
struct TwoWays<Value: Hashable>: View {
    let first: (title: String, value: Value)
    let second: (title: String, value: Value)
    @Binding var choice: Value

    var body: some View {
        Beside(spacing: 8) {
            button(first)
            button(second)
        }
    }

    private func button(_ way: (title: String, value: Value)) -> some View {
        let isOn = choice == way.value
        return Button {
            choice = way.value
        } label: {
            Text(way.title)
                .font(.strong(16))
                .foregroundStyle(isOn ? Color.quantumInk : Color.ink)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, minHeight: 46)
                .background(isOn ? Color.quantum : Color.panel)
                .clipShape(CutCorner(cut: 10))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

/// A switch with a line that says what it does.
struct SwitchRow: View {
    let title: String
    let detail: String
    @Binding var isOn: Bool

    var body: some View {
        Toggle(isOn: $isOn) {
            VStack(alignment: .leading, spacing: 2) {
                FieldLabel(title)
                Text(detail)
                    .font(.reading(14, relativeTo: .subheadline))
                    .foregroundStyle(Color.quiet)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .tint(Color(hex: 0x1F9E8E))
    }
}

/// A box to write in. It grows with the text.
struct WritingBox: View {
    let label: String
    @Binding var text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label).accessibilityHidden(true)
            TextField(label, text: $text, prompt: Text(""), axis: .vertical)
                .lineLimit(6...)
                // The iPhone's keyboard remembers words it helps with.
                .autocorrectionDisabled()
                .font(.reading(17))
                .foregroundStyle(Color.ink)
                // Apple's writing tools can send text to a server.
                .writingToolsBehavior(.disabled)
                .padding(14)
                .background(Color.panel)
                .overlay(Rectangle().stroke(Color.line, lineWidth: 1))
            Text("Not saved. It's gone when the app locks. Autocorrect is off, because the keyboard would remember your words.")
                .font(.reading(14, relativeTo: .subheadline))
                .foregroundStyle(Color.quiet)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Apple's own paste button, which doesn't need to ask for permission.
struct PasteText: View {
    let action: (Data) -> Void

    var body: some View {
        PasteButton(payloadType: String.self) { texts in
            guard let text = texts.first else { return }
            Task { @MainActor in action(Data(text.utf8)) }
        }
        .labelStyle(.titleAndIcon)
        .buttonBorderShape(.roundedRectangle(radius: 4))
        .controlSize(.large)
        .tint(Color.quantum)
    }
}

/// One thing to do, in a list of them.
struct ActionRow: View {
    let title: String
    let symbol: String
    var color: Color = .ink
    let action: () -> Void

    init(_ title: String, _ symbol: String, color: Color = .ink, action: @escaping () -> Void) {
        self.title = title
        self.symbol = symbol
        self.color = color
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            RowLabel(title: title, symbol: symbol, color: color)
        }
        .buttonStyle(.plain)
    }
}

struct RowLabel: View {
    let title: String
    let symbol: String
    var color: Color = .ink

    var body: some View {
        Beside(spacing: 14) {
            Image(systemName: symbol)
                .frame(minWidth: 26)
                .foregroundStyle(color == .ink ? Color.quantum : color)
                .accessibilityHidden(true)
            Text(title)
                .font(.strong(16))
                .foregroundStyle(color)
                .multilineTextAlignment(.leading)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
        .background(Color.panel)
        .clipShape(CutCorner(cut: 10, topLeft: false))
        .contentShape(Rectangle())
    }
}

/// The fingerprint, for people who use other PGP programs.
struct FingerprintView: View {
    let facts: KeyFacts

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel("Fingerprint")
            Text(facts.groupedFingerprint)
                .font(.system(.subheadline, design: .monospaced))
                .foregroundStyle(Color.quiet)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Text("Made \(facts.created.formatted(date: .long, time: .omitted))")
                .font(.reading(15, relativeTo: .subheadline))
                .foregroundStyle(Color.quiet)
        }
    }
}

/// A quieter button for second choices.
extension ButtonStyle where Self == MainButtonStyle {
    static var main: MainButtonStyle { MainButtonStyle() }
    static var second: MainButtonStyle { MainButtonStyle(fill: Color(hex: 0x1A2230), ink: .ink) }
    static var harmful: MainButtonStyle { MainButtonStyle(fill: Color(hex: 0x33131F), ink: Color(hex: 0xFFC2CD)) }
}

/// A file for the system's save panel. Nothing is written to a temporary place.
struct KeyFile: FileDocument {
    enum Failure: Error {
        case tooBig
    }

    static var readableContentTypes: [UTType] { [.data] }

    /// Nothing bigger than this is a key.
    static let largestKey = 2 * 1024 * 1024
    /// Files are held in memory several times over while they are locked.
    static let largestFile = 100 * 1024 * 1024

    /// Reads a file the user picked.
    static func read(_ url: URL, limit: Int = largestKey) throws -> Data {
        let isScoped = url.startAccessingSecurityScopedResource()
        defer {
            if isScoped { url.stopAccessingSecurityScopedResource() }
        }
        let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= limit else { throw Failure.tooBig }
        return try Data(contentsOf: url)
    }

    var data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

extension KeyFacts {
    /// The fingerprint in groups of four, which is easier to read out.
    var groupedFingerprint: String {
        let letters = Array(fingerprint.uppercased())
        return stride(from: 0, to: letters.count, by: 4)
            .map { String(letters[$0..<min($0 + 4, letters.count)]) }
            .joined(separator: " ")
    }

    var fingerprintBytes: [UInt8] {
        let letters = Array(fingerprint)
        return stride(from: 0, to: letters.count - 1, by: 2).compactMap { UInt8(String(letters[$0...$0 + 1]), radix: 16) }
    }

    /// Safe to use in a file name.
    var fileTitle: String {
        let kept = name.filter { $0.isLetter || $0.isNumber || $0 == " " || $0 == "-" }
        return kept.isEmpty ? "PGP key" : String(kept.prefix(40))
    }
}

extension KeyPattern {
    init(_ facts: KeyFacts) {
        let good = !facts.revoked && !facts.expired
        self.init(
            bytes: facts.fingerprintBytes,
            color: !good ? Color.danger : facts.quantumResistant ? Color.quantum : Color.classic,
            split: good && facts.quantumResistant ? Color.split : nil
        )
    }
}
