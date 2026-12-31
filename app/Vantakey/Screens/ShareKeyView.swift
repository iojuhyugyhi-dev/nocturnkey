import CoreTransferable
import SwiftUI
import UIKit
import UniformTypeIdentifiers

extension UTType {
    /// Declared in Vantakey-Info.plist: .asc, .pgp and .gpg files.
    static let openPGP = UTType(exportedAs: "com.thejoshcook.vantakey.openpgp")
}

/// A PGP file with a name, for AirDrop, Messages and Mail.
struct SharedFile: Transferable {
    let data: Data
    let fileName: String

    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .openPGP) { $0.data }
            .suggestedFileName { $0.fileName }
    }
}

struct ShareKeyView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var text = Data()
    @State private var isEasier = false
    @State private var isSaving = false
    @State private var isShowingWords = false
    @State private var hasCopied = false

    var body: some View {
        if let item = model.active {
            content(item)
        }
    }

    private func content(_ item: AppModel.Item) -> some View {
        let fileName = "\(item.facts.fileTitle) \(item.facts.revoked ? "retired public key" : "public key").asc"
        return Page {
            PageTitle("Share my public key")
            Note(
                item.facts.revoked
                    ? "You retired this key. Sharing it tells other people's apps to stop using it."
                    : "This only lets people lock things for you. It can't open anything, so it's safe to give out."
            )
            MovingCodeView(data: item.key.publicKey, isEasier: isEasier)
                .frame(maxWidth: 340)
                .frame(maxWidth: .infinity)
            Note("Ask them to open Contacts, tap Add someone's key, then Scan their code, and point their camera here until the bar fills.")
            SwitchRow(title: "Easier code", detail: "Bigger squares, but it takes longer.", isOn: $isEasier)

            VStack(alignment: .leading, spacing: 8) {
                FieldLabel("Not in the same place?")
                ShareLink(
                    item: SharedFile(data: text, fileName: fileName),
                    preview: SharePreview(fileName)
                ) {
                    RowLabel(title: "AirDrop, Messages or Mail", symbol: "square.and.arrow.up")
                }
                .buttonStyle(.plain)
                .disabled(text.isEmpty)
                ActionRow("Save it to a file", "square.and.arrow.down") { isSaving = true }
                    .disabled(text.isEmpty)
                ActionRow(hasCopied ? "Copied" : "Copy it as text", hasCopied ? "checkmark" : "doc.on.doc") {
                    Clipboard.copyOpenly(String(decoding: text, as: UTF8.self))
                    hasCopied = true
                }
                .disabled(text.isEmpty)
                Note("Then call and read them your 12 words, so they know the key is really yours.")
                    .padding(.top, 4)
            }
            .padding(.top, 4)
        } buttons: {
            Beside {
                Button("My 12 words") { isShowingWords = true }
                    .buttonStyle(.second)
                Button("Done") { dismiss() }
                    .buttonStyle(.main)
            }
        }
        .staysOpenLonger()
        .task(id: item.key.publicKey) {
            let key = item.key.publicKey
            text = (try? await offMain { PublicKeyText.make(key) }) ?? key
        }
        .fileExporter(
            isPresented: $isSaving,
            document: KeyFile(data: text),
            contentType: .data,
            defaultFilename: fileName
        ) { _ in }
        .sheet(isPresented: $isShowingWords) {
            MyWordsView(facts: item.facts, publicKey: item.key.publicKey)
        }
    }
}

/// Shows one QR code after another. Any of them will do, in any order, so the
/// person scanning can start whenever they like.
struct MovingCodeView: View {
    let data: Data
    let isEasier: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var phase
    @State private var picture: CGImage?
    @State private var problem: String?
    @State private var usualBrightness: CGFloat?

    var body: some View {
        ZStack {
            Color.white
            if let picture {
                Image(decorative: picture, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .padding(4)
            } else if let problem {
                Text(problem)
                    .font(.reading(16))
                    .foregroundStyle(Color.ground)
                    .padding(24)
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityElement()
        .accessibilityLabel("Moving code that carries your public key")
        .task(id: "\(isEasier) \(reduceMotion)") { await play() }
        .onAppear { brighten(true) }
        .onDisappear { brighten(false) }
        .onChange(of: phase) { _, new in brighten(new == .active) }
    }

    private func play() async {
        let data = data, isEasier = isEasier
        let pause: Duration = .milliseconds(reduceMotion ? 350 : isEasier ? 200 : 125)
        do {
            let code = try await offMain { try Engine.MovingCode(data, easier: isEasier) }
            var next = ContinuousClock.now
            var index = 0
            while !Task.isCancelled {
                let current = index
                picture = try await offMain { try CodePicture.make(code.frame(current)) }
                index += 1
                next = max(next + pause, ContinuousClock.now)
                try await Task.sleep(until: next, clock: .continuous)
            }
        } catch is CancellationError {
            // The screen closed, or the kind of code changed.
        } catch {
            picture = nil
            problem = plainWords(error)
        }
    }

    /// A bright screen is easier to scan. Puts it back afterwards.
    private func brighten(_ isOn: Bool) {
        UIApplication.shared.isIdleTimerDisabled = isOn
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let screen = scenes.first?.screen else { return }
        if isOn, usualBrightness == nil {
            usualBrightness = screen.brightness
            screen.brightness = max(screen.brightness, 0.9)
        } else if !isOn, let usual = usualBrightness {
            screen.brightness = usual
            usualBrightness = nil
        }
    }
}
