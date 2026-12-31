import SwiftUI

/// Something that was just locked or signed, and the ways to send it.
struct SendView: View {
    let title: String
    let note: String
    let package: Package
    let done: () -> Void

    @State private var isSaving = false
    @State private var hasCopied = false

    var body: some View {
        Page {
            Image(systemName: "checkmark")
                .font(.system(size: 30, weight: .bold))
                .foregroundStyle(Color.quantum)
                .accessibilityHidden(true)
                .padding(.top, 8)
            PageTitle(title)
            Note(note)
            VStack(alignment: .leading, spacing: 8) {
                if let text = package.text {
                    ShareLink(item: text) {
                        RowLabel(title: "Send it as text", symbol: "text.bubble")
                    }
                    .buttonStyle(.plain)
                    ActionRow(hasCopied ? "Copied" : "Copy the text", hasCopied ? "checkmark" : "doc.on.doc") {
                        Clipboard.copyOpenly(text)
                        hasCopied = true
                    }
                }
                ShareLink(
                    item: SharedFile(data: package.data, fileName: package.fileName),
                    preview: SharePreview(package.fileName)
                ) {
                    RowLabel(
                        title: package.isSignature ? "Send the signature" : package.text == nil ? "Send the file" : "Send it as a file",
                        symbol: "square.and.arrow.up"
                    )
                }
                .buttonStyle(.plain)
                ActionRow("Save it to Files", "square.and.arrow.down") { isSaving = true }
            }
            if package.text != nil {
                Note("It's long, and some apps cut long texts short. If that happens, send it as a file.")
            }
            Note("The app you send it with can still see who you send it to, and when.")
        } buttons: {
            Button("Done", action: done)
                .buttonStyle(.main)
        }
        .fileExporter(
            isPresented: $isSaving,
            document: KeyFile(data: package.data),
            contentType: .data,
            defaultFilename: package.fileName
        ) { _ in }
    }
}
