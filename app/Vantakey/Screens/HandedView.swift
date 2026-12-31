import SwiftUI

/// Another app handed over an ordinary file. What should happen with it?
struct HandedView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Job {
        case encrypt, sign, verify
    }

    @State private var job: Job?

    var body: some View {
        // Each of these picks up the file by itself.
        switch job {
        case .encrypt: EncryptFlow()
        case .sign: SignFlow()
        case .verify: ReadFlow(purpose: .verify)
        case nil: ask
        }
    }

    private var ask: some View {
        Page {
            PageTitle("What should happen with it?")
            if let file = model.openedFile?.file {
                HStack(spacing: 14) {
                    Image(systemName: file.guess.symbol)
                        .foregroundStyle(Color.quantum)
                        .frame(minWidth: 26)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(file.name)
                            .font(.strong(16))
                            .foregroundStyle(Color.ink)
                            .lineLimit(3)
                        Text(Int64(file.data.count).formatted(.byteCount(style: .file)))
                            .font(.reading(14, relativeTo: .subheadline))
                            .foregroundStyle(Color.quiet)
                    }
                    Spacer(minLength: 0)
                }
                .accessibilityElement(children: .combine)
            }
            VStack(spacing: 8) {
                ActionRow("Encrypt it for someone", "lock") { job = .encrypt }
                ActionRow("Sign it", "signature") { job = .sign }
                ActionRow("Check its signature", "checkmark.shield") { job = .verify }
            }
            Note("The file in the other app stays as it is. Nocturnkey only works on a copy, and doesn't keep it.")
        } buttons: {
            Button("Cancel") {
                model.dropOpenedFile()
                dismiss()
            }
            .buttonStyle(.second)
        }
    }
}
