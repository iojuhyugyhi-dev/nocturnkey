import SwiftUI

struct HomeView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var size

    private let jobs: [(title: String, detail: String, symbol: String, flow: AppModel.Flow)] = [
        ("Encrypt", "Lock it for someone", "lock", .encrypting),
        ("Decrypt", "Open what you got", "lock.open", .decrypting),
        ("Sign", "Prove it's from you", "signature", .signing),
        ("Verify", "Check who signed it", "checkmark.shield", .verifying),
    ]

    var body: some View {
        ScrollView {
            VStack(spacing: 0) {
                HStack {
                    Text("Nocturnkey")
                        .font(.display(19, relativeTo: .headline))
                        .foregroundStyle(Color.ink)
                    Spacer()
                    Button {
                        model.lock()
                    } label: {
                        Label("Lock", systemImage: "lock.fill")
                            .font(.strong(15, relativeTo: .subheadline))
                            .foregroundStyle(Color.ink)
                            .padding(.horizontal, 14)
                            .frame(minHeight: 44)
                            .background(Color.panel)
                            .clipShape(CutCorner(cut: 10))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Lock the app now")
                }
                // Like the tab bar, this row stays small, so that it fits.
                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)

                if let active = model.active {
                    KeyPattern(active.facts)
                        .frame(maxWidth: 230)
                    Text(active.facts.name)
                        .font(.display(34, relativeTo: .largeTitle))
                        .foregroundStyle(Color.ink)
                        .multilineTextAlignment(.center)
                        .accessibilityAddTraits(.isHeader)
                    Beside(spacing: 8) {
                        KeyLabel(facts: active.facts)
                        Text(active.key.place.title)
                            .font(.reading(15, relativeTo: .subheadline))
                            .foregroundStyle(Color.quiet)
                    }
                    .padding(.top, 2)
                    Button("Share my public key") { model.flow = .sharing }
                        .buttonStyle(.main)
                        .padding(.top, 16)
                }

                LazyVGrid(columns: size.columns(2, spacing: 10), spacing: 10) {
                    ForEach(jobs, id: \.title) { job in
                        Button {
                            model.flow = job.flow
                        } label: {
                            VStack(alignment: .leading, spacing: 6) {
                                Image(systemName: job.symbol)
                                    .font(.system(size: 22, weight: .semibold))
                                    .foregroundStyle(Color.quantum)
                                    .frame(height: 26)
                                    .accessibilityHidden(true)
                                Text(job.title)
                                    .font(.display(19, relativeTo: .headline))
                                    .foregroundStyle(Color.ink)
                                Text(job.detail)
                                    .font(.reading(14, relativeTo: .subheadline))
                                    .foregroundStyle(Color.quiet)
                                    .multilineTextAlignment(.leading)
                            }
                            .frame(maxWidth: .infinity, minHeight: 82, alignment: .leading)
                            .padding(14)
                            .background(Color.panel)
                            .clipShape(CutCorner(cut: 14, topLeft: false))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.top, 18)
            }
            .padding(.horizontal, 20)
            .padding(.top, 8)
            .padding(.bottom, 20)
        }
        .background(Color.ground.ignoresSafeArea())
        .keepsClockReadable()
    }
}

enum PublicKeyText {
    /// The text form if the engine can make it, and the plain bytes if not.
    static func make(_ publicKey: Data) -> Data {
        (try? Engine.armor(publicKey: publicKey)).map { Data($0.utf8) } ?? publicKey
    }
}
