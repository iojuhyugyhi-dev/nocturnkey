import SwiftUI
import UIKit

@MainActor
@Observable
final class EngineCheck {
    enum Status {
        case waiting, running, passed, failed
    }

    struct Item: Identifiable {
        let id: Int
        let title: String
        var status: Status = .waiting
        var note = ""
    }

    private(set) var items: [Item]
    private(set) var isRunning = false

    init() {
        let titles = Engine.checkTitles + VaultCheck.titles
        items = titles.enumerated().map { Item(id: $0.offset, title: $0.element) }
    }

    var passedCount: Int { items.filter { $0.status == .passed }.count }
    var failedCount: Int { items.filter { $0.status == .failed }.count }
    var isDone: Bool { !isRunning && passedCount + failedCount == items.count }

    func run() async {
        guard !isRunning else { return }
        isRunning = true
        UIApplication.shared.isIdleTimerDisabled = true
        for index in items.indices {
            items[index].status = .waiting
            items[index].note = ""
        }
        for index in items.indices {
            items[index].status = .running
            let result = await Self.runOne(index)
            items[index].status = result.passed ? .passed : .failed
            items[index].note = result.note
        }
        UIApplication.shared.isIdleTimerDisabled = false
        isRunning = false
    }

    private nonisolated static func runOne(_ index: Int) async -> (passed: Bool, note: String) {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let engineChecks = Engine.checkTitles.count
                continuation.resume(
                    returning: index < engineChecks
                        ? Engine.runCheck(index)
                        : VaultCheck.run(index - engineChecks)
                )
            }
        }
    }

    /// Plain text to send back. It holds no keys and nothing personal.
    var report: String {
        var system = utsname()
        uname(&system)
        let model = withUnsafeBytes(of: &system.machine) { raw in
            String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        var lines = [
            "Nocturnkey engine check \(version) (\(build))",
            "\(model), iOS \(UIDevice.current.systemVersion)",
            "\(passedCount) of \(items.count) passed",
            "",
        ]
        for item in items {
            let mark: String
            switch item.status {
            case .passed: mark = "PASS"
            case .failed: mark = "FAIL"
            default: mark = "not run"
            }
            lines.append("\(mark)  \(item.title): \(item.note)")
        }
        return lines.joined(separator: "\n")
    }
}

struct EngineCheckView: View {
    @State private var check = EngineCheck()

    /// The pattern of the key used in the design screens.
    private let pattern: [UInt8] = [0xDB, 0xE2, 0xD9, 0x7B, 0x9B, 0x44, 0xC8, 0x2A, 0xB6, 0x44, 0xDD, 0x9F]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                KeyPattern(bytes: pattern, color: patternColor, split: check.isDone && check.failedCount == 0 ? Color.split : nil)
                    .frame(maxWidth: 210)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 18)
                    .animation(.easeOut(duration: 0.4), value: check.passedCount)

                Text(headline)
                    .font(.display(30))
                    .foregroundStyle(check.failedCount > 0 ? Color.danger : Color.ink)
                    .accessibilityAddTraits(.isHeader)

                Text(explanation)
                    .font(.reading(16))
                    .foregroundStyle(Color.quiet)
                    .padding(.top, 6)
                    .fixedSize(horizontal: false, vertical: true)

                VStack(spacing: 8) {
                    ForEach(check.items) { item in
                        CheckRow(item: item)
                    }
                }
                .padding(.top, 20)
            }
            .padding(.horizontal, 20)
            .padding(.top, 12)
            .padding(.bottom, 24)
        }
        .background(Color.ground.ignoresSafeArea())
        .safeAreaInset(edge: .bottom) { controls }
        .staysOpenLonger(while: check.isRunning)
    }

    private var controls: some View {
        VStack(spacing: 10) {
            if check.isDone {
                ShareLink(item: check.report) {
                    Label("Share the results", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(MainButtonStyle())
                Button("Run it again") {
                    Task { await check.run() }
                }
                .buttonStyle(MainButtonStyle(fill: Color(hex: 0x1A2230), ink: .ink))
            } else {
                Button {
                    Task { await check.run() }
                } label: {
                    if check.isRunning {
                        Text("Checking \(min(check.passedCount + check.failedCount + 1, check.items.count)) of \(check.items.count)")
                            .monospacedDigit()
                    } else {
                        Text("Run the check")
                    }
                }
                .buttonStyle(MainButtonStyle())
                .disabled(check.isRunning)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(Color.ground)
    }

    private var patternColor: Color {
        if check.failedCount > 0 { return .danger }
        return check.isDone ? .quantum : Color(hex: 0x3B4D5E)
    }

    private var headline: String {
        if check.isRunning { return "Checking the engine" }
        if !check.isDone { return "Engine check" }
        return check.failedCount == 0 ? "Everything passed" : "\(check.failedCount) didn't pass"
    }

    private var explanation: String {
        if check.isDone {
            return check.failedCount == 0
                ? "The encryption and the key storage work on this iPhone."
                : "Share the results so the problem can be fixed."
        }
        return "Tests the encryption and the key storage on this iPhone. It takes about a minute. Keep the app open."
    }
}

private struct CheckRow: View {
    let item: EngineCheck.Item

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            mark
                .frame(width: 24, height: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                    .font(.strong(16))
                    .foregroundStyle(item.status == .waiting ? Color.quiet : Color.ink)
                if !item.note.isEmpty {
                    Text(item.note)
                        .font(.reading(14, relativeTo: .subheadline))
                        .foregroundStyle(item.status == .failed ? Color.danger : Color.quiet)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(Color.panel)
        .clipShape(CutCorner(cut: 10, topLeft: false))
        .accessibilityElement(children: .combine)
        .accessibilityValue(spokenStatus)
    }

    @ViewBuilder private var mark: some View {
        switch item.status {
        case .waiting:
            Image(systemName: "circle.dotted").foregroundStyle(Color.quiet)
        case .running:
            ProgressView().tint(Color.quantum)
        case .passed:
            Image(systemName: "checkmark").fontWeight(.bold).foregroundStyle(Color.quantum)
        case .failed:
            Image(systemName: "xmark").fontWeight(.bold).foregroundStyle(Color.danger)
        }
    }

    private var spokenStatus: String {
        switch item.status {
        case .waiting: "Not run yet"
        case .running: "Running"
        case .passed: "Passed"
        case .failed: "Failed"
        }
    }
}
