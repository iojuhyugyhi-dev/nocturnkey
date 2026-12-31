import AVFoundation
import SwiftUI
import UIKit

/// The camera, and the key it is collecting. No picture is ever kept.
@MainActor
@Observable
final class Scanner {
    enum State {
        case starting, running, denied, missing
    }

    private(set) var state: State = .starting
    /// From 0 to 1.
    private(set) var progress = 0.0
    /// The camera sees a QR code, but it isn't part of a key.
    private(set) var seesOtherCode = false
    private(set) var found: Data?

    @ObservationIgnored private let camera = Camera()

    var session: AVCaptureSession { camera.session }

    func start() async {
        guard AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back) != nil else {
            state = .missing
            return
        }
        guard await AVCaptureDevice.requestAccess(for: .video) else {
            state = .denied
            return
        }
        camera.heard = { [weak self] heard in
            Task { @MainActor in self?.take(heard) }
        }
        state = await camera.start() ? .running : .missing
    }

    func stop() {
        camera.stop()
    }

    private func take(_ heard: Engine.Collector.Heard) {
        guard found == nil else { return }
        switch heard {
        case .notOurs:
            if progress == 0 { seesOtherCode = true }
        case .progress(let have, let need):
            seesOtherCode = false
            progress = min(Double(have) / Double(max(need, 1)), 0.97)
        case .complete(let data):
            progress = 1
            found = data
        }
    }
}

/// Everything here runs on one queue, so the collector has one user at a time.
private final class Camera: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    let session = AVCaptureSession()
    var heard: (@Sendable (Engine.Collector.Heard) -> Void)?

    private let queue = DispatchQueue(label: "com.thejoshcook.vantakey.camera", qos: .userInitiated)
    private let collector = Engine.Collector()

    func start() async -> Bool {
        await withCheckedContinuation { continuation in
            queue.async {
                let isReady = !self.session.inputs.isEmpty || self.setUp()
                if isReady { self.session.startRunning() }
                continuation.resume(returning: isReady)
            }
        }
    }

    func stop() {
        queue.async { self.session.stopRunning() }
    }

    private func setUp() -> Bool {
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: device)
        else { return false }
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        if session.canSetSessionPreset(.hd1920x1080) { session.sessionPreset = .hd1920x1080 }
        guard session.canAddInput(input) else { return false }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.setMetadataObjectsDelegate(self, queue: queue)
        output.metadataObjectTypes = [.qr]

        if (try? device.lockForConfiguration()) != nil {
            device.videoZoomFactor = min(zoom(for: device), device.activeFormat.videoMaxZoomFactor)
            if device.isAutoFocusRangeRestrictionSupported { device.autoFocusRangeRestriction = .near }
            if device.isFocusModeSupported(.continuousAutoFocus) { device.focusMode = .continuousAutoFocus }
            device.unlockForConfiguration()
        }
        return true
    }

    /// Newer iPhones can't focus up close. Enough zoom lets a code on a phone
    /// screen, about 65 mm wide, fill the square from where the picture is sharp.
    private func zoom(for device: AVCaptureDevice) -> CGFloat {
        guard device.minimumFocusDistance > 0 else { return 1.5 }
        let halfAngle = Double(device.activeFormat.videoFieldOfView) / 2 * .pi / 180
        // The angle is for the long side of the picture. The code has to fit the short one.
        let seenPerMillimeter = 2 * tan(halfAngle) * 9 / 16
        let fillsAt = 65 / 0.75 / seenPerMillimeter
        return min(max(Double(device.minimumFocusDistance) * 1.1 / fillsAt, 1), 2.5)
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput objects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        for case let code as AVMetadataMachineReadableCodeObject in objects {
            guard let text = code.stringValue else { continue }
            // Some programs put a small classic key into a single code.
            if text.hasPrefix("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
                heard?(.complete(Data(text.utf8)))
            } else {
                heard?(collector.add(text))
            }
        }
    }
}

struct ScanView: View {
    let found: (Data) -> Void
    let cancel: () -> Void

    @State private var scanner = Scanner()
    @Environment(\.openURL) private var openURL

    var body: some View {
        Group {
            switch scanner.state {
            case .starting, .running:
                viewfinder
            case .denied:
                Page {
                    PageTitle("The camera is off")
                    Note("Nocturnkey needs the camera to scan a key. It never takes or keeps pictures. You can allow it in Settings.")
                } buttons: {
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                    }
                    .buttonStyle(.main)
                    Button("Back", action: cancel).buttonStyle(.second)
                }
            case .missing:
                Page {
                    PageTitle("No camera here")
                    Note("Choose a key file or paste the text instead. The simulator never has a camera, so scanning needs a real iPhone.")
                } buttons: {
                    Button("Back", action: cancel).buttonStyle(.main)
                }
            }
        }
        .task {
            UIApplication.shared.isIdleTimerDisabled = true
            await scanner.start()
        }
        .onDisappear {
            UIApplication.shared.isIdleTimerDisabled = false
            scanner.stop()
        }
        .onChange(of: scanner.found) { _, data in
            if let data { found(data) }
        }
        .sensoryFeedback(.success, trigger: scanner.found)
        .staysOpenLonger()
    }

    private var viewfinder: some View {
        VStack(spacing: 0) {
            CameraPicture(session: scanner.session)
                .overlay {
                    Rectangle()
                        .stroke(Color.quantum, lineWidth: 2)
                        .aspectRatio(1, contentMode: .fit)
                        .padding(28)
                }
                .clipped()
                .accessibilityLabel("Camera")
            VStack(alignment: .leading, spacing: 12) {
                Text(headline)
                    .font(.display(24))
                    .foregroundStyle(Color.ink)
                    .accessibilityAddTraits(.updatesFrequently)
                ProgressBar(value: scanner.progress)
                Note(
                    scanner.seesOtherCode
                        ? "That's a QR code, but there's no key in it. They need to tap Share my public key in Nocturnkey."
                        : "Fill the square with their moving code and hold still until the bar is full."
                )
                Button("Cancel", action: cancel)
                    .buttonStyle(.second)
            }
            .padding(20)
            .background(Color.ground)
            // Leaves room for the camera.
            .dynamicTypeSize(...DynamicTypeSize.accessibility1)
        }
        .background(Color.ground.ignoresSafeArea())
    }

    private var headline: String {
        scanner.progress > 0 ? "\(Int(scanner.progress * 100))% received" : "Scan their code"
    }
}

private struct ProgressBar: View {
    let value: Double

    var body: some View {
        GeometryReader { space in
            ZStack(alignment: .leading) {
                Rectangle().fill(Color.line)
                Rectangle().fill(Color.quantum).frame(width: space.size.width * value)
            }
        }
        .frame(height: 8)
        .animation(.linear(duration: 0.1), value: value)
        .accessibilityHidden(true)
    }
}

private struct CameraPicture: UIViewRepresentable {
    let session: AVCaptureSession

    final class Preview: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
    }

    func makeUIView(context: Context) -> Preview {
        let view = Preview()
        view.backgroundColor = .black
        if let layer = view.layer as? AVCaptureVideoPreviewLayer {
            layer.session = session
            layer.videoGravity = .resizeAspectFill
        }
        return view
    }

    func updateUIView(_ view: Preview, context: Context) {}
}
