import PhotosUI
import SwiftUI

/// A file the person picked, held in memory.
struct PickedFile: Equatable {
    var data: Data
    var name: String
    var guess: FileGuess

    init(data: Data, name: String) {
        self.data = data
        self.name = name
        guess = FileGuess(data)
    }
}

/// Picks one file, or one photo. Apple's own pickers only hand over what was
/// picked, so the app never sees the rest.
struct FileChooser: View {
    @Binding var file: PickedFile?
    var title = "Choose a file"
    var allowsPhotos = true

    @State private var isPicking = false
    @State private var photo: PhotosPickerItem?
    @State private var isReading = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let file {
                chosen(file)
            } else if isReading {
                HStack(spacing: 14) {
                    ProgressView().tint(Color.quantum).frame(width: 26)
                    FieldLabel("Reading it")
                }
                .padding(.horizontal, 14)
                .frame(minHeight: 52)
            } else {
                ActionRow(title, "doc") {
                    problem = nil
                    isPicking = true
                }
                if allowsPhotos {
                    PhotosPicker(selection: $photo, matching: .images, preferredItemEncoding: .current) {
                        RowLabel(title: "Choose a photo", symbol: "photo")
                    }
                    .buttonStyle(.plain)
                }
            }
            ProblemNote(problem)
        }
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [.item]) { result in
            guard case .success(let url) = result else { return }
            load {
                try await offMain {
                    PickedFile(data: try KeyFile.read(url, limit: KeyFile.largestFile), name: url.lastPathComponent)
                }
            }
        }
        .onChange(of: photo) { _, item in
            guard let item else { return }
            photo = nil
            load {
                guard let data = try await item.loadTransferable(type: Data.self) else {
                    throw PhotoCleaner.Failure.unreadable
                }
                guard data.count <= KeyFile.largestFile else { throw KeyFile.Failure.tooBig }
                return PickedFile(data: data, name: "Photo")
            }
        }
    }

    private func chosen(_ file: PickedFile) -> some View {
        HStack(spacing: 14) {
            Image(systemName: file.guess.symbol)
                .foregroundStyle(Color.quantum)
                .frame(width: 26)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(file.name)
                    .font(.strong(16))
                    .foregroundStyle(Color.ink)
                    .lineLimit(2)
                Text(Int64(file.data.count).formatted(.byteCount(style: .file)))
                    .font(.reading(14, relativeTo: .subheadline))
                    .foregroundStyle(Color.quiet)
            }
            Spacer(minLength: 0)
            Button {
                self.file = nil
            } label: {
                Image(systemName: "xmark")
                    .foregroundStyle(Color.quiet)
                    .frame(width: 44, height: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Take it out")
        }
        .padding(.leading, 14)
        .padding(.trailing, 4)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, minHeight: 60)
        .background(Color.panel)
        .clipShape(CutCorner(cut: 10, topLeft: false))
    }

    private func load(_ work: @escaping () async throws -> PickedFile) {
        problem = nil
        isReading = true
        Task {
            do {
                file = try await work()
            } catch KeyFile.Failure.tooBig {
                problem = "That's too big. The most it can handle is 100 MB."
            } catch {
                problem = "That couldn't be read."
            }
            isReading = false
        }
    }
}
