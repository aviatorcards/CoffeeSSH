import Foundation
import Observation
import SwiftUI
import UniformTypeIdentifiers

// MARK: - SFTP Browser ViewModel

enum SFTPSortOrder: String, CaseIterable, Identifiable {
    case name = "Name"
    case size = "Size"
    case modified = "Date"

    var id: String { rawValue }
}

struct SFTPTransferProgress: Equatable {
    let label: String
    let bytesCompleted: Int64
    let totalBytes: Int64?

    var fraction: Double? {
        guard let totalBytes, totalBytes > 0 else { return nil }
        return min(1.0, Double(bytesCompleted) / Double(totalBytes))
    }

    var subtitle: String {
        let done = ByteCountFormatter.string(fromByteCount: bytesCompleted, countStyle: .file)
        if let totalBytes {
            let total = ByteCountFormatter.string(fromByteCount: totalBytes, countStyle: .file)
            return "\(done) / \(total)"
        }
        return done
    }
}

struct RemoteTextDocument: Identifiable {
    let id = UUID()
    let item: SFTPFileItem
    var content: String
}

struct ExportedSFTPFile: Identifiable {
    let id = UUID()
    let filename: String
    let localURL: URL
}

@MainActor
@Observable
final class SFTPBrowserViewModel {
    let connection: SSHConnection
    let effectiveUsername: String

    var currentPath: String = "/"
    var items: [SFTPFileItem] = []
    var isLoading: Bool = false
    var statusMessage: String = "Connecting to SFTP..."
    var errorMessage: String?

    var showHiddenFiles: Bool = false
    var sortOrder: SFTPSortOrder = .name
    var searchText: String = ""

    var activeTransfer: SFTPTransferProgress?
    var editingDocument: RemoteTextDocument?
    var exportedFile: ExportedSFTPFile?

    // Security / Auth prompts (used when connecting standalone from Connections list)
    var pendingHostKeyPrompt: PendingHostKeyPrompt?
    var pendingPasswordPrompt: PendingPasswordPrompt?
    var pendingInteractivePrompt: PendingInteractivePrompt?

    private let store: SSHStore
    private let existingSSHClient: SSHClient?
    private var backend: (any SFTPBackend)?
    private var isStarted = false

    init(connection: SSHConnection, store: SSHStore, existingSSHClient: SSHClient? = nil) {
        self.connection = connection
        self.store = store
        self.effectiveUsername = store.effectiveUsername(for: connection)
        self.existingSSHClient = existingSSHClient
    }

    var displayedItems: [SFTPFileItem] {
        var list = items
        if !showHiddenFiles {
            list = list.filter { !$0.isHidden }
        }
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            list = list.filter { $0.name.localizedCaseInsensitiveContains(query) }
        }

        return list.sorted { lhs, rhs in
            if lhs.isDirectory != rhs.isDirectory {
                return lhs.isDirectory
            }
            switch sortOrder {
            case .name:
                return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
            case .size:
                return lhs.size > rhs.size
            case .modified:
                return (lhs.modifiedAt ?? .distantPast) > (rhs.modifiedAt ?? .distantPast)
            }
        }
    }

    var breadcrumbs: [(title: String, path: String)] {
        if currentPath == "/" || currentPath.isEmpty {
            return [("/", "/")]
        }
        var crumbs: [(String, String)] = [("/", "/")]
        var running = ""
        for part in currentPath.split(separator: "/") {
            running += "/\(part)"
            crumbs.append((String(part), running))
        }
        return crumbs
    }

    var canGoUp: Bool {
        currentPath != "/" && !currentPath.isEmpty
    }

    // MARK: - Lifecycle

    func startIfNeeded() async {
        guard !isStarted else { return }
        isStarted = true
        await connectAndLoad()
    }

    func connectAndLoad() async {
        isLoading = true
        errorMessage = nil

        do {
            let activeBackend: any SFTPBackend
            if connection.isLocalDemo {
                statusMessage = "Opening Demo SFTP..."
                activeBackend = DemoSFTPBackend()
            } else if let existing = existingSSHClient, await existing.isAlive {
                statusMessage = "Opening SFTP subsystem channel..."
                activeBackend = SFTPClient(sshClient: existing, ownsSSHClient: false)
            } else {
                statusMessage = "Connecting to \(connection.host):\(connection.port)..."
                let client = try await connectStandaloneSSH()
                statusMessage = "Starting SFTP subsystem..."
                activeBackend = SFTPClient(sshClient: client, ownsSSHClient: true)
            }

            try await activeBackend.initialize()
            self.backend = activeBackend
            let home = try await activeBackend.realPath(".")
            self.currentPath = home.isEmpty ? "/" : home
            await loadCurrentDirectory()
        } catch {
            errorMessage = error.localizedDescription
            isLoading = false
        }
    }

    func close() async {
        if let backend {
            self.backend = nil
            await backend.close()
        }
        if let exported = exportedFile {
            try? FileManager.default.removeItem(at: exported.localURL)
            exportedFile = nil
        }
    }

    // MARK: - Directory Navigation

    func loadCurrentDirectory() async {
        guard let backend else { return }
        isLoading = true
        errorMessage = nil
        do {
            items = try await backend.listDirectory(currentPath)
        } catch {
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }

    func navigate(to path: String) async {
        currentPath = path
        await loadCurrentDirectory()
    }

    func navigateUp() async {
        guard canGoUp else { return }
        let parent = (currentPath as NSString).deletingLastPathComponent
        await navigate(to: parent.isEmpty ? "/" : parent)
    }

    func navigateHome() async {
        guard let backend else { return }
        if let home = try? await backend.realPath(".") {
            await navigate(to: home.isEmpty ? "/" : home)
        }
    }

    // MARK: - File Operations

    func openItem(_ item: SFTPFileItem) async {
        if item.isDirectory {
            await navigate(to: item.fullPath)
            return
        }

        // Open text/config files up to 512 KB in the built-in editor; otherwise download & export/share
        if item.isLikelyTextEditable && item.size <= 512_000 {
            await openInTextEditor(item)
        } else {
            await downloadForExport(item)
        }
    }

    private func updateTransferProgress(label: String, done: Int64, total: Int64?) {
        activeTransfer = SFTPTransferProgress(label: label, bytesCompleted: done, totalBytes: total)
    }

    func openInTextEditor(_ item: SFTPFileItem) async {
        guard let backend else { return }
        errorMessage = nil
        let label = "Opening \(item.name)..."
        activeTransfer = SFTPTransferProgress(label: label, bytesCompleted: 0, totalBytes: Int64(clamping: item.size))
        do {
            let data = try await backend.readFile(item.fullPath, expectedSize: item.size) { [weak self] done, total in
                await self?.updateTransferProgress(label: label, done: done, total: total)
            }
            activeTransfer = nil
            let text = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
            editingDocument = RemoteTextDocument(item: item, content: text)
        } catch {
            activeTransfer = nil
            errorMessage = error.localizedDescription
        }
    }

    func saveEditedDocument(_ doc: RemoteTextDocument) async -> Bool {
        guard let backend else { return false }
        let data = Data(doc.content.utf8)
        errorMessage = nil
        let label = "Saving \(doc.item.name)..."
        activeTransfer = SFTPTransferProgress(label: label, bytesCompleted: 0, totalBytes: Int64(data.count))
        do {
            try await backend.writeFile(doc.item.fullPath, data: data) { [weak self] done, total in
                await self?.updateTransferProgress(label: label, done: done, total: total)
            }
            activeTransfer = nil
            await loadCurrentDirectory()
            return true
        } catch {
            activeTransfer = nil
            errorMessage = error.localizedDescription
            return false
        }
    }

    func downloadForExport(_ item: SFTPFileItem) async {
        guard let backend else { return }
        errorMessage = nil
        let label = "Downloading \(item.name)..."
        activeTransfer = SFTPTransferProgress(label: label, bytesCompleted: 0, totalBytes: Int64(clamping: item.size))
        do {
            let data = try await backend.readFile(item.fullPath, expectedSize: item.size) { [weak self] done, total in
                await self?.updateTransferProgress(label: label, done: done, total: total)
            }
            activeTransfer = nil

            let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("SFTPExports", isDirectory: true)
            try? FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            let localURL = tempDir.appendingPathComponent(item.name)
            try data.write(to: localURL, options: [.atomic])
            exportedFile = ExportedSFTPFile(filename: item.name, localURL: localURL)
        } catch {
            activeTransfer = nil
            errorMessage = error.localizedDescription
        }
    }

    func uploadLocalFiles(_ urls: [URL]) async {
        guard let backend else { return }
        errorMessage = nil

        for url in urls {
            let didAccess = url.startAccessingSecurityScopedResource()
            defer {
                if didAccess { url.stopAccessingSecurityScopedResource() }
            }

            do {
                let data = try Data(contentsOf: url)
                let filename = url.lastPathComponent
                let remotePath = joinedPath(directory: currentPath, name: filename)
                let label = "Uploading \(filename)..."
                activeTransfer = SFTPTransferProgress(label: label, bytesCompleted: 0, totalBytes: Int64(data.count))
                try await backend.writeFile(remotePath, data: data) { [weak self] done, total in
                    await self?.updateTransferProgress(label: label, done: done, total: total)
                }
            } catch {
                errorMessage = "Upload failed for \(url.lastPathComponent): \(error.localizedDescription)"
            }
        }

        activeTransfer = nil
        await loadCurrentDirectory()
    }

    func createFolder(named rawName: String) async {
        guard let backend else { return }
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !name.contains("/") else { return }
        errorMessage = nil
        do {
            try await backend.makeDirectory(joinedPath(directory: currentPath, name: name))
            await loadCurrentDirectory()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func createEmptyFile(named rawName: String) async {
        guard let backend else { return }
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !name.contains("/") else { return }
        errorMessage = nil
        let targetPath = joinedPath(directory: currentPath, name: name)
        do {
            try await backend.writeFile(targetPath, data: Data()) { _, _ in }
            await loadCurrentDirectory()
            if let created = items.first(where: { $0.fullPath == targetPath }) {
                editingDocument = RemoteTextDocument(item: created, content: "")
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func renameItem(_ item: SFTPFileItem, to rawNewName: String) async {
        guard let backend else { return }
        let newName = rawNewName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !newName.isEmpty, !newName.contains("/"), newName != item.name else { return }
        let parentDir = (item.fullPath as NSString).deletingLastPathComponent
        let destPath = joinedPath(directory: parentDir.isEmpty ? "/" : parentDir, name: newName)
        errorMessage = nil
        do {
            try await backend.rename(from: item.fullPath, to: destPath)
            await loadCurrentDirectory()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deleteItem(_ item: SFTPFileItem) async {
        guard let backend else { return }
        errorMessage = nil
        do {
            if item.isDirectory {
                try await backend.removeDirectory(item.fullPath)
            } else {
                try await backend.removeFile(item.fullPath)
            }
            await loadCurrentDirectory()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    // MARK: - Standalone SSH Connection Helpers

    private func connectStandaloneSSH() async throws -> SSHClient {
        let identity = store.identity(for: connection)
        let savedPassword = identity.flatMap { KeychainService.loadPassword(for: $0.id) }
        let savedKey = identity.flatMap { KeychainService.loadPrivateKey(for: $0.id) }
        let authMethod = identity?.authMethod ?? .password

        let authConfig = SSHAuthConfiguration(
            username: effectiveUsername,
            password: savedPassword,
            ed25519PrivateKeyRaw: savedKey,
            preferredMethod: authMethod
        )

        let callbacks = SSHClientCallbacks(
            onStatus: { [weak self] status in
                await self?.updateStatus(status)
            },
            onOutput: { _ in },
            onVerifyHostKey: { [weak self] challenge in
                await self?.verifyHostKey(challenge) ?? false
            },
            onRequestPassword: { [weak self] username, host in
                await self?.requestPassword(username: username, host: host)
            },
            onKeyboardInteractive: { [weak self] challenge in
                await self?.requestInteractiveAuth(challenge)
            },
            onDisconnect: { _ in }
        )

        let client = SSHClient(
            host: connection.host,
            port: connection.port,
            hostKeyIdentifier: connection.hostKeyIdentifier,
            terminalType: store.settings.terminalType,
            callbacks: callbacks
        )
        try await client.connectTransportOnly(auth: authConfig, keepAliveSeconds: store.settings.keepAliveIntervalSeconds)
        store.markConnected(connection.id)
        return client
    }

    private func updateStatus(_ status: String) {
        statusMessage = status
    }

    private func verifyHostKey(_ challenge: SSHHostKeyChallenge) async -> Bool {
        switch store.verifyKnownHost(hostIdentifier: challenge.hostIdentifier, rawPublicKeyBase64: challenge.rawPublicKeyBase64) {
        case .trusted:
            return true
        case .unknownHost:
            return await presentHostKeyPrompt(challenge: challenge, mismatchExpected: nil)
        case .keyMismatch(let expected):
            return await presentHostKeyPrompt(challenge: challenge, mismatchExpected: expected)
        }
    }

    private func presentHostKeyPrompt(challenge: SSHHostKeyChallenge, mismatchExpected: String?) async -> Bool {
        await withCheckedContinuation { continuation in
            pendingHostKeyPrompt = PendingHostKeyPrompt(
                challenge: challenge,
                mismatchExpectedFingerprint: mismatchExpected
            ) { [weak self] accepted in
                guard let self else {
                    continuation.resume(returning: false)
                    return
                }
                self.pendingHostKeyPrompt = nil
                if accepted {
                    self.store.trustHostKey(
                        hostIdentifier: challenge.hostIdentifier,
                        algorithm: challenge.algorithm,
                        fingerprintSHA256: challenge.fingerprintSHA256,
                        rawPublicKeyBase64: challenge.rawPublicKeyBase64
                    )
                }
                continuation.resume(returning: accepted)
            }
        }
    }

    private func requestPassword(username: String, host: String) async -> String? {
        await withCheckedContinuation { continuation in
            pendingPasswordPrompt = PendingPasswordPrompt(username: username, host: host) { [weak self] password in
                self?.pendingPasswordPrompt = nil
                continuation.resume(returning: password)
            }
        }
    }

    private func requestInteractiveAuth(_ challenge: SSHInteractiveChallenge) async -> [String]? {
        await withCheckedContinuation { continuation in
            pendingInteractivePrompt = PendingInteractivePrompt(challenge: challenge) { [weak self] answers in
                self?.pendingInteractivePrompt = nil
                continuation.resume(returning: answers)
            }
        }
    }

    private func joinedPath(directory: String, name: String) -> String {
        directory == "/" ? "/\(name)" : "\(directory)/\(name)"
    }
}

// MARK: - SFTP File Browser View

struct SFTPBrowserView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var viewModel: SFTPBrowserViewModel

    @State private var showUploadImporter = false
    @State private var showNewFolderAlert = false
    @State private var newFolderName = ""
    @State private var showNewFileAlert = false
    @State private var newFileName = ""
    @State private var renamingItem: SFTPFileItem?
    @State private var renameText = ""
    @State private var deletingItem: SFTPFileItem?

    init(connection: SSHConnection, store: SSHStore, existingSSHClient: SSHClient? = nil) {
        _viewModel = State(initialValue: SFTPBrowserViewModel(
            connection: connection,
            store: store,
            existingSSHClient: existingSSHClient
        ))
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                // Breadcrumb Path Bar
                breadcrumbBar

                // Active Upload / Download Progress Bar
                if let transfer = viewModel.activeTransfer {
                    transferProgressBanner(transfer)
                }

                // Error Banner
                if let error = viewModel.errorMessage {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(error)
                            .font(.caption)
                            .foregroundStyle(.primary)
                            .lineLimit(3)
                        Spacer()
                        Button("Retry") {
                            Task { await viewModel.connectAndLoad() }
                        }
                        .font(.caption.weight(.semibold))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.red.opacity(0.12))
                }

                // Directory Listing
                Group {
                    if viewModel.isLoading && viewModel.items.isEmpty {
                        VStack(spacing: 12) {
                            ProgressView()
                            Text(viewModel.statusMessage)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if viewModel.displayedItems.isEmpty {
                        ContentUnavailableView {
                            Label(
                                viewModel.searchText.isEmpty ? "Empty Directory" : "No Matching Files",
                                systemImage: "folder"
                            )
                        } description: {
                            Text(viewModel.searchText.isEmpty
                                 ? "Upload files from iOS Files or create a new folder/file."
                                 : "No files match \"\(viewModel.searchText)\".")
                        } actions: {
                            Button("Upload from Files") {
                                showUploadImporter = true
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    } else {
                        List {
                            if viewModel.canGoUp {
                                Button {
                                    Task { await viewModel.navigateUp() }
                                } label: {
                                    Label(".. (Parent Folder)", systemImage: "arrow.turn.left.up")
                                        .font(.subheadline.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                            }

                            ForEach(viewModel.displayedItems) { item in
                                SFTPFileRow(item: item)
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        Task { await viewModel.openItem(item) }
                                    }
                                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                        Button("Delete", role: .destructive) {
                                            deletingItem = item
                                        }
                                        Button("Rename") {
                                            renameText = item.name
                                            renamingItem = item
                                        }
                                        .tint(.orange)
                                    }
                                    .contextMenu {
                                        if item.isDirectory {
                                            Button {
                                                Task { await viewModel.navigate(to: item.fullPath) }
                                            } label: {
                                                Label("Open Folder", systemImage: "folder")
                                            }
                                        } else {
                                            Button {
                                                Task { await viewModel.openInTextEditor(item) }
                                            } label: {
                                                Label("View / Edit as Text", systemImage: "doc.text")
                                            }
                                            Button {
                                                Task { await viewModel.downloadForExport(item) }
                                            } label: {
                                                Label("Download & Share", systemImage: "square.and.arrow.down")
                                            }
                                        }

                                        Button {
                                            ClipboardHelper.copy(item.fullPath)
                                        } label: {
                                            Label("Copy Remote Path", systemImage: "doc.on.doc")
                                        }

                                        Button {
                                            renameText = item.name
                                            renamingItem = item
                                        } label: {
                                            Label("Rename", systemImage: "pencil")
                                        }

                                        Divider()

                                        Button(role: .destructive) {
                                            deletingItem = item
                                        } label: {
                                            Label("Delete", systemImage: "trash")
                                        }
                                    }
                            }
                        }
                        .listStyle(.plain)
                        .refreshable {
                            await viewModel.loadCurrentDirectory()
                        }
                    }
                }
            }
            .searchable(text: $viewModel.searchText, prompt: "Filter files in folder")
            .navigationTitle("SFTP • \(viewModel.connection.name)")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") {
                        dismiss()
                    }
                }

                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        showUploadImporter = true
                    } label: {
                        Image(systemName: "arrow.up.doc")
                    }
                    .help("Upload files from device")

                    Menu {
                        Button {
                            newFolderName = ""
                            showNewFolderAlert = true
                        } label: {
                            Label("New Folder", systemImage: "folder.badge.plus")
                        }

                        Button {
                            newFileName = ""
                            showNewFileAlert = true
                        } label: {
                            Label("New Text File", systemImage: "doc.badge.plus")
                        }

                        Divider()

                        Toggle("Show Hidden Files", isOn: $viewModel.showHiddenFiles)

                        Picker("Sort By", selection: $viewModel.sortOrder) {
                            ForEach(SFTPSortOrder.allCases) { order in
                                Text(order.rawValue).tag(order)
                            }
                        }

                        Divider()

                        Button {
                            Task { await viewModel.navigateHome() }
                        } label: {
                            Label("Go to Home Directory", systemImage: "house")
                        }

                        Button {
                            Task { await viewModel.loadCurrentDirectory() }
                        } label: {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                }
            }
            .task {
                await viewModel.startIfNeeded()
            }
            .onDisappear {
                Task { await viewModel.close() }
            }
            .fileImporter(
                isPresented: $showUploadImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: true
            ) { result in
                if case .success(let urls) = result, !urls.isEmpty {
                    Task { await viewModel.uploadLocalFiles(urls) }
                }
            }
            .sheet(item: $viewModel.editingDocument) { doc in
                RemoteTextEditorSheet(document: doc) { updated in
                    await viewModel.saveEditedDocument(updated)
                }
            }
            .sheet(item: $viewModel.exportedFile) { exported in
                DownloadedFileActionSheet(file: exported)
            }
            .sheet(item: Binding(
                get: { viewModel.pendingHostKeyPrompt },
                set: { newValue in
                    if newValue == nil, let pending = viewModel.pendingHostKeyPrompt {
                        pending.resolve(false)
                    }
                }
            )) { prompt in
                SFTPHostKeySheet(prompt: prompt)
                    .interactiveDismissDisabled()
            }
            .sheet(item: Binding(
                get: { viewModel.pendingPasswordPrompt },
                set: { newValue in
                    if newValue == nil, let pending = viewModel.pendingPasswordPrompt {
                        pending.resolve(nil)
                    }
                }
            )) { prompt in
                SFTPPasswordSheet(prompt: prompt)
                    .interactiveDismissDisabled()
            }
            .sheet(item: Binding(
                get: { viewModel.pendingInteractivePrompt },
                set: { newValue in
                    if newValue == nil, let pending = viewModel.pendingInteractivePrompt {
                        pending.resolve(nil)
                    }
                }
            )) { prompt in
                SFTPInteractiveSheet(prompt: prompt)
                    .interactiveDismissDisabled()
            }
            .alert("New Folder", isPresented: $showNewFolderAlert) {
                TextField("Folder name", text: $newFolderName)
                    .autocorrectionDisabled()
                Button("Create") {
                    Task { await viewModel.createFolder(named: newFolderName) }
                }
                Button("Cancel", role: .cancel) {}
            }
            .alert("New Text File", isPresented: $showNewFileAlert) {
                TextField("Filename (e.g. notes.txt)", text: $newFileName)
                    .autocorrectionDisabled()
                Button("Create") {
                    Task { await viewModel.createEmptyFile(named: newFileName) }
                }
                Button("Cancel", role: .cancel) {}
            }
            .alert("Rename Item", isPresented: Binding(
                get: { renamingItem != nil },
                set: { if !$0 { renamingItem = nil } }
            )) {
                TextField("New name", text: $renameText)
                    .autocorrectionDisabled()
                Button("Rename") {
                    if let target = renamingItem {
                        renamingItem = nil
                        Task { await viewModel.renameItem(target, to: renameText) }
                    }
                }
                Button("Cancel", role: .cancel) { renamingItem = nil }
            }
            .confirmationDialog(
                "Delete \(deletingItem?.name ?? "item")?",
                isPresented: Binding(
                    get: { deletingItem != nil },
                    set: { if !$0 { deletingItem = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("Delete Permanently", role: .destructive) {
                    if let target = deletingItem {
                        deletingItem = nil
                        Task { await viewModel.deleteItem(target) }
                    }
                }
                Button("Cancel", role: .cancel) { deletingItem = nil }
            } message: {
                Text("This permanently deletes \(deletingItem?.fullPath ?? "") on the remote server.")
            }
        }
    }

    // MARK: - Subviews

    private var breadcrumbBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 4) {
                Button {
                    Task { await viewModel.navigateHome() }
                } label: {
                    Image(systemName: "house.fill")
                        .font(.caption)
                        .padding(6)
                        .background(Color.secondary.opacity(0.14))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)

                ForEach(Array(viewModel.breadcrumbs.enumerated()), id: \.offset) { index, crumb in
                    if index > 0 {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    Button {
                        Task { await viewModel.navigate(to: crumb.path) }
                    } label: {
                        Text(crumb.title)
                            .font(.system(size: 12.5, weight: index == viewModel.breadcrumbs.count - 1 ? .semibold : .regular, design: .monospaced))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(index == viewModel.breadcrumbs.count - 1 ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.1))
                            .clipShape(Capsule())
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .background(Color.secondary.opacity(0.06))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }

    private func transferProgressBanner(_ transfer: SFTPTransferProgress) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(transfer.label)
                    .font(.caption.weight(.semibold))
                Spacer()
                Text(transfer.subtitle)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            if let fraction = transfer.fraction {
                ProgressView(value: fraction)
            } else {
                ProgressView()
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.accentColor.opacity(0.1))
    }
}

private struct SFTPFileRow: View {
    let item: SFTPFileItem

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: item.iconName)
                .font(.title3)
                .foregroundStyle(item.isDirectory ? .blue : (item.isSymlink ? .purple : .secondary))
                .frame(width: 28)

            VStack(alignment: .leading, spacing: 3) {
                Text(item.name)
                    .font(.body.weight(item.isDirectory ? .medium : .regular))
                    .lineLimit(1)

                HStack(spacing: 8) {
                    Text(item.formattedSize)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)

                    Text(item.formattedPermissions)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(.tertiary)

                    if let date = item.modifiedAt {
                        Text(date, style: .date)
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
            }

            Spacer()

            if item.isDirectory {
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 2)
    }
}

// MARK: - Remote Text Viewer / Editor Sheet

private struct RemoteTextEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State var document: RemoteTextDocument
    let onSave: (RemoteTextDocument) async -> Bool

    @State private var isSaving = false
    @State private var hasChanges = false

    var body: some View {
        NavigationStack {
            TextEditor(text: $document.content)
                .font(.system(size: 13, design: .monospaced))
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .padding(8)
                .onChange(of: document.content) { _, _ in
                    hasChanges = true
                }
                .navigationTitle(document.item.name)
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button {
                            isSaving = true
                            Task {
                                let saved = await onSave(document)
                                isSaving = false
                                if saved { dismiss() }
                            }
                        } label: {
                            if isSaving {
                                ProgressView().controlSize(.small)
                            } else {
                                Text("Save")
                            }
                        }
                        .disabled(!hasChanges || isSaving)
                    }
                }
        }
    }
}

// MARK: - Downloaded File Share / Save Sheet

private struct DownloadedFileActionSheet: View {
    @Environment(\.dismiss) private var dismiss
    let file: ExportedSFTPFile

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 48))
                    .foregroundStyle(.green)

                VStack(spacing: 4) {
                    Text("Downloaded \(file.filename)")
                        .font(.headline)
                    Text("Save to the Files app, AirDrop, or open in another app.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                ShareLink(item: file.localURL) {
                    Label("Share / Save to Files", systemImage: "square.and.arrow.up")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)

                Spacer()
            }
            .padding()
            .navigationTitle("Download Complete")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium])
    }
}

// MARK: - Standalone SFTP Security Sheets

private struct SFTPHostKeySheet: View {
    let prompt: PendingHostKeyPrompt

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                Label(
                    prompt.isMismatch ? "Host Key Changed!" : "Verify Server Host Key",
                    systemImage: prompt.isMismatch ? "exclamationmark.shield.fill" : "checkmark.shield"
                )
                .font(.headline)
                .foregroundStyle(prompt.isMismatch ? .red : .teal)

                Text(prompt.challenge.hostIdentifier)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)

                Text(prompt.challenge.fingerprintSHA256)
                    .font(.system(.caption, design: .monospaced))
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 8))

                Spacer()

                HStack(spacing: 12) {
                    Button("Reject", role: .cancel) { prompt.resolve(false) }
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.bordered)
                    Button("Trust & Connect") { prompt.resolve(true) }
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.borderedProminent)
                        .tint(prompt.isMismatch ? .red : .accentColor)
                }
            }
            .padding()
            .navigationTitle("SFTP Security")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
        }
        .presentationDetents([.medium])
    }
}

private struct SFTPPasswordSheet: View {
    let prompt: PendingPasswordPrompt
    @State private var password = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("SFTP Authentication") {
                    LabeledContent("Account", value: "\(prompt.username)@\(prompt.host)")
                    SecureField("Password", text: $password)
                        .onSubmit { prompt.resolve(password) }
                }
            }
            .navigationTitle("SSH Password")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { prompt.resolve(nil) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Connect") { prompt.resolve(password) }
                        .disabled(password.isEmpty)
                }
            }
        }
        .presentationDetents([.medium])
    }
}

private struct SFTPInteractiveSheet: View {
    let prompt: PendingInteractivePrompt
    @State private var answers: [String] = []

    var body: some View {
        NavigationStack {
            Form {
                if !prompt.challenge.instruction.isEmpty {
                    Section { Text(prompt.challenge.instruction) }
                }
                Section("Prompts") {
                    ForEach(Array(prompt.challenge.prompts.enumerated()), id: \.element.id) { index, item in
                        let binding = Binding<String>(
                            get: { index < answers.count ? answers[index] : "" },
                            set: { newVal in
                                while answers.count <= index { answers.append("") }
                                answers[index] = newVal
                            }
                        )
                        if item.echo {
                            TextField(item.prompt, text: binding).autocorrectionDisabled()
                        } else {
                            SecureField(item.prompt, text: binding)
                        }
                    }
                }
            }
            .navigationTitle(prompt.challenge.title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { prompt.resolve(nil) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Submit") { prompt.resolve(answers) }
                }
            }
            .onAppear {
                answers = Array(repeating: "", count: prompt.challenge.prompts.count)
            }
        }
        .presentationDetents([.medium])
    }
}
