import SwiftUI
import UniformTypeIdentifiers

/// Dedicated sheet for importing an existing OpenSSH Ed25519 private key (`openssh-key-v1`)
/// either from the iOS Files app or by pasting from clipboard, with full bcrypt passphrase decryption.
struct ImportSSHKeySheet: View {
    @Environment(\.dismiss) private var dismiss

    let onImport: (ParsedOpenSSHKey) -> Void

    @State private var pemText: String = ""
    @State private var passphrase: String = ""
    @State private var showFileImporter = false
    @State private var selectedFileName: String?
    @State private var inspection: OpenSSHKeyInspection?
    @State private var errorMessage: String?
    @State private var isDecrypting = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(spacing: 12) {
                        Button {
                            showFileImporter = true
                        } label: {
                            Label("Choose from Files", systemImage: "folder.badge.plus")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            if let pasted = ClipboardHelper.paste(), !pasted.isEmpty {
                                pemText = pasted
                                selectedFileName = "Clipboard"
                                inspectCurrentText()
                            }
                        } label: {
                            Label("Paste", systemImage: "doc.on.clipboard")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.vertical, 2)

                    if let selectedFileName {
                        LabeledContent("Source", value: selectedFileName)
                            .font(.caption)
                    }
                } header: {
                    Text("Key Source")
                } footer: {
                    Text("Import an OpenSSH Ed25519 private key file (e.g. id_ed25519) from iCloud Drive, On My iPhone, AirDrop, or paste its contents below.")
                }

                Section("Private Key PEM") {
                    TextEditor(text: $pemText)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(minHeight: 130)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .onChange(of: pemText) { _, _ in
                            inspectCurrentText()
                        }
                }

                if let inspection {
                    Section("Detected Key") {
                        HStack {
                            Label(
                                inspection.isEncrypted ? "Encrypted (\(inspection.cipherName))" : "Unencrypted",
                                systemImage: inspection.isEncrypted ? "lock.fill" : "lock.open.fill"
                            )
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(inspection.isEncrypted ? .orange : .green)
                            Spacer()
                            if inspection.isEncrypted {
                                Text(inspection.kdfName)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }

                        if let fp = inspection.fingerprintSHA256 {
                            Text(fp)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }

                        if inspection.isEncrypted {
                            SecureField("Enter key passphrase", text: $passphrase)
                                .onSubmit { performImport() }
                        }
                    }
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Import SSH Key")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        performImport()
                    } label: {
                        if isDecrypting {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Import")
                        }
                    }
                    .disabled(pemText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isDecrypting)
                }
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.data, .plainText, .item],
                allowsMultipleSelection: false
            ) { result in
                handlePickedFile(result)
            }
        }
    }

    private func handlePickedFile(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            let didAccess = url.startAccessingSecurityScopedResource()
            defer {
                if didAccess { url.stopAccessingSecurityScopedResource() }
            }
            do {
                let data = try Data(contentsOf: url)
                guard let content = String(data: data, encoding: .utf8) else {
                    errorMessage = "Selected file is not valid UTF-8 text."
                    return
                }
                selectedFileName = url.lastPathComponent
                pemText = content
                inspectCurrentText()
            } catch {
                errorMessage = "Could not read file: \(error.localizedDescription)"
            }
        case .failure(let error):
            errorMessage = error.localizedDescription
        }
    }

    private func inspectCurrentText() {
        let trimmed = pemText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            inspection = nil
            errorMessage = nil
            return
        }
        do {
            inspection = try OpenSSHKeyParser.inspect(trimmed)
            errorMessage = nil
        } catch {
            inspection = nil
            errorMessage = error.localizedDescription
        }
    }

    private func performImport() {
        let raw = pemText
        let pwd = passphrase.isEmpty ? nil : passphrase
        errorMessage = nil
        isDecrypting = true

        Task.detached(priority: .userInitiated) {
            do {
                let parsed = try OpenSSHKeyParser.parse(raw, passphrase: pwd)
                await MainActor.run {
                    isDecrypting = false
                    onImport(parsed)
                    dismiss()
                }
            } catch {
                await MainActor.run {
                    isDecrypting = false
                    errorMessage = error.localizedDescription
                }
            }
        }
    }
}
