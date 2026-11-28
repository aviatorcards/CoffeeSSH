import SwiftUI

struct IdentityEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var store: SSHStore

    private let existingIdentity: SSHIdentity?
    private let identityID: UUID

    @State private var nickname: String
    @State private var username: String
    @State private var authMethod: SSHAuthMethod
    @State private var password: String
    @State private var publicKeyOpenSSH: String?
    @State private var keyFingerprint: String?
    @State private var pendingNewPrivateKeyRaw: Data?
    @State private var copiedPublicKey = false
    @State private var showImportKeySheet = false
    @State private var errorMessage: String?

    init(store: SSHStore, identity: SSHIdentity? = nil) {
        self.store = store
        self.existingIdentity = identity
        let id = identity?.id ?? UUID()
        self.identityID = id
        _nickname = State(initialValue: identity?.nickname ?? "")
        _username = State(initialValue: identity?.username ?? "")
        _authMethod = State(initialValue: identity?.authMethod ?? .ed25519Key)
        _password = State(initialValue: identity.flatMap { KeychainService.loadPassword(for: $0.id) } ?? "")
        _publicKeyOpenSSH = State(initialValue: identity?.publicKeyOpenSSH)
        _keyFingerprint = State(initialValue: identity?.keyFingerprint)
    }

    private var canSave: Bool {
        !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Identity") {
                    TextField("Nickname (e.g. Homelab Admin)", text: $nickname)
                    TextField("SSH Username (e.g. ubuntu, pi, root)", text: $username)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    Picker("Auth Method", selection: $authMethod) {
                        ForEach(SSHAuthMethod.allCases) { method in
                            Label(method.displayName, systemImage: method.iconName)
                                .tag(method)
                        }
                    }
                }

                if authMethod == .ed25519Key || authMethod == .passwordAndKey {
                    Section {
                        if let pubKey = publicKeyOpenSSH, let fp = keyFingerprint {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Label("Ed25519 Key Ready", systemImage: "checkmark.seal.fill")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(.green)
                                    Spacer()
                                    Button {
                                        ClipboardHelper.copy(pubKey)
                                        copiedPublicKey = true
                                    } label: {
                                        Label(copiedPublicKey ? "Copied" : "Copy Public Key", systemImage: copiedPublicKey ? "checkmark" : "doc.on.doc")
                                            .font(.caption.weight(.semibold))
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }

                                Text(fp)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)

                                Text(pubKey)
                                    .font(.system(size: 11, design: .monospaced))
                                    .lineLimit(3)
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color.secondary.opacity(0.1))
                                    .clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                            .padding(.vertical, 4)

                            Button {
                                showImportKeySheet = true
                            } label: {
                                Label("Import Different Key (Files / Paste)", systemImage: "square.and.arrow.down")
                            }

                            Button("Regenerate Ed25519 Keypair", role: .destructive) {
                                generateKey()
                            }
                        } else {
                            Button {
                                showImportKeySheet = true
                            } label: {
                                Label("Import Existing Key (Files / Paste)", systemImage: "square.and.arrow.down")
                            }

                            Button {
                                generateKey()
                            } label: {
                                Label("Generate New Ed25519 Keypair", systemImage: "key.radiowaves.forward")
                            }
                        }
                    } header: {
                        Text("SSH Keypair (Keychain)")
                    } footer: {
                        Text("Import an existing OpenSSH Ed25519 key (unencrypted or passphrase-protected) or generate a new one with CryptoKit. Private keys are stored exclusively in your device Keychain.")
                    }
                }

                if authMethod == .password || authMethod == .passwordAndKey {
                    Section {
                        SecureField("Password (optional)", text: $password)
                    } header: {
                        Text("Password (Keychain)")
                    } footer: {
                        Text("Leave blank if you prefer to enter the password interactively on each login.")
                    }
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(.red)
                            .font(.caption)
                    }
                }
            }
            .navigationTitle(existingIdentity == nil ? "New Identity" : "Edit Identity")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        saveIdentity()
                    }
                    .disabled(!canSave)
                }
            }
            .sheet(isPresented: $showImportKeySheet) {
                ImportSSHKeySheet { parsed in
                    pendingNewPrivateKeyRaw = parsed.ed25519PrivateKeyRaw
                    publicKeyOpenSSH = parsed.publicKeyOpenSSH
                    keyFingerprint = parsed.fingerprintSHA256
                    copiedPublicKey = false
                    if nickname.trimmingCharacters(in: .whitespaces).isEmpty && !parsed.comment.isEmpty {
                        nickname = parsed.comment
                    }
                    if username.trimmingCharacters(in: .whitespaces).isEmpty,
                       let atIdx = parsed.comment.firstIndex(of: "@") {
                        let guessedUser = String(parsed.comment[..<atIdx]).trimmingCharacters(in: .whitespaces)
                        if !guessedUser.isEmpty {
                            username = guessedUser
                        }
                    }
                }
            }
        }
    }

    private func generateKey() {
        let userLabel = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let comment = userLabel.isEmpty ? "juiceterm-ios" : "\(userLabel)@juiceterm-ios"
        let generated = store.generateEd25519KeyPair(comment: comment)
        pendingNewPrivateKeyRaw = generated.privateKeyRaw
        publicKeyOpenSSH = generated.openSSHPublicKey
        keyFingerprint = generated.fingerprint
        copiedPublicKey = false
    }

    private func saveIdentity() {
        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanNick = nickname.trimmingCharacters(in: .whitespacesAndNewlines)

        let identity = SSHIdentity(
            id: identityID,
            nickname: cleanNick.isEmpty ? cleanUser : cleanNick,
            username: cleanUser,
            authMethod: authMethod,
            publicKeyOpenSSH: publicKeyOpenSSH,
            keyFingerprint: keyFingerprint,
            createdAt: existingIdentity?.createdAt ?? Date()
        )

        do {
            try store.upsertIdentity(
                identity,
                password: password,
                privateKeyData: pendingNewPrivateKeyRaw
            )
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
