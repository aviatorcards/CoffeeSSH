import SwiftUI

/// Shared SSH Host Key Verification sheet (used by both Terminal and SFTP connections).
/// - First-time connection (TOFU): Displays host, algorithm, and SHA-256 fingerprint for user approval.
/// - Host key mismatch (potential MITM): Blocks one-tap override, highlights both fingerprints, and requires
///   explicitly typing the exact host identifier before unlocking "Replace Trusted Key".
struct HostKeyVerificationSheet: View {
    let prompt: PendingHostKeyPrompt

    @State private var hostConfirmationInput: String = ""
    @State private var copiedFingerprint: Bool = false

    private var canAccept: Bool {
        if !prompt.isMismatch {
            return true
        }
        return Self.matchesHostConfirmation(hostConfirmationInput, expectedHost: prompt.challenge.hostIdentifier)
    }

    nonisolated static func matchesHostConfirmation(_ input: String, expectedHost: String) -> Bool {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        return trimmed.caseInsensitiveCompare(expectedHost) == .orderedSame
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    headerView

                    if prompt.isMismatch {
                        mismatchWarningBanner
                    } else {
                        Text("This is the first time connecting to this host. Confirm that the SHA-256 fingerprint matches your server before trusting it.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }

                    fingerprintSection

                    if prompt.isMismatch {
                        mismatchConfirmationSection
                    }

                    actionButtons
                        .padding(.top, 4)
                }
                .padding()
            }
            .navigationTitle("SSH Security")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
        }
        .presentationDetents(prompt.isMismatch ? [.large] : [.medium, .large])
    }

    // MARK: - Subviews

    private var headerView: some View {
        HStack(spacing: 12) {
            Image(systemName: prompt.isMismatch ? "exclamationmark.shield.fill" : "checkmark.shield")
                .font(.system(size: 36))
                .foregroundStyle(prompt.isMismatch ? .red : .teal)

            VStack(alignment: .leading, spacing: 4) {
                Text(prompt.isMismatch ? "Host Key Changed!" : "Verify Server Host Key")
                    .font(.headline)
                    .foregroundStyle(prompt.isMismatch ? .red : .primary)
                Text(prompt.challenge.hostIdentifier)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var mismatchWarningBanner: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("POSSIBLE MAN-IN-THE-MIDDLE ATTACK", systemImage: "exclamationmark.triangle.fill")
                .font(.caption.weight(.bold))
                .foregroundStyle(.red)
            Text("This server presented a different SSH host key than the one pinned in your Keychain. Reject this connection unless you intentionally reinstalled the OS or rotated the server's host keys.")
                .font(.callout)
                .foregroundStyle(.primary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.14))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.red.opacity(0.45), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private var fingerprintSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            LabeledContent("Algorithm", value: prompt.challenge.algorithm)
                .font(.subheadline)

            if let expected = prompt.mismatchExpectedFingerprint {
                Text("Previously Trusted Fingerprint (Keychain)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(expected)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            HStack {
                Text(prompt.isMismatch ? "New Server Fingerprint (Untrusted)" : "SHA-256 Fingerprint")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(prompt.isMismatch ? .red : .secondary)
                Spacer()
                Button {
                    ClipboardHelper.copy(prompt.challenge.fingerprintSHA256)
                    copiedFingerprint = true
                } label: {
                    Label(copiedFingerprint ? "Copied" : "Copy", systemImage: copiedFingerprint ? "checkmark" : "doc.on.doc")
                        .font(.caption2.weight(.semibold))
                }
                .buttonStyle(.borderless)
            }

            Text(prompt.challenge.fingerprintSHA256)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(prompt.isMismatch ? Color.red.opacity(0.10) : Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private var mismatchConfirmationSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("To replace the trusted host key, type \(prompt.challenge.hostIdentifier) below:")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            TextField(prompt.challenge.hostIdentifier, text: $hostConfirmationInput)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .textFieldStyle(.roundedBorder)
        }
        .padding(.top, 4)
    }

    @ViewBuilder
    private var actionButtons: some View {
        if prompt.isMismatch {
            VStack(spacing: 10) {
                Button {
                    prompt.resolve(false)
                } label: {
                    Label("Reject & Disconnect", systemImage: "xmark.shield.fill")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                }
                .buttonStyle(.borderedProminent)

                Button(role: .destructive) {
                    prompt.resolve(true)
                } label: {
                    Text("Replace Trusted Key & Connect")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                }
                .buttonStyle(.bordered)
                .disabled(!canAccept)
            }
        } else {
            HStack(spacing: 12) {
                Button("Reject", role: .cancel) {
                    prompt.resolve(false)
                }
                .frame(maxWidth: .infinity)
                .buttonStyle(.bordered)

                Button("Trust & Connect") {
                    prompt.resolve(true)
                }
                .frame(maxWidth: .infinity)
                .buttonStyle(.borderedProminent)
            }
        }
    }
}
