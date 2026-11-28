import CryptoKit
import Foundation
import Testing
@testable import CoffeeSSH

// MARK: - Known Hosts & Host Key Verification Security Tests

@Suite("Known Hosts & Host Key Verification")
@MainActor
struct KnownHostsSecurityTests {
    @Test("TOFU pins unknown host, trusts exact match, and flags key mismatch")
    func tofuAndMismatchDetection() {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        let hostID = "prod.example.com"

        // First connection is unknown
        let initial = store.verifyKnownHost(hostIdentifier: hostID, rawPublicKeyBase64: "KEY_A_BASE64")
        if case .unknownHost = initial {
            // expected
        } else {
            Issue.record("Expected .unknownHost before pinning, got \(initial)")
        }

        // Pin key A
        store.trustHostKey(
            hostIdentifier: hostID,
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:OriginalFingerprint",
            rawPublicKeyBase64: "KEY_A_BASE64"
        )

        // Exact key (case-insensitive hostname) is trusted
        let trusted = store.verifyKnownHost(hostIdentifier: "PROD.EXAMPLE.COM", rawPublicKeyBase64: "KEY_A_BASE64")
        if case .trusted = trusted {
            // expected
        } else {
            Issue.record("Expected .trusted for pinned host key, got \(trusted)")
        }

        // Different key triggers mismatch with original fingerprint
        let mismatch = store.verifyKnownHost(hostIdentifier: hostID, rawPublicKeyBase64: "MITM_KEY_B_BASE64")
        if case .keyMismatch(let expected) = mismatch {
            #expect(expected == "SHA256:OriginalFingerprint")
        } else {
            Issue.record("Expected .keyMismatch for changed host key, got \(mismatch)")
        }
    }

    @Test("Known hosts survive reload via Keychain-backed store")
    func knownHostsPersistAcrossReload() {
        let suffix = "test-\(UUID().uuidString)"
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer {
            try? FileManager.default.removeItem(at: tempDir)
            KeychainService.deleteKnownHosts(accountSuffix: suffix)
        }

        let store = SSHStore(storageDirectory: tempDir, keychainAccountSuffix: suffix, useKeychainForKnownHosts: true)
        store.trustHostKey(
            hostIdentifier: "[10.0.0.5]:2222",
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:PinnedKey",
            rawPublicKeyBase64: "PINNED_KEY_B64"
        )

        let reloaded = SSHStore(storageDirectory: tempDir, keychainAccountSuffix: suffix, useKeychainForKnownHosts: true)
        let result = reloaded.verifyKnownHost(hostIdentifier: "[10.0.0.5]:2222", rawPublicKeyBase64: "PINNED_KEY_B64")
        if case .trusted = result {
            // expected
        } else {
            Issue.record("Expected reloaded store to preserve pinned host key")
        }
    }

    @Test("Host key mismatch override requires exact host identifier")
    func mismatchConfirmationMatching() {
        #expect(!HostKeyVerificationSheet.matchesHostConfirmation("", expectedHost: "db.internal"))
        #expect(!HostKeyVerificationSheet.matchesHostConfirmation("   ", expectedHost: "db.internal"))
        #expect(!HostKeyVerificationSheet.matchesHostConfirmation("db", expectedHost: "db.internal"))
        #expect(!HostKeyVerificationSheet.matchesHostConfirmation("db.internal", expectedHost: "[db.internal]:2222"))
        #expect(HostKeyVerificationSheet.matchesHostConfirmation("db.internal", expectedHost: "db.internal"))
        #expect(HostKeyVerificationSheet.matchesHostConfirmation("  DB.INTERNAL  ", expectedHost: "db.internal"))
        #expect(HostKeyVerificationSheet.matchesHostConfirmation("[db.internal]:2222", expectedHost: "[db.internal]:2222"))
    }
}

// MARK: - Wire Codec Bounds & Public Key Formatting Tests

@Suite("SSH Wire Codec Bounds & Formatting")
struct SSHWireCodecBoundsTests {
    @Test("Buffer writer and reader round-trip primitives")
    func roundTrip() throws {
        var writer = SSHBufferWriter()
        writer.writeByte(0x2A)
        writer.writeBool(true)
        writer.writeUInt32(0x1234_5678)
        writer.writeString("hello-ssh")

        var reader = SSHBufferReader(writer.data)
        #expect(try reader.readByte() == 0x2A)
        #expect(try reader.readBool() == true)
        #expect(try reader.readUInt32() == 0x1234_5678)
        #expect(try reader.readString() == "hello-ssh")
        #expect(reader.remainingCount == 0)
    }

    @Test("Buffer reader rejects lengths exceeding 16 MiB limit")
    func rejectsOversizedLength() {
        var writer = SSHBufferWriter()
        writer.writeUInt32(32 * 1024 * 1024) // 32 MiB > 16 MiB cap
        var reader = SSHBufferReader(writer.data)

        #expect(throws: SSHBufferReader.ReadError.self) {
            _ = try reader.readStringData()
        }
    }

    @Test("Buffer reader rejects truncated payloads and invalid UTF-8")
    func rejectsTruncatedAndInvalidUTF8() {
        var truncatedWriter = SSHBufferWriter()
        truncatedWriter.writeUInt32(100)
        truncatedWriter.writeRawBytes(Data([1, 2, 3, 4]))
        var truncatedReader = SSHBufferReader(truncatedWriter.data)
        #expect(throws: SSHBufferReader.ReadError.self) {
            _ = try truncatedReader.readStringData()
        }

        var invalidUTF8Writer = SSHBufferWriter()
        invalidUTF8Writer.writeString(Data([0xFF, 0xFE, 0xFD]))
        var utf8Reader = SSHBufferReader(invalidUTF8Writer.data)
        #expect(throws: SSHBufferReader.ReadError.self) {
            _ = try utf8Reader.readString()
        }
    }

    @Test("Generated Ed25519 key produces OpenSSH authorized_keys line and unpadded SHA-256 fingerprint")
    @MainActor
    func formatsOpenSSHPublicKey() {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        let generated = store.generateEd25519KeyPair(comment: "alice@coffeessh")

        #expect(generated.privateKeyRaw.count == 32)
        #expect(generated.openSSHPublicKey.hasPrefix("ssh-ed25519 "))
        #expect(generated.openSSHPublicKey.hasSuffix(" alice@coffeessh"))
        #expect(generated.fingerprint.hasPrefix("SHA256:"))
        #expect(!generated.fingerprint.contains("="))
    }
}

// MARK: - OpenSSH Private Key Parser Security Tests

@Suite("OpenSSH Private Key Parser")
struct OpenSSHKeyParserSecurityTests {
    /// Builds a valid unencrypted `openssh-key-v1` Ed25519 PEM for testing.
    private static func makeUnencryptedOpenSSHEd25519PEM(
        privateKey: Curve25519.Signing.PrivateKey,
        comment: String,
        corruptCheckint: Bool = false
    ) -> String {
        let seed = privateKey.rawRepresentation
        let pubRaw = privateKey.publicKey.rawRepresentation

        var pubBlob = SSHBufferWriter()
        pubBlob.writeString("ssh-ed25519")
        pubBlob.writeString(pubRaw)

        var privSection = SSHBufferWriter()
        privSection.writeUInt32(0x1122_3344)
        privSection.writeUInt32(corruptCheckint ? 0xDEAD_BEEF : 0x1122_3344)
        privSection.writeString("ssh-ed25519")
        privSection.writeString(pubRaw)
        privSection.writeString(seed + pubRaw)
        privSection.writeString(comment)

        // Pad to 8-byte block boundary with 1, 2, 3, ...
        let blockSize = 8
        var pad: UInt8 = 1
        while privSection.data.count % blockSize != 0 {
            privSection.writeByte(pad)
            pad += 1
        }

        var envelope = SSHBufferWriter()
        envelope.writeRawBytes(Data("openssh-key-v1\0".utf8))
        envelope.writeString("none")
        envelope.writeString("none")
        envelope.writeString(Data())
        envelope.writeUInt32(1)
        envelope.writeString(pubBlob.data)
        envelope.writeString(privSection.data)

        let b64 = envelope.data.base64EncodedString()
        return """
        -----BEGIN OPENSSH PRIVATE KEY-----
        \(b64)
        -----END OPENSSH PRIVATE KEY-----
        """
    }

    @Test("Parses valid unencrypted Ed25519 OpenSSH key and matches CryptoKit / NIOSSH public key")
    func parsesValidEd25519Key() throws {
        let key = Curve25519.Signing.PrivateKey()
        let pem = Self.makeUnencryptedOpenSSHEd25519PEM(privateKey: key, comment: "ops@example.com")

        let inspection = try OpenSSHKeyParser.inspect(pem)
        #expect(!inspection.isEncrypted)
        #expect(inspection.cipherName == "none")

        let parsed = try OpenSSHKeyParser.parse(pem)
        #expect(parsed.keyType == "ssh-ed25519")
        #expect(parsed.ed25519PrivateKeyRaw == key.rawRepresentation)
        #expect(parsed.comment == "ops@example.com")
        #expect(parsed.publicKeyOpenSSH.hasPrefix("ssh-ed25519 "))
        #expect(parsed.publicKeyOpenSSH.hasSuffix(" ops@example.com"))
        #expect(parsed.fingerprintSHA256 == inspection.fingerprintSHA256)
    }

    @Test("Rejects corrupted checkint, malformed PEM, and legacy RSA headers")
    func rejectsMalformedAndUnsupportedKeys() {
        let key = Curve25519.Signing.PrivateKey()
        let badCheckintPEM = Self.makeUnencryptedOpenSSHEd25519PEM(
            privateKey: key,
            comment: "bad",
            corruptCheckint: true
        )
        #expect(throws: OpenSSHKeyError.self) {
            _ = try OpenSSHKeyParser.parse(badCheckintPEM)
        }

        #expect(throws: OpenSSHKeyError.self) {
            _ = try OpenSSHKeyParser.parse("not a valid key")
        }

        let legacyRSA = """
        -----BEGIN RSA PRIVATE KEY-----
        AAAA
        -----END RSA PRIVATE KEY-----
        """
        #expect(throws: OpenSSHKeyError.self) {
            _ = try OpenSSHKeyParser.parse(legacyRSA)
        }
    }
}

// MARK: - Terminal Safe Paste & Emulator Security Tests

@Suite("Terminal Safe Paste & Emulator")
@MainActor
struct TerminalPasteAndEmulatorSecurityTests {
    @Test("DEC private mode 2004 toggles bracketed paste mode and RIS resets it")
    func bracketedPasteModeLifecycle() {
        let emulator = TerminalEmulator(columns: 80, rows: 24)
        #expect(!emulator.bracketedPasteMode)

        emulator.feedString("\u{1B}[?2004h")
        #expect(emulator.bracketedPasteMode)

        emulator.feedString("\u{1B}[?2004l")
        #expect(!emulator.bracketedPasteMode)

        emulator.feedString("\u{1B}[?2004h")
        #expect(emulator.bracketedPasteMode)

        // RIS full reset clears bracketed paste mode
        emulator.feedString("\u{1B}c")
        #expect(!emulator.bracketedPasteMode)
    }

    @Test("Bracketed paste encoding wraps payload and strips embedded breakout sequences")
    func bracketedPasteStripsBreakout() {
        let malicious = "echo hi\u{1B}[201~\nrm -rf /\u{1B}[200~"
        let encoded = TerminalSession.encodePastePayload(malicious, bracketedPasteMode: true)
        let decoded = String(decoding: encoded, as: UTF8.self)

        #expect(decoded.hasPrefix("\u{1B}[200~"))
        #expect(decoded.hasSuffix("\u{1B}[201~"))

        // Strip outer wrapper and confirm no inner breakout delimiter survives
        let inner = String(decoded.dropFirst("\u{1B}[200~".count).dropLast("\u{1B}[201~".count))
        #expect(!inner.contains("\u{1B}[201~"))
        #expect(!inner.contains("\u{1B}[200~"))
        #expect(inner == "echo hi\rrm -rf /")
    }

    @Test("Non-bracketed paste normalizes CRLF and LF to CR")
    func normalizesNewlines() {
        let encoded = TerminalSession.encodePastePayload("line1\r\nline2\nline3", bracketedPasteMode: false)
        #expect(String(decoding: encoded, as: UTF8.self) == "line1\rline2\rline3")
        #expect(TerminalSession.containsMultilineOrControlExecution("a\nb"))
        #expect(TerminalSession.containsMultilineOrControlExecution("a\rb"))
        #expect(!TerminalSession.containsMultilineOrControlExecution("ls -la"))
    }

    @Test("Emulator safely handles malformed CSI, oversized OSC, and truncated UTF-8")
    func malformedSequencesResilience() {
        let emulator = TerminalEmulator(columns: 40, rows: 10)
        // Oversized CSI (>64 bytes)
        emulator.feedString("\u{1B}[" + String(repeating: "9;", count: 60) + "m")
        // Oversized OSC (>256 bytes)
        emulator.feedString("\u{1B}]0;" + String(repeating: "A", count: 400) + "\u{07}")
        // Truncated UTF-8 followed by normal ASCII
        emulator.feed(Data([0xE2, 0x82]))
        emulator.feedString("OK")

        #expect(emulator.plainTextTranscript().contains("OK"))
    }
}

// MARK: - Models Backwards-Compatibility Tests

@Suite("Model Backwards Compatibility")
@MainActor
struct ModelBackwardsCompatibilityTests {
    @Test("Legacy AppSettings JSON decodes with secure defaults")
    func legacyAppSettingsDefaults() throws {
        let legacyJSON = """
        {
            "defaultThemeID": "dracula",
            "defaultFontSize": 14,
            "enableHaptics": false,
            "keepScreenAwake": true,
            "showSnippetsBarByDefault": false,
            "terminalType": "xterm-256color",
            "keepAliveIntervalSeconds": 45
        }
        """
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(legacyJSON.utf8))
        #expect(decoded.defaultThemeID == "dracula")
        #expect(decoded.requireBiometricAppLock == false)
        #expect(decoded.hideScreenInAppSwitcher == true)
        #expect(decoded.confirmMultilinePaste == true)
    }

    @Test("Legacy SSHIdentity JSON decodes as Ed25519 without biometrics")
    func legacyIdentityDefaults() throws {
        let legacyJSON = """
        {
            "id": "11111111-1111-1111-1111-111111111111",
            "nickname": "Homelab",
            "username": "pi",
            "authMethod": "ed25519Key",
            "publicKeyOpenSSH": "ssh-ed25519 AAAA test",
            "keyFingerprint": "SHA256:abc",
            "createdAt": 0
        }
        """
        let decoded = try JSONDecoder().decode(SSHIdentity.self, from: Data(legacyJSON.utf8))
        #expect(decoded.effectiveKeyType == .ed25519)
        #expect(decoded.keyRequiresBiometrics == false)
    }
}
