import CryptoKit
import Foundation
import SwiftUI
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

    @Test("Rejecting a host-key mismatch keeps the pinned key")
    func rejectingMismatchKeepsPin() async {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        let hostID = "db.internal"
        store.trustHostKey(
            hostIdentifier: hostID,
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:OriginalFingerprint",
            rawPublicKeyBase64: "KEY_A_BASE64"
        )

        let challenge = SSHHostKeyChallenge(
            hostIdentifier: hostID,
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:Attacker",
            rawPublicKeyBase64: "EVIL_KEY"
        )
        let verdict = await store.evaluateHostKey(challenge) { _, expected in
            #expect(expected == "SHA256:OriginalFingerprint")
            return false
        }
        #expect(verdict == .reject)

        let stillPinned = store.verifyKnownHost(hostIdentifier: hostID, rawPublicKeyBase64: "KEY_A_BASE64")
        if case .trusted = stillPinned {
            // expected
        } else {
            Issue.record("Rejecting a mismatch must leave the original pin in place, got \(stillPinned)")
        }
        let attacker = store.verifyKnownHost(hostIdentifier: hostID, rawPublicKeyBase64: "EVIL_KEY")
        if case .keyMismatch(let expected) = attacker {
            #expect(expected == "SHA256:OriginalFingerprint")
        } else {
            Issue.record("Attacker key must still be a mismatch, got \(attacker)")
        }
    }

    @Test("Legacy store.json known hosts migrate once and are then ignored")
    func migratesLegacyKnownHostsOnce() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let legacy = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        legacy.trustHostKey(
            hostIdentifier: "legacy.example",
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:Legacy",
            rawPublicKeyBase64: "LEGACY_KEY"
        )

        final class SaveBox: @unchecked Sendable {
            var entries: [KnownHostEntry] = []
            var saveCount = 0
        }
        let saved = SaveBox()
        let migrated = SSHStore(
            storageDirectory: tempDir,
            useKeychainForKnownHosts: true,
            knownHostsLoad: { _ in .notFound },
            knownHostsSave: { entries, _ in
                saved.entries = entries
                saved.saveCount += 1
            }
        )
        #expect(saved.saveCount == 1)
        #expect(saved.entries.contains { $0.rawPublicKeyBase64 == "LEGACY_KEY" })
        #expect(migrated.settings.didMigrateKnownHostsToKeychain)
        let trusted = migrated.verifyKnownHost(hostIdentifier: "legacy.example", rawPublicKeyBase64: "LEGACY_KEY")
        if case .trusted = trusted {
            // expected
        } else {
            Issue.record("Migrated store should trust the legacy pin, got \(trusted)")
        }

        let fileURL = tempDir.appendingPathComponent("store.json")
        let raw = try JSONSerialization.jsonObject(with: Data(contentsOf: fileURL))
        guard var object = raw as? [String: Any] else {
            Issue.record("store.json was not an object")
            return
        }
        let onDiskHosts = object["knownHosts"] as? [Any]
        #expect(onDiskHosts?.isEmpty == true)
        object["knownHosts"] = [[
            "id": UUID().uuidString,
            "hostIdentifier": "ghost.example",
            "algorithm": "ssh-ed25519",
            "fingerprintSHA256": "SHA256:Ghost",
            "rawPublicKeyBase64": "GHOST_KEY",
            "addedAt": 0
        ]]
        try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted]).write(to: fileURL)

        let pins = saved.entries
        var laterSaveCount = 0
        let reloaded = SSHStore(
            storageDirectory: tempDir,
            useKeychainForKnownHosts: true,
            knownHostsLoad: { _ in .loaded(pins) },
            knownHostsSave: { _, _ in laterSaveCount += 1 }
        )
        #expect(laterSaveCount == 0)
        let ghost = reloaded.verifyKnownHost(hostIdentifier: "ghost.example", rawPublicKeyBase64: "GHOST_KEY")
        if case .unknownHost = ghost {
            // expected: the file is ignored after the migration flag is set
        } else {
            Issue.record("A host added to store.json after migration must not be trusted, got \(ghost)")
        }
        let stillLegacy = reloaded.verifyKnownHost(hostIdentifier: "legacy.example", rawPublicKeyBase64: "LEGACY_KEY")
        if case .trusted = stillLegacy {
            // expected
        } else {
            Issue.record("Keychain pin must survive a later launch, got \(stillLegacy)")
        }
    }

    @Test("A Keychain read error fails closed and does not overwrite pins")
    func keychainReadErrorDoesNotClobberPins() async {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let legacy = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        legacy.trustHostKey(
            hostIdentifier: "pinned.example",
            algorithm: "ecdsa-sha2-nistp256",
            fingerprintSHA256: "SHA256:Pinned",
            rawPublicKeyBase64: "PINNED_KEY"
        )

        var saveCount = 0
        let blocked = SSHStore(
            storageDirectory: tempDir,
            useKeychainForKnownHosts: true,
            knownHostsLoad: { _ in .failed("errSecInteractionNotAllowed") },
            knownHostsSave: { _, _ in saveCount += 1 }
        )
        #expect(saveCount == 0)
        #expect(blocked.knownHostsUnavailableReason == "errSecInteractionNotAllowed")

        let result = blocked.verifyKnownHost(hostIdentifier: "pinned.example", rawPublicKeyBase64: "PINNED_KEY")
        if case .unavailable(let reason) = result {
            #expect(reason == "errSecInteractionNotAllowed")
        } else {
            Issue.record("A Keychain failure must not look like a first connection, got \(result)")
        }

        let fresh = SSHHostKeyChallenge(
            hostIdentifier: "new.example",
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:New",
            rawPublicKeyBase64: "NEW_KEY"
        )
        let verdict = await blocked.evaluateHostKey(fresh) { _, _ in
            Issue.record("Must not offer a TOFU prompt when known hosts failed to load")
            return true
        }
        #expect(verdict == .unavailable("errSecInteractionNotAllowed"))

        blocked.trustHostKey(
            hostIdentifier: "pinned.example",
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:Replaced",
            rawPublicKeyBase64: "REPLACED_KEY"
        )
        #expect(saveCount == 0)

        let witness = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        let preserved = witness.verifyKnownHost(hostIdentifier: "pinned.example", rawPublicKeyBase64: "PINNED_KEY")
        if case .trusted = preserved {
            // expected
        } else {
            Issue.record("store.json pin must survive a failed Keychain read, got \(preserved)")
        }
    }

    @Test("Legacy merge does not replace a Keychain pin for the same host")
    func mergeKeepsKeychainPin() {
        let pinned = KnownHostEntry(
            hostIdentifier: "shared.example",
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:Keychain",
            rawPublicKeyBase64: "KEYCHAIN_KEY"
        )
        let stale = KnownHostEntry(
            hostIdentifier: "SHARED.example",
            algorithm: "ecdsa-sha2-nistp256",
            fingerprintSHA256: "SHA256:File",
            rawPublicKeyBase64: "FILE_KEY"
        )
        let extra = KnownHostEntry(
            hostIdentifier: "only-in-file.example",
            algorithm: "ssh-ed25519",
            fingerprintSHA256: "SHA256:Extra",
            rawPublicKeyBase64: "EXTRA_KEY"
        )
        let merged = SSHStore.mergeLegacyKnownHosts(keychainPins: [pinned], legacyFile: [stale, extra])
        #expect(merged.count == 2)
        #expect(merged[0].rawPublicKeyBase64 == "KEYCHAIN_KEY")
        #expect(merged.contains { $0.rawPublicKeyBase64 == "EXTRA_KEY" })
        #expect(!merged.contains { $0.rawPublicKeyBase64 == "FILE_KEY" })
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

    @Test("Bracketed paste encoding wraps payload and drops ESC bytes")
    func bracketedPasteStripsBreakout() {
        let malicious = "echo hi\u{1B}[201~\nrm -rf /\u{1B}[200~"
        let encoded = TerminalSession.encodePastePayload(malicious, bracketedPasteMode: true)
        let decoded = String(decoding: encoded, as: UTF8.self)

        #expect(decoded.hasPrefix("\u{1B}[200~"))
        #expect(decoded.hasSuffix("\u{1B}[201~"))

        let inner = pasteBody(decoded)
        #expect(!inner.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x9B })
        #expect(!inner.contains("\u{1B}[201~"))
        #expect(!inner.contains("\u{1B}[200~"))
        #expect(inner == "echo hi[201~\rrm -rf /[200~")
    }

    @Test("Nested bracketed-paste delimiters cannot reassemble an end sequence")
    func nestedBracketedPasteCannotBreakOut() {
        // ESC [ 2 + ESC [ 200 ~ + 01 ~ becomes ESC [ 201 ~ if the literal
        // delimiter is stripped only once. Dropping every ESC byte prevents that.
        let nested = "\u{1B}[2\u{1B}[200~01~\nrm -rf ~\n"
        let encoded = TerminalSession.encodePastePayload(nested, bracketedPasteMode: true)
        let decoded = String(decoding: encoded, as: UTF8.self)

        #expect(decoded.hasPrefix("\u{1B}[200~"))
        #expect(decoded.hasSuffix("\u{1B}[201~"))

        let inner = pasteBody(decoded)
        #expect(!inner.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x9B })
        #expect(!inner.utf8.contains { $0 == 0x1B })
        #expect(!inner.contains("\u{1B}[201~"))
        #expect(inner.contains("rm -rf ~"))
        #expect(inner == "[2[200~01~\rrm -rf ~\r")

        let c1 = TerminalSession.encodePastePayload("ok\u{9B}201~\n", bracketedPasteMode: true)
        let c1Inner = pasteBody(String(decoding: c1, as: UTF8.self))
        #expect(!c1Inner.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x9B })
        #expect(c1Inner == "ok201~\r")
    }

    private func pasteBody(_ wrapped: String) -> String {
        let prefix = "\u{1B}[200~"
        let suffix = "\u{1B}[201~"
        #expect(wrapped.hasPrefix(prefix))
        #expect(wrapped.hasSuffix(suffix))
        return String(wrapped.dropFirst(prefix.count).dropLast(suffix.count))
    }

    @Test("Non-bracketed paste normalizes CRLF and LF to CR")
    func normalizesNewlines() {
        let encoded = TerminalSession.encodePastePayload("line1\r\nline2\nline3", bracketedPasteMode: false)
        #expect(String(decoding: encoded, as: UTF8.self) == "line1\rline2\rline3")
        #expect(TerminalSession.containsMultilineOrControlExecution("a\nb"))
        #expect(TerminalSession.containsMultilineOrControlExecution("a\rb"))
        #expect(TerminalSession.containsMultilineOrControlExecution("exit\u{03}"))
        #expect(TerminalSession.containsMultilineOrControlExecution("\u{04}"))
        #expect(TerminalSession.containsMultilineOrControlExecution("echo \u{1B}[31m"))
        #expect(TerminalSession.containsMultilineOrControlExecution("x\u{9B}201~"))
        #expect(!TerminalSession.containsMultilineOrControlExecution("ls -la"))
        #expect(!TerminalSession.containsMultilineOrControlExecution("make\tinstall"))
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

// MARK: - Terminal Selection

@Suite("Terminal Text Selection")
@MainActor
struct TerminalTextSelectionTests {
    private func cell(
        _ character: Character,
        continuation: Bool = false,
        placeholder: Bool = false
    ) -> TerminalCell {
        TerminalCell(
            character: character,
            isWideContinuation: continuation,
            isPlaceholder: placeholder
        )
    }

    private func padded(_ cells: [TerminalCell], columns: Int = 20) -> [TerminalCell] {
        var row = cells
        while row.count < columns {
            row.append(cell(" ", placeholder: true))
        }
        return row
    }

    private func select(_ lines: [TerminalSelectableLine], from start: TerminalPoint, to end: TerminalPoint) -> String {
        TerminalSelectionText.string(
            lines: lines,
            selection: TerminalTextSelection(anchor: start, head: end)
        )
    }

    @Test("Wide characters are copied once, including a range that starts on the continuation cell")
    func wideCharacters() {
        #expect(TerminalDisplayWidth.columns(for: "A") == 1)
        #expect(TerminalDisplayWidth.columns(for: "你") == 2)
        #expect(TerminalDisplayWidth.columns(for: "😀") == 2)

        // A 你· B 😀· C
        let row = padded([
            cell("A"),
            cell("你"),
            cell(" ", continuation: true),
            cell("B"),
            cell("😀"),
            cell(" ", continuation: true),
            cell("C"),
        ])
        let lines = [TerminalSelectableLine(cells: row)]

        #expect(select(lines, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 0, column: 6)) == "A你B😀C")
        #expect(select(lines, from: TerminalPoint(line: 0, column: 2), to: TerminalPoint(line: 0, column: 2)) == "你")
        #expect(select(lines, from: TerminalPoint(line: 0, column: 2), to: TerminalPoint(line: 0, column: 4)) == "你B😀")
        #expect(select(lines, from: TerminalPoint(line: 0, column: 5), to: TerminalPoint(line: 0, column: 6)) == "😀C")
    }

    @Test("Soft-wrapped rows join, and a hard break stays a newline")
    func wrappedLines() {
        let wrapped = TerminalSelectableLine(
            cells: padded(Array(repeating: cell("x"), count: 20)),
            softWrapped: true
        )
        let tail = TerminalSelectableLine(cells: padded(Array(repeating: cell("y"), count: 5)))
        let next = TerminalSelectableLine(cells: padded([cell("N"), cell("E"), cell("X"), cell("T")]))
        let lines = [wrapped, tail, next]

        #expect(
            select(lines, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 1, column: 4))
                == String(repeating: "x", count: 20) + String(repeating: "y", count: 5)
        )
        #expect(
            select(lines, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 2, column: 3))
                == String(repeating: "x", count: 20) + String(repeating: "y", count: 5) + "\nNEXT"
        )

        let hard = [
            TerminalSelectableLine(cells: padded([cell("h"), cell("e"), cell("l"), cell("l"), cell("o")])),
            TerminalSelectableLine(cells: padded([cell("w"), cell("o"), cell("r"), cell("l"), cell("d")])),
        ]
        #expect(select(hard, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 1, column: 4)) == "hello\nworld")
    }

    @Test("Trailing whitespace is trimmed per logical line, and spaces before a wrap are kept")
    func trailingWhitespace() {
        let spaced = padded([
            cell("h"), cell("i"), cell(" "), cell(" "), cell(" "),
            cell("t"), cell("h"), cell("e"), cell("r"), cell("e"),
            cell(" "), cell(" "), cell(" "),
        ])
        let lines = [TerminalSelectableLine(cells: spaced)]
        #expect(select(lines, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 0, column: 19)) == "hi   there")
        #expect(select(lines, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 0, column: 4)) == "hi")
        #expect(select(lines, from: TerminalPoint(line: 0, column: 1), to: TerminalPoint(line: 0, column: 5)) == "i   t")

        let prefix = "hello" + String(repeating: " ", count: 15)
        var wrappedCells: [TerminalCell] = []
        for character in prefix {
            wrappedCells.append(cell(character))
        }
        let continued = padded([
            cell("w"), cell("o"), cell("r"), cell("l"), cell("d"),
            cell(" "), cell(" "), cell(" "),
        ])
        let wrappedLines = [
            TerminalSelectableLine(cells: wrappedCells, softWrapped: true),
            TerminalSelectableLine(cells: continued),
        ]
        #expect(
            select(wrappedLines, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 1, column: 19))
                == prefix + "world"
        )

        let indented = [
            TerminalSelectableLine(cells: padded([cell("a")])),
            TerminalSelectableLine(cells: padded([cell(" "), cell(" "), cell("n"), cell("e"), cell("x"), cell("t"), cell(" ")])),
        ]
        #expect(select(indented, from: TerminalPoint(line: 0, column: 0), to: TerminalPoint(line: 1, column: 19)) == "a\n  next")
    }

    @Test("The emulator's own grid round-trips wide glyphs, wraps, scrollback, and trailing spaces")
    func emulatorGrid() {
        let wide = TerminalEmulator(columns: 20, rows: 6)
        wide.feedString("A你B😀C")
        #expect(
            wide.selectedText(TerminalTextSelection(
                anchor: TerminalPoint(line: 0, column: 0),
                head: TerminalPoint(line: 0, column: 6)
            )) == "A你B😀C"
        )
        #expect(wide.selectedText(wide.wordSelection(at: TerminalPoint(line: 0, column: 2))) == "A你B😀C")

        let words = TerminalEmulator(columns: 20, rows: 6)
        words.feedString("ab 你 cd")
        let cjk = words.wordSelection(at: TerminalPoint(line: 0, column: 4))
        #expect(cjk.normalized.start.column == 3)
        #expect(cjk.normalized.end.column == 4)
        #expect(words.selectedText(cjk) == "你")
        #expect(words.selectedText(words.wordSelection(at: TerminalPoint(line: 0, column: 0))) == "ab")
        let wholeLine = words.wordSelection(at: TerminalPoint(line: 0, column: 2))
        #expect(words.selectedText(wholeLine) == "ab 你 cd")

        let wrapped = TerminalEmulator(columns: 20, rows: 6)
        let xs = String(repeating: "x", count: 25)
        wrapped.feedString(xs + "\r\nNEXT")
        #expect(
            wrapped.selectedText(TerminalTextSelection(
                anchor: TerminalPoint(line: 0, column: 0),
                head: TerminalPoint(line: 1, column: 4)
            )) == xs
        )
        #expect(
            wrapped.selectedText(TerminalTextSelection(
                anchor: TerminalPoint(line: 0, column: 0),
                head: TerminalPoint(line: 2, column: 3)
            )) == xs + "\nNEXT"
        )

        let spaces = TerminalEmulator(columns: 20, rows: 6)
        let prefix = "hello" + String(repeating: " ", count: 15)
        spaces.feedString(prefix + "world   ")
        #expect(
            spaces.selectedText(TerminalTextSelection(
                anchor: TerminalPoint(line: 0, column: 0),
                head: TerminalPoint(line: 1, column: 19)
            )) == prefix + "world"
        )
        spaces.feedString("\r\n  next  ")
        #expect(
            spaces.selectedText(TerminalTextSelection(
                anchor: TerminalPoint(line: 0, column: 0),
                head: TerminalPoint(line: 2, column: 19)
            )) == prefix + "world\n  next"
        )

        let scrolled = TerminalEmulator(columns: 20, rows: 5)
        for index in 0..<8 {
            scrolled.feedString("L\(index)\r\n")
        }
        #expect(scrolled.selectableLineCount == 9)
        let transcript = (0..<8).map { "L\($0)" }.joined(separator: "\n")
        #expect(
            scrolled.selectedText(TerminalTextSelection(
                anchor: TerminalPoint(line: 0, column: 0),
                head: TerminalPoint(line: 7, column: 1)
            )) == transcript
        )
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
        #expect(decoded.didMigrateKnownHostsToKeychain == false)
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

@Suite("Accessory Key Labels")
@MainActor
struct AccessoryKeyLabelTests {
    @Test("Caps use the full word, and slash, pipe, and backslash still send those characters")
    func fullWordsAndWireLabels() {
        let titles: [TerminalSpecialKey: String] = [
            .esc: "Esc",
            .slash: "/",
            .pipe: "|",
            .backslash: "\\",
            .home: "Home",
            .end: "End",
            .pgUp: "PgUp",
            .pgDn: "PgDn",
            .fn: "Fn",
            .tab: "Tab",
            .ctrl: "Ctrl",
            .alt: "Alt",
            .f1: "F1",
            .f10: "F10"
        ]
        for (key, title) in titles {
            #expect(key.accessoryTitle == title)
            #expect(key.accessorySymbolName == nil)
            #expect(!key.accessoryTitle.contains("…"))
            #expect(key.accessoryTitle.count <= 4)
        }
        #expect(TerminalSpecialKey.up.accessorySymbolName == "arrow.up")
        #expect(TerminalSpecialKey.down.accessorySymbolName == "arrow.down")
        #expect(TerminalSpecialKey.left.accessorySymbolName == "arrow.left")
        #expect(TerminalSpecialKey.right.accessorySymbolName == "arrow.right")
        #expect(TerminalSpecialKey.up.accessoryAccessibilityLabel == "Up")
        #expect(TerminalSpecialKey.pgUp.accessoryAccessibilityLabel == "Page Up")
        #expect(TerminalSpecialKey.pgDn.accessoryAccessibilityLabel == "Page Down")
        #expect(TerminalSpecialKey.ctrl.accessoryAccessibilityLabel == "Control")
        #expect(TerminalSpecialKey.alt.accessoryAccessibilityLabel == "Option")
        #expect(TerminalSpecialKey.slash.rawValue == "/")
        #expect(TerminalSpecialKey.pipe.rawValue == "|")
        #expect(TerminalSpecialKey.backslash.rawValue == "\\")
    }
}

// MARK: - App Appearance & Auto Terminal Theme Tests

@Suite("App Appearance & Terminal Theme Resolution")
@MainActor
struct AppAppearanceTests {
    @Test("AppAppearance maps to preferred and effective color schemes")
    func appearanceColorSchemes() {
        #expect(AppAppearance.system.label == "Auto")
        #expect(AppAppearance.light.label == "Light")
        #expect(AppAppearance.dark.label == "Dark")

        #expect(AppAppearance.system.preferredColorScheme == nil)
        #expect(AppAppearance.light.preferredColorScheme == .light)
        #expect(AppAppearance.dark.preferredColorScheme == .dark)

        #expect(AppAppearance.system.effectiveColorScheme(system: .light) == .light)
        #expect(AppAppearance.system.effectiveColorScheme(system: .dark) == .dark)
        #expect(AppAppearance.light.effectiveColorScheme(system: .dark) == .light)
        #expect(AppAppearance.dark.effectiveColorScheme(system: .light) == .dark)
    }

    @Test("Legacy AppSettings JSON decodes appearance defaults safely")
    func legacySettingsAppearanceDefaults() throws {
        let darkLegacyJSON = """
        {
            "defaultThemeID": "dracula"
        }
        """
        let darkDecoded = try JSONDecoder().decode(AppSettings.self, from: Data(darkLegacyJSON.utf8))
        #expect(darkDecoded.appAppearance == .system)
        #expect(darkDecoded.matchTerminalThemeToAppearance == false)
        #expect(darkDecoded.lightThemeID == TerminalTheme.solarizedLight.id)
        #expect(darkDecoded.darkThemeID == TerminalTheme.dracula.id)

        let lightLegacyJSON = """
        {
            "defaultThemeID": "solarized-light"
        }
        """
        let lightDecoded = try JSONDecoder().decode(AppSettings.self, from: Data(lightLegacyJSON.utf8))
        #expect(lightDecoded.darkThemeID == TerminalTheme.solarizedDark.id)
    }

    @Test("Resolved terminal theme respects connection override, auto-match, and fixed default")
    func resolvedThemePrecedence() {
        var settings = AppSettings()
        settings.defaultThemeID = TerminalTheme.monokai.id
        settings.lightThemeID = TerminalTheme.solarizedLight.id
        settings.darkThemeID = TerminalTheme.tokyoNight.id

        // Fixed default when auto-match is off
        settings.matchTerminalThemeToAppearance = false
        #expect(settings.resolvedTheme(for: .light).id == TerminalTheme.monokai.id)
        #expect(settings.resolvedTheme(for: .dark).id == TerminalTheme.monokai.id)

        // Switches with color scheme when auto-match is on
        settings.matchTerminalThemeToAppearance = true
        #expect(settings.resolvedTheme(for: .light).id == TerminalTheme.solarizedLight.id)
        #expect(settings.resolvedTheme(for: .dark).id == TerminalTheme.tokyoNight.id)

        // Per-connection override always wins
        #expect(
            settings.resolvedTheme(for: .light, connectionThemeID: TerminalTheme.amberCRT.id).id
                == TerminalTheme.amberCRT.id
        )
    }

    @Test("Active sessions sync automatic themes unless overridden per connection or manually")
    func sessionThemeSyncAndOverride() {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoffeeSSHTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SSHStore(storageDirectory: tempDir, useKeychainForKnownHosts: false)
        store.settings.matchTerminalThemeToAppearance = true
        store.settings.lightThemeID = TerminalTheme.solarizedLight.id
        store.settings.darkThemeID = TerminalTheme.tokyoNight.id

        let autoConn = SSHConnection(name: "Auto", host: "demo", username: "demo", isLocalDemo: true)
        let pinnedConn = SSHConnection(
            name: "Pinned",
            host: "demo",
            username: "demo",
            themeID: TerminalTheme.dracula.id,
            isLocalDemo: true
        )

        let autoSession = TerminalSession(connection: autoConn, store: store, colorScheme: .dark)
        let pinnedSession = TerminalSession(connection: pinnedConn, store: store, colorScheme: .dark)

        #expect(autoSession.theme.id == TerminalTheme.tokyoNight.id)
        #expect(pinnedSession.theme.id == TerminalTheme.dracula.id)

        // Switching appearance updates automatic session, leaves connection-pinned session alone
        autoSession.syncAutomaticTheme(for: .light)
        pinnedSession.syncAutomaticTheme(for: .light)
        #expect(autoSession.theme.id == TerminalTheme.solarizedLight.id)
        #expect(pinnedSession.theme.id == TerminalTheme.dracula.id)

        // Manual override in Terminal Options pauses automatic syncing
        autoSession.updateTheme(.monokai)
        #expect(autoSession.hasManualThemeOverride == true)
        autoSession.syncAutomaticTheme(for: .dark)
        #expect(autoSession.theme.id == TerminalTheme.monokai.id)

        // Resetting restores automatic syncing
        autoSession.resetThemeToAutomatic(for: .dark)
        #expect(autoSession.hasManualThemeOverride == false)
        #expect(autoSession.theme.id == TerminalTheme.tokyoNight.id)
    }
}
