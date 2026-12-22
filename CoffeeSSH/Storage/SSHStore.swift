import CryptoKit
import Foundation
import NIOSSH
import Observation
import Security
import SwiftUI

/// Persistent data store for connections, identities, snippets, known hosts, and settings.
/// Stores non-secret metadata as JSON in Application Support; secrets and trusted Known Hosts stay in Keychain.
@MainActor
@Observable
final class SSHStore {
    enum SecureEnclaveKeyError: LocalizedError {
        case unavailable
        case accessControlCreationFailed(String)

        var errorDescription: String? {
            switch self {
            case .unavailable:
                return "Secure Enclave hardware keys are not available on this device (Simulators and non-Secure Enclave Macs do not support them)."
            case .accessControlCreationFailed(let reason):
                return "Could not configure Secure Enclave access control: \(reason)"
            }
        }
    }

    static var isSecureEnclaveAvailable: Bool {
        SecureEnclave.isAvailable
    }

    var connections: [SSHConnection] = []
    var identities: [SSHIdentity] = []
    var snippets: [SSHSnippet] = []
    var knownHosts: [KnownHostEntry] = []
    var settings: AppSettings = AppSettings()

    private struct PersistedSnapshot: Codable {
        var connections: [SSHConnection]
        var identities: [SSHIdentity]
        var snippets: [SSHSnippet]
        /// Legacy storage field; Known Hosts are migrated into Keychain and cleared from `store.json`.
        var knownHosts: [KnownHostEntry]?
        var settings: AppSettings
    }

    private static let storageDirectoryName = "CoffeeSSH"
    /// Previous Application Support folder. Copied once so existing hosts and identities are kept.
    private static let legacyStorageDirectoryName = "JuiceTermSSH"
    private static let storeFileName = "store.json"

    private let storageURL: URL
    private let keychainAccountSuffix: String?
    private let useKeychainForKnownHosts: Bool
    private let loadKnownHostsFromKeychain: (String?) -> KeychainService.KnownHostsLoadResult
    private let saveKnownHostsToKeychain: ([KnownHostEntry], String?) throws -> Void

    /// A failed Keychain read. While this is set, host checks fail closed and saves do not write pins.
    private enum KnownHostsPersistence {
        case writable
        case blocked(String)
    }

    private var knownHostsPersistence: KnownHostsPersistence = .writable

    var knownHostsUnavailableReason: String? {
        if case .blocked(let reason) = knownHostsPersistence {
            return reason
        }
        return nil
    }

    init(
        storageDirectory: URL? = nil,
        keychainAccountSuffix: String? = nil,
        useKeychainForKnownHosts: Bool = true,
        knownHostsLoad: ((String?) -> KeychainService.KnownHostsLoadResult)? = nil,
        knownHostsSave: (([KnownHostEntry], String?) throws -> Void)? = nil
    ) {
        self.keychainAccountSuffix = keychainAccountSuffix
        self.useKeychainForKnownHosts = useKeychainForKnownHosts
        self.loadKnownHostsFromKeychain = knownHostsLoad ?? { suffix in
            KeychainService.loadKnownHosts(accountSuffix: suffix)
        }
        self.saveKnownHostsToKeychain = knownHostsSave ?? { entries, suffix in
            try KeychainService.saveKnownHosts(entries, accountSuffix: suffix)
        }

        if let storageDirectory {
            try? FileManager.default.createDirectory(at: storageDirectory, withIntermediateDirectories: true)
            self.storageURL = storageDirectory.appendingPathComponent(Self.storeFileName)
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let directory = appSupport.appendingPathComponent(Self.storageDirectoryName, isDirectory: true)
            try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let newURL = directory.appendingPathComponent(Self.storeFileName)
            self.storageURL = Self.migratedStoreURL(newURL: newURL, appSupport: appSupport)
        }
        load()
    }

    /// Prefer `CoffeeSSH/store.json`. If only the old `JuiceTermSSH` file exists, copy it.
    /// A failed copy keeps reading the old file so the next launch does not seed over saved hosts.
    private static func migratedStoreURL(newURL: URL, appSupport: URL) -> URL {
        let fileManager = FileManager.default
        if fileManager.fileExists(atPath: newURL.path) {
            return newURL
        }
        let legacyURL = appSupport
            .appendingPathComponent(legacyStorageDirectoryName, isDirectory: true)
            .appendingPathComponent(storeFileName)
        guard fileManager.fileExists(atPath: legacyURL.path) else {
            return newURL
        }
        do {
            try fileManager.copyItem(at: legacyURL, to: newURL)
            return newURL
        } catch {
            return legacyURL
        }
    }

    // MARK: - Persistence

    func load() {
        let snapshot = readSnapshot()
        if let snapshot {
            self.connections = snapshot.connections
            self.identities = snapshot.identities
            self.snippets = snapshot.snippets
            self.settings = snapshot.settings
        } else {
            seedDefaults()
        }

        guard useKeychainForKnownHosts else {
            knownHostsPersistence = .writable
            knownHosts = snapshot?.knownHosts ?? []
            var needsSave = snapshot == nil
            if snapshot != nil, rebrandLegacyDemoHosts() {
                needsSave = true
            }
            if needsSave {
                save()
            }
            return
        }

        let legacyFileHosts = snapshot?.knownHosts ?? []
        switch loadKnownHostsFromKeychain(keychainAccountSuffix) {
        case .failed(let reason):
            // Do not fall back to store.json and do not write the Keychain.
            // An empty pin list here would turn a later MITM into a first-time prompt.
            knownHostsPersistence = .blocked(reason)
            knownHosts = []
            let rebranded = snapshot != nil && rebrandLegacyDemoHosts()
            if snapshot == nil || rebranded {
                save()
            }
        case .notFound:
            knownHostsPersistence = .writable
            if settings.didMigrateKnownHostsToKeychain {
                knownHosts = []
            } else {
                knownHosts = legacyFileHosts
            }
            var needsSave = snapshot == nil || !settings.didMigrateKnownHostsToKeychain
            if snapshot != nil, rebrandLegacyDemoHosts() {
                needsSave = true
            }
            if needsSave {
                save()
            }
        case .loaded(let pins):
            knownHostsPersistence = .writable
            if settings.didMigrateKnownHostsToKeychain {
                knownHosts = pins
            } else {
                knownHosts = Self.mergeLegacyKnownHosts(keychainPins: pins, legacyFile: legacyFileHosts)
            }
            var needsSave = snapshot == nil || !settings.didMigrateKnownHostsToKeychain
            if snapshot != nil, rebrandLegacyDemoHosts() {
                needsSave = true
            }
            if needsSave {
                save()
            }
        }
    }

    /// One-time merge. A Keychain pin for a host wins over a different key left in `store.json`.
    static func mergeLegacyKnownHosts(keychainPins: [KnownHostEntry], legacyFile: [KnownHostEntry]) -> [KnownHostEntry] {
        var merged = keychainPins
        for legacy in legacyFile where !merged.contains(where: {
            $0.hostIdentifier.caseInsensitiveCompare(legacy.hostIdentifier) == .orderedSame
        }) {
            merged.append(legacy)
        }
        return merged
    }

    /// Builds from before the CoffeeSSH rename saved the demo host as `demo.juiceterm.local`.
    private func rebrandLegacyDemoHosts() -> Bool {
        let legacyHost = "demo.juiceterm.local"
        var changed = false
        for index in connections.indices where connections[index].host.caseInsensitiveCompare(legacyHost) == .orderedSame {
            connections[index].host = "demo.coffeessh.local"
            changed = true
        }
        return changed
    }

    func save() {
        let knownHostsField: [KnownHostEntry]
        if !useKeychainForKnownHosts {
            knownHostsField = knownHosts
        } else if case .blocked = knownHostsPersistence {
            // Keep whatever pins are already on disk. Never overwrite the Keychain from a failed read.
            guard let preserved = onDiskKnownHosts() else {
                if FileManager.default.fileExists(atPath: storageURL.path) {
                    return
                }
                knownHostsField = []
                writeSnapshot(knownHostsField: knownHostsField)
                return
            }
            knownHostsField = preserved
        } else {
            do {
                try saveKnownHostsToKeychain(knownHosts, keychainAccountSuffix)
                settings.didMigrateKnownHostsToKeychain = true
                knownHostsField = []
            } catch {
                // The Keychain write threw, so the previous item is unchanged.
                // Leave store.json pins in place until a later write succeeds.
                if settings.didMigrateKnownHostsToKeychain {
                    knownHostsField = []
                } else {
                    knownHostsField = onDiskKnownHosts() ?? knownHosts
                }
            }
        }

        writeSnapshot(knownHostsField: knownHostsField)
    }

    private func readSnapshot() -> PersistedSnapshot? {
        guard let data = try? Data(contentsOf: storageURL) else { return nil }
        return try? JSONDecoder().decode(PersistedSnapshot.self, from: data)
    }

    private func onDiskKnownHosts() -> [KnownHostEntry]? {
        readSnapshot()?.knownHosts
    }

    private func writeSnapshot(knownHostsField: [KnownHostEntry]) {
        let snapshot = PersistedSnapshot(
            connections: connections,
            identities: identities,
            snippets: snippets,
            knownHosts: knownHostsField,
            settings: settings
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(snapshot) {
            #if os(iOS) || os(visionOS)
            try? data.write(to: storageURL, options: [.atomic, .completeFileProtection])
            #else
            try? data.write(to: storageURL, options: [.atomic])
            #endif
        }
    }

    // MARK: - Connections

    func upsertConnection(_ connection: SSHConnection) {
        if let index = connections.firstIndex(where: { $0.id == connection.id }) {
            connections[index] = connection
        } else {
            connections.insert(connection, at: 0)
        }
        save()
    }

    func deleteConnection(_ connection: SSHConnection) {
        connections.removeAll { $0.id == connection.id }
        save()
    }

    func duplicateConnection(_ connection: SSHConnection) {
        var copy = connection
        copy.id = UUID()
        copy.name = "\(connection.name) Copy"
        copy.lastConnectedAt = nil
        copy.isLocalDemo = false
        connections.insert(copy, at: 0)
        save()
    }

    func markConnected(_ connectionID: UUID) {
        guard let idx = connections.firstIndex(where: { $0.id == connectionID }) else { return }
        connections[idx].lastConnectedAt = Date()
        save()
    }

    func identity(for connection: SSHConnection) -> SSHIdentity? {
        guard let id = connection.identityID else { return nil }
        return identities.first { $0.id == id }
    }

    func effectiveUsername(for connection: SSHConnection) -> String {
        if let identity = identity(for: connection), !identity.username.isEmpty {
            return identity.username
        }
        return connection.username.isEmpty ? "root" : connection.username
    }

    func theme(for connection: SSHConnection, colorScheme: ColorScheme = .dark) -> TerminalTheme {
        settings.resolvedTheme(for: colorScheme, connectionThemeID: connection.themeID)
    }

    /// Parses Quick Connect input such as `pi@192.168.1.50:2222`, `admin@example.com`, or `localhost`.
    func makeQuickConnection(from rawInput: String) -> SSHConnection? {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        var username = NSUserName()
        if username.isEmpty || username == "mobile" {
            username = "root"
        }
        var hostPart = trimmed

        if let atIndex = trimmed.firstIndex(of: "@") {
            let userCandidate = String(trimmed[..<atIndex]).trimmingCharacters(in: .whitespaces)
            if !userCandidate.isEmpty {
                username = userCandidate
            }
            hostPart = String(trimmed[trimmed.index(after: atIndex)...])
        }

        var host = hostPart
        var port = 22
        if let colonIndex = hostPart.lastIndex(of: ":"),
           !hostPart.contains("]") || colonIndex > hostPart.lastIndex(of: "]")! {
            let portString = String(hostPart[hostPart.index(after: colonIndex)...])
            if let parsedPort = Int(portString), (1...65535).contains(parsedPort) {
                port = parsedPort
                host = String(hostPart[..<colonIndex])
            }
        }

        host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
        guard !host.isEmpty else { return nil }

        return SSHConnection(
            name: "\(username)@\(host)",
            host: host,
            port: port,
            username: username,
            groupName: "Quick Connect",
            badgeColor: .blue
        )
    }

    // MARK: - Identities & Key Generation (Ed25519 + Secure Enclave P-256)

    func upsertIdentity(
        _ identity: SSHIdentity,
        password: String?,
        privateKeyData: Data?,
        secureEnclaveKeyData: Data? = nil
    ) throws {
        if let password {
            if password.isEmpty {
                KeychainService.deletePassword(for: identity.id)
            } else {
                try KeychainService.savePassword(password, for: identity.id)
            }
        }

        if let secureEnclaveKeyData {
            try KeychainService.saveSecureEnclaveKeyRepresentation(secureEnclaveKeyData, for: identity.id)
            KeychainService.deletePrivateKey(for: identity.id)
        } else if let privateKeyData {
            try KeychainService.savePrivateKey(privateKeyData, for: identity.id)
            KeychainService.deleteSecureEnclaveKeyRepresentation(for: identity.id)
        }

        if let index = identities.firstIndex(where: { $0.id == identity.id }) {
            identities[index] = identity
        } else {
            identities.insert(identity, at: 0)
        }
        save()
    }

    func deleteIdentity(_ identity: SSHIdentity) {
        KeychainService.deleteAllSecrets(for: identity.id)
        identities.removeAll { $0.id == identity.id }
        for idx in connections.indices where connections[idx].identityID == identity.id {
            connections[idx].identityID = nil
        }
        save()
    }

    /// Generates a new Ed25519 SSH keypair using CryptoKit and formats its OpenSSH public key via Apple `NIOSSH`.
    func generateEd25519KeyPair(comment: String) -> (privateKeyRaw: Data, openSSHPublicKey: String, fingerprint: String) {
        let privateKey = Curve25519.Signing.PrivateKey()
        let sshPublicKey = NIOSSHPrivateKey(ed25519Key: privateKey).publicKey
        let formatted = SSHWireCodec.formatOpenSSHPublicKey(sshPublicKey, comment: comment)
        return (privateKey.rawRepresentation, formatted.openSSH, formatted.fingerprint)
    }

    /// Generates a non-exportable NIST P-256 SSH signing key inside the device's Secure Enclave hardware.
    /// Private key material never leaves the Secure Enclave; only an opaque hardware handle is stored in Keychain.
    func generateSecureEnclaveP256KeyPair(
        comment: String,
        requireBiometrics: Bool
    ) throws -> (dataRepresentation: Data, openSSHPublicKey: String, fingerprint: String) {
        guard SecureEnclave.isAvailable else {
            throw SecureEnclaveKeyError.unavailable
        }

        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireBiometrics {
            flags.insert(.userPresence)
        }

        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &cfError
        ) else {
            let reason = cfError?.takeRetainedValue().localizedDescription ?? "Unknown Security framework error."
            throw SecureEnclaveKeyError.accessControlCreationFailed(reason)
        }

        let enclaveKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)
        let sshPublicKey = NIOSSHPrivateKey(secureEnclaveP256Key: enclaveKey).publicKey
        let formatted = SSHWireCodec.formatOpenSSHPublicKey(sshPublicKey, comment: comment)
        return (enclaveKey.dataRepresentation, formatted.openSSH, formatted.fingerprint)
    }

    // MARK: - Snippets

    func upsertSnippet(_ snippet: SSHSnippet) {
        if let index = snippets.firstIndex(where: { $0.id == snippet.id }) {
            snippets[index] = snippet
        } else {
            snippets.append(snippet)
        }
        save()
    }

    func deleteSnippet(_ snippet: SSHSnippet) {
        snippets.removeAll { $0.id == snippet.id }
        save()
    }

    // MARK: - Known Hosts (TOFU)

    enum HostKeyVerificationResult: Sendable {
        case trusted
        case unknownHost
        case keyMismatch(expectedFingerprint: String)
        /// The pin list could not be read. This is not a first connection.
        case unavailable(String)
    }

    func verifyKnownHost(hostIdentifier: String, rawPublicKeyBase64: String) -> HostKeyVerificationResult {
        if let reason = knownHostsUnavailableReason {
            return .unavailable(reason)
        }
        guard let existing = knownHosts.first(where: { $0.hostIdentifier.caseInsensitiveCompare(hostIdentifier) == .orderedSame }) else {
            return .unknownHost
        }
        if existing.rawPublicKeyBase64 == rawPublicKeyBase64 {
            return .trusted
        }
        return .keyMismatch(expectedFingerprint: existing.fingerprintSHA256)
    }

    /// Shared by the terminal and SFTP. Prompts only for an unknown host or a real mismatch,
    /// and records an accepted key in one place.
    func evaluateHostKey(
        _ challenge: SSHHostKeyChallenge,
        prompt: (SSHHostKeyChallenge, String?) async -> Bool
    ) async -> SSHHostKeyVerdict {
        switch verifyKnownHost(
            hostIdentifier: challenge.hostIdentifier,
            rawPublicKeyBase64: challenge.rawPublicKeyBase64
        ) {
        case .trusted:
            return .accept
        case .unavailable(let reason):
            return .unavailable(reason)
        case .unknownHost:
            let accepted = await prompt(challenge, nil)
            if accepted {
                trustHostKey(from: challenge)
            }
            return accepted ? .accept : .reject
        case .keyMismatch(let expected):
            let accepted = await prompt(challenge, expected)
            if accepted {
                trustHostKey(from: challenge)
            }
            return accepted ? .accept : .reject
        }
    }

    func trustHostKey(hostIdentifier: String, algorithm: String, fingerprintSHA256: String, rawPublicKeyBase64: String) {
        guard case .writable = knownHostsPersistence else { return }
        knownHosts.removeAll { $0.hostIdentifier.caseInsensitiveCompare(hostIdentifier) == .orderedSame }
        knownHosts.insert(
            KnownHostEntry(
                hostIdentifier: hostIdentifier,
                algorithm: algorithm,
                fingerprintSHA256: fingerprintSHA256,
                rawPublicKeyBase64: rawPublicKeyBase64
            ),
            at: 0
        )
        save()
    }

    private func trustHostKey(from challenge: SSHHostKeyChallenge) {
        trustHostKey(
            hostIdentifier: challenge.hostIdentifier,
            algorithm: challenge.algorithm,
            fingerprintSHA256: challenge.fingerprintSHA256,
            rawPublicKeyBase64: challenge.rawPublicKeyBase64
        )
    }

    func removeKnownHost(_ entry: KnownHostEntry) {
        guard case .writable = knownHostsPersistence else { return }
        knownHosts.removeAll { $0.id == entry.id }
        save()
    }

    // MARK: - Default Starter Data

    private func seedDefaults() {
        let demoConnection = SSHConnection(
            name: "Interactive Demo Sandbox",
            host: "demo.coffeessh.local",
            port: 22,
            username: "admin",
            groupName: "Sandbox",
            badgeColor: .green,
            notes: "Built-in local ANSI/VT100 shell simulator. Test themes, snippets, Ctrl/Alt keys, and pinch-to-zoom without a remote server.",
            isLocalDemo: true
        )

        let piSample = SSHConnection(
            name: "Raspberry Pi (Home)",
            host: "raspberrypi.local",
            port: 22,
            username: "pi",
            groupName: "Home Lab",
            badgeColor: .teal,
            notes: "Sample LAN host — edit with your real IP/hostname and credentials."
        )

        let prodSample = SSHConnection(
            name: "Ubuntu Server",
            host: "192.168.1.100",
            port: 22,
            username: "ubuntu",
            groupName: "Servers",
            badgeColor: .orange,
            notes: "Sample Linux server — edit with your real IP/hostname and credentials."
        )

        connections = [demoConnection, piSample, prodSample]

        snippets = [
            SSHSnippet(title: "System Info", command: "uname -a && uptime && df -h", category: "System"),
            SSHSnippet(title: "Docker PS", command: "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'", category: "Docker"),
            SSHSnippet(title: "Git Status", command: "git status -sb", category: "Dev"),
            SSHSnippet(title: "Listening Ports", command: "ss -tulpn || netstat -tuln", category: "Network"),
            SSHSnippet(title: "htop", command: "htop", category: "System"),
            SSHSnippet(title: "Tail Syslog", command: "tail -n 40 /var/log/syslog", category: "Logs"),
            SSHSnippet(title: "Clear", command: "clear", category: "General")
        ]
    }
}
