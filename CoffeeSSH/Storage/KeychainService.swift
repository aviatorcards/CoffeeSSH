import Foundation
import Security

/// Lightweight Keychain wrapper for storing SSH passwords, Ed25519 private keys,
/// Secure Enclave P-256 key representations, and integrity-protected Known Hosts entries.
/// Uses the app's private Keychain container (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`),
/// requiring no paid Apple Developer account or Keychain Sharing entitlements.
struct KeychainService: Sendable {
    private static let serviceName = "com.coffeessh.ssh.credentials"
    /// Previous service name. Secrets are copied forward on first read so existing installs keep their keys.
    private static let legacyServiceName = "com.juiceterm.ssh.credentials"

    enum KeychainError: LocalizedError {
        case unexpectedStatus(OSStatus)
        case encodingFailed

        var errorDescription: String? {
            switch self {
            case .unexpectedStatus(let status):
                return "Keychain error (OSStatus \(status))."
            case .encodingFailed:
                return "Failed to encode secret data."
            }
        }
    }

    static func savePassword(_ password: String, for identityID: UUID) throws {
        guard let data = password.data(using: .utf8) else {
            throw KeychainError.encodingFailed
        }
        try saveData(data, account: "password.\(identityID.uuidString)")
    }

    static func loadPassword(for identityID: UUID) -> String? {
        guard let data = loadData(account: "password.\(identityID.uuidString)") else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func deletePassword(for identityID: UUID) {
        deleteData(account: "password.\(identityID.uuidString)")
    }

    static func savePrivateKey(_ rawKeyData: Data, for identityID: UUID) throws {
        try saveData(rawKeyData, account: "ed25519.\(identityID.uuidString)")
    }

    static func loadPrivateKey(for identityID: UUID) -> Data? {
        loadData(account: "ed25519.\(identityID.uuidString)")
    }

    static func deletePrivateKey(for identityID: UUID) {
        deleteData(account: "ed25519.\(identityID.uuidString)")
    }

    /// Stores the opaque Secure Enclave `dataRepresentation` handle (non-exportable hardware key reference).
    static func saveSecureEnclaveKeyRepresentation(_ dataRepresentation: Data, for identityID: UUID) throws {
        try saveData(dataRepresentation, account: "se_p256.\(identityID.uuidString)")
    }

    static func loadSecureEnclaveKeyRepresentation(for identityID: UUID) -> Data? {
        loadData(account: "se_p256.\(identityID.uuidString)")
    }

    static func deleteSecureEnclaveKeyRepresentation(for identityID: UUID) {
        deleteData(account: "se_p256.\(identityID.uuidString)")
    }

    static func deleteAllSecrets(for identityID: UUID) {
        deletePassword(for: identityID)
        deletePrivateKey(for: identityID)
        deleteSecureEnclaveKeyRepresentation(for: identityID)
    }

    // MARK: - Known Hosts (Keychain-Backed Integrity)

    static func saveKnownHosts(_ entries: [KnownHostEntry], accountSuffix: String? = nil) throws {
        let data = try JSONEncoder().encode(entries)
        let account = knownHostsAccount(suffix: accountSuffix)
        try saveData(data, account: account)
    }

    static func loadKnownHosts(accountSuffix: String? = nil) -> [KnownHostEntry]? {
        let account = knownHostsAccount(suffix: accountSuffix)
        guard let data = loadData(account: account) else { return nil }
        return try? JSONDecoder().decode([KnownHostEntry].self, from: data)
    }

    static func deleteKnownHosts(accountSuffix: String? = nil) {
        deleteData(account: knownHostsAccount(suffix: accountSuffix))
    }

    private static func knownHostsAccount(suffix: String?) -> String {
        if let suffix, !suffix.isEmpty {
            return "known_hosts.v1.\(suffix)"
        }
        return "known_hosts.v1"
    }

    // MARK: - Low-level Keychain helpers

    private static func saveData(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account
        ]

        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainError.unexpectedStatus(addStatus)
            }
        } else if updateStatus != errSecSuccess {
            throw KeychainError.unexpectedStatus(updateStatus)
        }
    }

    private static func loadData(account: String) -> Data? {
        if let current = copyMatching(service: serviceName, account: account) {
            return current
        }
        guard let legacy = copyMatching(service: legacyServiceName, account: account) else {
            return nil
        }
        // One-time copy into the CoffeeSSH service. Leave the old item if the copy fails.
        do {
            try saveData(legacy, account: account)
            deleteMatching(service: legacyServiceName, account: account)
        } catch {
            return legacy
        }
        return legacy
    }

    private static func deleteData(account: String) {
        deleteMatching(service: serviceName, account: account)
        deleteMatching(service: legacyServiceName, account: account)
    }

    private static func copyMatching(service: String, account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return data
    }

    private static func deleteMatching(service: String, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}
