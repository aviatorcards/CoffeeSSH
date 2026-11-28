import Foundation
import Security

/// Lightweight Keychain wrapper for storing SSH passwords, Ed25519 private keys,
/// Secure Enclave P-256 key representations, and integrity-protected Known Hosts entries.
/// Uses the data-protection keychain (`kSecUseDataProtectionKeychain`) with
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, so macOS honors ThisDeviceOnly.
/// Requires no paid Apple Developer account or Keychain Sharing entitlements.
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

    /// Distinguishes a missing known-hosts item from a Keychain or decode failure.
    /// Callers must not treat `.failed` as an empty pin list.
    enum KnownHostsLoadResult: Sendable {
        case notFound
        case loaded([KnownHostEntry])
        case failed(String)
    }

    static func loadKnownHosts(accountSuffix: String? = nil) -> KnownHostsLoadResult {
        let account = knownHostsAccount(suffix: accountSuffix)
        switch fetchAccountData(account: account) {
        case .notFound:
            return .notFound
        case .failed(let status):
            return .failed("Keychain error (OSStatus \(status)).")
        case .found(let data):
            do {
                return .loaded(try JSONDecoder().decode([KnownHostEntry].self, from: data))
            } catch {
                return .failed("Known hosts in the Keychain could not be decoded.")
            }
        }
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
        let query = itemQuery(service: serviceName, account: account, dataProtection: true)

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
        if case .found(let data) = fetchAccountData(account: account) {
            return data
        }
        return nil
    }

    private enum KeychainLookup {
        case found(Data)
        case notFound
        case failed(OSStatus)
    }

    /// Reads the current data-protection item, then copies a legacy keychain item forward.
    /// An error other than "not found" stops the search so a locked or unreadable item is not treated as missing.
    private static func fetchAccountData(account: String) -> KeychainLookup {
        let services = [serviceName, legacyServiceName]
        for service in services {
            for dataProtection in [true, false] {
                switch lookup(service: service, account: account, dataProtection: dataProtection) {
                case .found(let data):
                    if service != serviceName || !dataProtection {
                        migrateLegacyItem(data, account: account, legacyService: service, legacyDataProtection: dataProtection)
                    }
                    return .found(data)
                case .notFound:
                    continue
                case .failed(let status):
                    return .failed(status)
                }
            }
        }
        return .notFound
    }

    /// Copies an item into the data-protection keychain. Leaves the source in place if the copy fails.
    private static func migrateLegacyItem(
        _ data: Data,
        account: String,
        legacyService: String,
        legacyDataProtection: Bool
    ) {
        do {
            try saveData(data, account: account)
            deleteMatching(service: legacyService, account: account, dataProtection: legacyDataProtection)
        } catch {
            return
        }
    }

    private static func deleteData(account: String) {
        for service in [serviceName, legacyServiceName] {
            deleteMatching(service: service, account: account, dataProtection: true)
            deleteMatching(service: service, account: account, dataProtection: false)
        }
    }

    private static func itemQuery(service: String, account: String, dataProtection: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        // On macOS this opts into the data-protection keychain, where
        // kSecAttrAccessibleWhenUnlockedThisDeviceOnly is honored. iOS already uses that keychain.
        if dataProtection {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }

    private static func lookup(service: String, account: String, dataProtection: Bool) -> KeychainLookup {
        var query = itemQuery(service: service, account: account, dataProtection: dataProtection)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                return .failed(errSecDecode)
            }
            return .found(data)
        case errSecItemNotFound:
            return .notFound
        default:
            return .failed(status)
        }
    }

    private static func deleteMatching(service: String, account: String, dataProtection: Bool) {
        let query = itemQuery(service: service, account: account, dataProtection: dataProtection)
        SecItemDelete(query as CFDictionary)
    }
}
