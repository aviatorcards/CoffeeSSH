import Foundation
import SwiftUI

// MARK: - Connection Model

struct SSHConnection: Identifiable, Codable, Hashable, Sendable {
    var id: UUID = UUID()
    var name: String
    var host: String
    var port: Int = 22
    /// Fallback username when no saved Identity is linked.
    var username: String = "root"
    /// Linked saved identity (username + Keychain password and/or Ed25519 key).
    var identityID: UUID?
    /// Grouping label (e.g. "Production", "Home Lab", "Sandbox").
    var groupName: String = "General"
    /// Optional color badge identifier.
    var badgeColor: ConnectionBadgeColor = .teal
    /// Optional override for terminal theme ID (nil = use global default).
    var themeID: String?
    /// Optional startup command or snippet to run after login.
    var startupCommand: String = ""
    /// Saved port forwarding rules associated with this host.
    var portForwards: [PortForwardRule] = []
    /// Optional notes for the server.
    var notes: String = ""
    /// Last successful connection timestamp.
    var lastConnectedAt: Date?
    /// Built-in interactive local demo server for testing without a remote host.
    var isLocalDemo: Bool = false

    var hostKeyIdentifier: String {
        port == 22 ? host.lowercased() : "[\(host.lowercased())]:\(port)"
    }

    var displayAddress: String {
        port == 22 ? host : "\(host):\(port)"
    }
}

enum ConnectionBadgeColor: String, Codable, CaseIterable, Identifiable, Sendable {
    case teal, blue, green, orange, red, purple, indigo, gray

    var id: String { rawValue }

    var swiftUIColor: Color {
        switch self {
        case .teal: return .teal
        case .blue: return .blue
        case .green: return .green
        case .orange: return .orange
        case .red: return .red
        case .purple: return .purple
        case .indigo: return .indigo
        case .gray: return .gray
        }
    }

    var displayName: String {
        rawValue.capitalized
    }
}

// MARK: - Identity Model

nonisolated enum SSHKeyType: String, Codable, CaseIterable, Identifiable, Sendable {
    case ed25519
    case secureEnclaveP256

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .ed25519: return "Ed25519 (Keychain)"
        case .secureEnclaveP256: return "Secure Enclave P-256 (Hardware)"
        }
    }

    var shortBadge: String {
        switch self {
        case .ed25519: return "Ed25519"
        case .secureEnclaveP256: return "Secure Enclave"
        }
    }

    var iconName: String {
        switch self {
        case .ed25519: return "key.viewfinder"
        case .secureEnclaveP256: return "cpu"
        }
    }
}

nonisolated enum SSHAuthMethod: String, Codable, CaseIterable, Identifiable, Sendable {
    case password
    case ed25519Key
    case passwordAndKey

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .password: return "Password"
        case .ed25519Key: return "SSH Key"
        case .passwordAndKey: return "Key + Password Fallback"
        }
    }

    var iconName: String {
        switch self {
        case .password: return "key.horizontal"
        case .ed25519Key: return "key.viewfinder"
        case .passwordAndKey: return "lock.shield"
        }
    }
}

struct SSHIdentity: Identifiable, Codable, Hashable, Sendable {
    var id: UUID = UUID()
    var nickname: String
    var username: String
    var authMethod: SSHAuthMethod = .password
    /// Public key in OpenSSH authorized_keys format (`ssh-ed25519 AAAA...` or `ecdsa-sha2-nistp256 AAAA...`).
    /// Private key material and passwords are stored exclusively in Keychain / Secure Enclave.
    var publicKeyOpenSSH: String?
    /// SHA-256 fingerprint (`SHA256:...`) of the public key, if present.
    var keyFingerprint: String?
    /// Cryptographic backing for the identity's SSH key (nil defaults to `.ed25519` for backwards compatibility).
    var keyType: SSHKeyType? = nil
    /// Whether signing with this key requires Face ID / Touch ID / device passcode via Secure Enclave access control.
    var requiresBiometrics: Bool? = nil
    var createdAt: Date = Date()

    var effectiveKeyType: SSHKeyType {
        keyType ?? .ed25519
    }

    var keyRequiresBiometrics: Bool {
        requiresBiometrics ?? false
    }
}

// MARK: - Snippet Model

struct SSHSnippet: Identifiable, Codable, Hashable, Sendable {
    var id: UUID = UUID()
    var title: String
    var command: String
    var category: String = "General"
    var sendNewline: Bool = true
}

// MARK: - Port Forward Model

enum PortForwardDirection: String, Codable, CaseIterable, Identifiable, Sendable {
    case local
    case remote
    case dynamicSOCKS

    var id: String { rawValue }

    var shortLabel: String {
        switch self {
        case .local: return "Local (-L)"
        case .remote: return "Remote (-R)"
        case .dynamicSOCKS: return "SOCKS5 (-D)"
        }
    }
}

struct PortForwardRule: Identifiable, Codable, Hashable, Sendable {
    var id: UUID = UUID()
    var name: String
    var direction: PortForwardDirection = .local
    var sourcePort: Int = 8080
    var destinationHost: String = "127.0.0.1"
    var destinationPort: Int = 80
    var isEnabled: Bool = true

    var summary: String {
        switch direction {
        case .local:
            return "localhost:\(sourcePort) → \(destinationHost):\(destinationPort)"
        case .remote:
            return "remote:\(sourcePort) → \(destinationHost):\(destinationPort)"
        case .dynamicSOCKS:
            return "SOCKS5 localhost:\(sourcePort)"
        }
    }
}

// MARK: - Known Host Model (TOFU)

struct KnownHostEntry: Identifiable, Codable, Hashable, Sendable {
    var id: UUID = UUID()
    /// Host identifier (`hostname` for port 22, `[hostname]:port` otherwise).
    var hostIdentifier: String
    var algorithm: String
    var fingerprintSHA256: String
    var rawPublicKeyBase64: String
    var addedAt: Date = Date()
}

// MARK: - Terminal Theme Model

struct TerminalRGB: Codable, Hashable, Sendable {
    let r: UInt8
    let g: UInt8
    let b: UInt8

    init(_ r: UInt8, _ g: UInt8, _ b: UInt8) {
        self.r = r
        self.g = g
        self.b = b
    }

    init(hex: UInt32) {
        self.r = UInt8((hex >> 16) & 0xFF)
        self.g = UInt8((hex >> 8) & 0xFF)
        self.b = UInt8(hex & 0xFF)
    }

    var color: Color {
        Color(red: Double(r) / 255.0, green: Double(g) / 255.0, blue: Double(b) / 255.0)
    }
}

struct TerminalTheme: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let isDark: Bool
    let background: TerminalRGB
    let foreground: TerminalRGB
    let cursor: TerminalRGB
    /// Standard 16 ANSI colors: 0-7 normal (black, red, green, yellow, blue, magenta, cyan, white),
    /// 8-15 bright variants.
    let ansiPalette: [TerminalRGB]

    func ansiColor(index: Int) -> TerminalRGB {
        guard ansiPalette.indices.contains(index) else {
            return foreground
        }
        return ansiPalette[index]
    }

    static let solarizedDark = TerminalTheme(
        id: "solarized-dark",
        name: "Solarized Dark",
        isDark: true,
        background: TerminalRGB(hex: 0x002B36),
        foreground: TerminalRGB(hex: 0x93A1A1),
        cursor: TerminalRGB(hex: 0x2AA198),
        ansiPalette: [
            TerminalRGB(hex: 0x073642), TerminalRGB(hex: 0xDC322F), TerminalRGB(hex: 0x859900), TerminalRGB(hex: 0xB58900),
            TerminalRGB(hex: 0x268BD2), TerminalRGB(hex: 0xD33682), TerminalRGB(hex: 0x2AA198), TerminalRGB(hex: 0xEEE8D5),
            TerminalRGB(hex: 0x586E75), TerminalRGB(hex: 0xCB4B16), TerminalRGB(hex: 0x859900), TerminalRGB(hex: 0xB58900),
            TerminalRGB(hex: 0x839496), TerminalRGB(hex: 0x6C71C4), TerminalRGB(hex: 0x93A1A1), TerminalRGB(hex: 0xFDF6E3)
        ]
    )

    static let solarizedLight = TerminalTheme(
        id: "solarized-light",
        name: "Solarized Light",
        isDark: false,
        background: TerminalRGB(hex: 0xFDF6E3),
        foreground: TerminalRGB(hex: 0x586E75),
        cursor: TerminalRGB(hex: 0x268BD2),
        ansiPalette: [
            TerminalRGB(hex: 0x073642), TerminalRGB(hex: 0xDC322F), TerminalRGB(hex: 0x859900), TerminalRGB(hex: 0xB58900),
            TerminalRGB(hex: 0x268BD2), TerminalRGB(hex: 0xD33682), TerminalRGB(hex: 0x2AA198), TerminalRGB(hex: 0xEEE8D5),
            TerminalRGB(hex: 0x002B36), TerminalRGB(hex: 0xCB4B16), TerminalRGB(hex: 0x586E75), TerminalRGB(hex: 0x657B83),
            TerminalRGB(hex: 0x839496), TerminalRGB(hex: 0x6C71C4), TerminalRGB(hex: 0x93A1A1), TerminalRGB(hex: 0xFDF6E3)
        ]
    )

    static let dracula = TerminalTheme(
        id: "dracula",
        name: "Dracula",
        isDark: true,
        background: TerminalRGB(hex: 0x282A36),
        foreground: TerminalRGB(hex: 0xF8F8F2),
        cursor: TerminalRGB(hex: 0xFF79C6),
        ansiPalette: [
            TerminalRGB(hex: 0x21222C), TerminalRGB(hex: 0xFF5555), TerminalRGB(hex: 0x50FA7B), TerminalRGB(hex: 0xF1FA8C),
            TerminalRGB(hex: 0xBD93F9), TerminalRGB(hex: 0xFF79C6), TerminalRGB(hex: 0x8BE9FD), TerminalRGB(hex: 0xF8F8F2),
            TerminalRGB(hex: 0x6272A4), TerminalRGB(hex: 0xFF6E6E), TerminalRGB(hex: 0x69FF94), TerminalRGB(hex: 0xFFFFA5),
            TerminalRGB(hex: 0xD6ACFF), TerminalRGB(hex: 0xFF92DF), TerminalRGB(hex: 0xA4FFFF), TerminalRGB(hex: 0xFFFFFF)
        ]
    )

    static let monokai = TerminalTheme(
        id: "monokai",
        name: "Monokai",
        isDark: true,
        background: TerminalRGB(hex: 0x272822),
        foreground: TerminalRGB(hex: 0xF8F8F2),
        cursor: TerminalRGB(hex: 0xA6E22E),
        ansiPalette: [
            TerminalRGB(hex: 0x272822), TerminalRGB(hex: 0xF92672), TerminalRGB(hex: 0xA6E22E), TerminalRGB(hex: 0xF4BF75),
            TerminalRGB(hex: 0x66D9EF), TerminalRGB(hex: 0xAE81FF), TerminalRGB(hex: 0xA1EFE4), TerminalRGB(hex: 0xF8F8F2),
            TerminalRGB(hex: 0x75715E), TerminalRGB(hex: 0xF92672), TerminalRGB(hex: 0xA6E22E), TerminalRGB(hex: 0xF4BF75),
            TerminalRGB(hex: 0x66D9EF), TerminalRGB(hex: 0xAE81FF), TerminalRGB(hex: 0xA1EFE4), TerminalRGB(hex: 0xF9F8F5)
        ]
    )

    static let tokyoNight = TerminalTheme(
        id: "tokyo-night",
        name: "Tokyo Night",
        isDark: true,
        background: TerminalRGB(hex: 0x1A1B26),
        foreground: TerminalRGB(hex: 0xC0CAF5),
        cursor: TerminalRGB(hex: 0x7AA2F7),
        ansiPalette: [
            TerminalRGB(hex: 0x15161E), TerminalRGB(hex: 0xF7768E), TerminalRGB(hex: 0x9ECE6A), TerminalRGB(hex: 0xE0AF68),
            TerminalRGB(hex: 0x7AA2F7), TerminalRGB(hex: 0xBB9AF7), TerminalRGB(hex: 0x7DCFFF), TerminalRGB(hex: 0xA9B1D6),
            TerminalRGB(hex: 0x414868), TerminalRGB(hex: 0xF7768E), TerminalRGB(hex: 0x9ECE6A), TerminalRGB(hex: 0xE0AF68),
            TerminalRGB(hex: 0x7AA2F7), TerminalRGB(hex: 0xBB9AF7), TerminalRGB(hex: 0x7DCFFF), TerminalRGB(hex: 0xC0CAF5)
        ]
    )

    static let gruvboxDark = TerminalTheme(
        id: "gruvbox-dark",
        name: "Gruvbox Dark",
        isDark: true,
        background: TerminalRGB(hex: 0x282828),
        foreground: TerminalRGB(hex: 0xEBDBB2),
        cursor: TerminalRGB(hex: 0xFE8019),
        ansiPalette: [
            TerminalRGB(hex: 0x282828), TerminalRGB(hex: 0xCC241D), TerminalRGB(hex: 0x98971A), TerminalRGB(hex: 0xD79921),
            TerminalRGB(hex: 0x458588), TerminalRGB(hex: 0xB16286), TerminalRGB(hex: 0x689D6A), TerminalRGB(hex: 0xA89984),
            TerminalRGB(hex: 0x928374), TerminalRGB(hex: 0xFB4934), TerminalRGB(hex: 0xB8BB26), TerminalRGB(hex: 0xFABD2F),
            TerminalRGB(hex: 0x83A598), TerminalRGB(hex: 0xD3869B), TerminalRGB(hex: 0x8EC07C), TerminalRGB(hex: 0xEBDBB2)
        ]
    )

    static let matrixGreen = TerminalTheme(
        id: "matrix-green",
        name: "Classic Green CRT",
        isDark: true,
        background: TerminalRGB(hex: 0x050B05),
        foreground: TerminalRGB(hex: 0x33FF66),
        cursor: TerminalRGB(hex: 0x66FF99),
        ansiPalette: [
            TerminalRGB(hex: 0x0A140A), TerminalRGB(hex: 0xFF4D4D), TerminalRGB(hex: 0x33FF66), TerminalRGB(hex: 0xCCFF33),
            TerminalRGB(hex: 0x33CC99), TerminalRGB(hex: 0x66FFCC), TerminalRGB(hex: 0x00FFAA), TerminalRGB(hex: 0xB8FFCC),
            TerminalRGB(hex: 0x1F4D2B), TerminalRGB(hex: 0xFF6666), TerminalRGB(hex: 0x66FF88), TerminalRGB(hex: 0xDDFF66),
            TerminalRGB(hex: 0x66FFCC), TerminalRGB(hex: 0x99FFDD), TerminalRGB(hex: 0x33FFBB), TerminalRGB(hex: 0xE6FFEE)
        ]
    )

    static let amberCRT = TerminalTheme(
        id: "amber-crt",
        name: "Amber CRT",
        isDark: true,
        background: TerminalRGB(hex: 0x120B02),
        foreground: TerminalRGB(hex: 0xFFB000),
        cursor: TerminalRGB(hex: 0xFFD266),
        ansiPalette: [
            TerminalRGB(hex: 0x1F1404), TerminalRGB(hex: 0xFF5533), TerminalRGB(hex: 0xE6B800), TerminalRGB(hex: 0xFFB000),
            TerminalRGB(hex: 0xD9822B), TerminalRGB(hex: 0xF29E4C), TerminalRGB(hex: 0xFFCC4D), TerminalRGB(hex: 0xFFE6A3),
            TerminalRGB(hex: 0x5C3D0E), TerminalRGB(hex: 0xFF7755), TerminalRGB(hex: 0xFFD11A), TerminalRGB(hex: 0xFFC94D),
            TerminalRGB(hex: 0xE6994D), TerminalRGB(hex: 0xFFB870), TerminalRGB(hex: 0xFFE082), TerminalRGB(hex: 0xFFF5D6)
        ]
    )

    static let allThemes: [TerminalTheme] = [
        .solarizedDark,
        .tokyoNight,
        .dracula,
        .monokai,
        .gruvboxDark,
        .solarizedLight,
        .matrixGreen,
        .amberCRT
    ]

    static func theme(for id: String?) -> TerminalTheme {
        guard let id else { return .solarizedDark }
        return allThemes.first(where: { $0.id == id }) ?? .solarizedDark
    }
}

// MARK: - App Appearance

enum AppAppearance: String, Codable, CaseIterable, Identifiable, Sendable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: "Auto"
        case .light: "Light"
        case .dark: "Dark"
        }
    }

    var preferredColorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    func effectiveColorScheme(system: ColorScheme) -> ColorScheme {
        preferredColorScheme ?? system
    }
}

// MARK: - App Settings Model

struct AppSettings: Codable, Equatable, Sendable {
    var appAppearance: AppAppearance = .system
    var matchTerminalThemeToAppearance: Bool = false
    var defaultThemeID: String = TerminalTheme.solarizedDark.id
    var lightThemeID: String = TerminalTheme.solarizedLight.id
    var darkThemeID: String = TerminalTheme.solarizedDark.id
    var defaultFontSize: Double = 13.0
    var enableHaptics: Bool = true
    var keepScreenAwake: Bool = true
    var showSnippetsBarByDefault: Bool = true
    var terminalType: String = "xterm-256color"
    var keepAliveIntervalSeconds: Int = 30
    var requireBiometricAppLock: Bool = false
    var hideScreenInAppSwitcher: Bool = true
    var confirmMultilinePaste: Bool = true
    /// Set after known hosts have been copied from `store.json` into the Keychain.
    /// Later launches ignore any host keys still sitting in the JSON file.
    var didMigrateKnownHostsToKeychain: Bool = false

    init() {}

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        appAppearance = try container.decodeIfPresent(AppAppearance.self, forKey: .appAppearance) ?? .system
        matchTerminalThemeToAppearance = try container.decodeIfPresent(Bool.self, forKey: .matchTerminalThemeToAppearance) ?? false
        defaultThemeID = try container.decodeIfPresent(String.self, forKey: .defaultThemeID) ?? TerminalTheme.solarizedDark.id
        lightThemeID = try container.decodeIfPresent(String.self, forKey: .lightThemeID) ?? TerminalTheme.solarizedLight.id
        let fallbackDarkThemeID = TerminalTheme.theme(for: defaultThemeID).isDark
            ? defaultThemeID
            : TerminalTheme.solarizedDark.id
        darkThemeID = try container.decodeIfPresent(String.self, forKey: .darkThemeID) ?? fallbackDarkThemeID
        defaultFontSize = try container.decodeIfPresent(Double.self, forKey: .defaultFontSize) ?? 13.0
        enableHaptics = try container.decodeIfPresent(Bool.self, forKey: .enableHaptics) ?? true
        keepScreenAwake = try container.decodeIfPresent(Bool.self, forKey: .keepScreenAwake) ?? true
        showSnippetsBarByDefault = try container.decodeIfPresent(Bool.self, forKey: .showSnippetsBarByDefault) ?? true
        terminalType = try container.decodeIfPresent(String.self, forKey: .terminalType) ?? "xterm-256color"
        keepAliveIntervalSeconds = try container.decodeIfPresent(Int.self, forKey: .keepAliveIntervalSeconds) ?? 30
        requireBiometricAppLock = try container.decodeIfPresent(Bool.self, forKey: .requireBiometricAppLock) ?? false
        hideScreenInAppSwitcher = try container.decodeIfPresent(Bool.self, forKey: .hideScreenInAppSwitcher) ?? true
        confirmMultilinePaste = try container.decodeIfPresent(Bool.self, forKey: .confirmMultilinePaste) ?? true
        didMigrateKnownHostsToKeychain = try container.decodeIfPresent(Bool.self, forKey: .didMigrateKnownHostsToKeychain) ?? false
    }

    func resolvedTheme(for colorScheme: ColorScheme, connectionThemeID: String? = nil) -> TerminalTheme {
        if let connectionThemeID {
            return TerminalTheme.theme(for: connectionThemeID)
        }
        if matchTerminalThemeToAppearance {
            let themeID = colorScheme == .light ? lightThemeID : darkThemeID
            return TerminalTheme.theme(for: themeID)
        }
        return TerminalTheme.theme(for: defaultThemeID)
    }
}
