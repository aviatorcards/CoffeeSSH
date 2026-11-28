# CoffeeSSH

A pure-Swift, zero-dependency SSH-2 and SFTP client built with SwiftUI, Apple's `Network` framework, and `CryptoKit` for iOS, iPadOS, macOS, and visionOS.

---

## Features

### Pure-Swift SSH-2 Client
- **Transport & Cryptography**: Built directly on `NWConnection` and `CryptoKit` with no third-party dependencies.
  - **Key Exchange**: `curve25519-sha256`, `curve25519-sha256@libssh.org`
  - **AEAD Ciphers**: `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`
  - **Host Key Verification (TOFU)**: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512` with SHA-256 fingerprint prompts, mismatch warnings, and a Known Hosts manager
- **Authentication**: Ed25519 public key, password, keyboard-interactive (PAM / 2FA prompts), and key + password fallback.
- **Channel Multiplexing**: Interactive PTY shell (`xterm-256color`) with dynamic window resize (`SIGWINCH`), plus concurrent subsystem channels (used by SFTP).

### VT100 / ANSI Terminal Workspace
- **Terminal Emulator**: Stateful ANSI / VT100 / `xterm-256color` screen buffer with 1,500-line scrollback, 2D cursor positioning, scroll regions, alternate screen buffer (`vim`, `htop`, `nano`), and 16 / 256 / 24-bit TrueColor SGR styling.
- **Multi-Session Support**: Run and switch between multiple concurrent SSH sessions, or launch ad-hoc connections via Quick Connect (`user@host:port`).
- **Extended Accessory Keyboard Bar**: Two-row hardware-style bar with `Esc`, `/`, `|`, `\`, `Home`, `End`, `PgUp`, `PgDn`, arrow keys, `Tab`, sticky `Ctrl` / `Alt` modifiers, and an `Fn` toggle for `F1`–`F10`.
- **Ergonomics**: Pinch-to-zoom font scaling with live column/row readout, collapsible command snippets bar, compose bar, haptic feedback, and optional screen-awake mode.
- **8 Built-in Color Themes**: Solarized Dark, Tokyo Night, Dracula, Monokai, Gruvbox Dark, Solarized Light, Classic Green CRT, and Amber CRT (configurable globally or per host).

### Integrated SFTP Browser
- Connects over a multiplexed SFTP subsystem channel on an active SSH session, or standalone from the Connections tab.
- Browse directories, toggle hidden files, search, and sort by name, size, or modified date.
- Upload and download files with live transfer progress, create folders, rename, and delete files or directories.
- Built-in remote text file editor for configuration files, scripts, and source code.

### Identities, Keys & Security
- **Ed25519 Key Generation**: Generate Ed25519 key pairs in-app with OpenSSH `authorized_keys` export and SHA-256 fingerprints.
- **OpenSSH Key Import**: Pure-Swift `openssh-key-v1` parser supporting file import or clipboard paste for both unencrypted and bcrypt-encrypted Ed25519 private keys (`aes256-ctr`, `aes128-ctr`, `aes256-cbc`, `aes128-cbc`, `aes256-gcm@openssh.com`).
- **Keychain Storage**: Passwords and private key material are stored exclusively in the device Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). Non-secret metadata (connections, identities, snippets, known hosts, settings) is stored as JSON in Application Support.

### Built-in Demo Sandbox
- Includes an interactive local ANSI shell (`DemoShellSession`) and mock SFTP filesystem (`DemoSFTPClient`) so you can test themes, keyboard shortcuts, snippets, and SFTP browsing without connecting to a remote host.

---

## Project Structure

```text
CoffeeSSH/
├── MyApp.swift                       # App entry point
├── ContentView.swift                 # Root view coordinating Dashboard & Terminal workspace
├── Models/
│   └── SSHModels.swift               # Connections, identities, snippets, port forward rules, known hosts, themes, settings
├── SSH/
│   ├── SSHClient.swift               # Pure-Swift SSH-2 actor (KEX, auth, PTY, multiplexed channels)
│   ├── SSHCrypto.swift               # AES-GCM packet encryption/decryption & host key signature verification
│   ├── SSHWireCodec.swift            # SSH binary wire format reader/writer & SHA-256 fingerprinting
│   ├── OpenSSHKeyParser.swift        # Pure-Swift openssh-key-v1 & bcrypt private key parser
│   └── SFTPClient.swift              # SFTP protocol client & local demo SFTP backend
├── Storage/
│   ├── KeychainService.swift         # Security.framework Keychain wrapper for passwords & private keys
│   └── SSHStore.swift                # @Observable persistent store & Ed25519 key generation
├── Terminal/
│   ├── TerminalEmulator.swift        # VT100/ANSI/xterm-256color escape parser & screen buffer
│   ├── TerminalSession.swift         # Live SSH / Demo session state, prompts, and input handling
│   ├── SessionManager.swift          # Multi-session lifecycle and active tab management
│   └── DemoShellSession.swift        # Interactive local sandbox shell for offline testing
└── Views/
    ├── DashboardView.swift           # Main tabs: Connections, Identities, Snippets, Settings
    ├── TerminalWorkspaceView.swift   # Full-screen multi-session terminal canvas & controls
    ├── TerminalKeyCaptureView.swift  # Native UIKit/AppKit zero-lag keyboard input bridge
    ├── JuiceSSHKeyboardBar.swift     # Two-row extended accessory keyboard bar
    ├── SFTPBrowserView.swift         # Remote SFTP file browser, transfers, and text editor
    ├── ConnectionEditorView.swift    # Create/edit host profiles, themes, startup commands, and tunnel rules
    ├── IdentityEditorView.swift      # Manage credentials, generate/import Ed25519 keys
    ├── ImportSSHKeySheet.swift       # Import & decrypt OpenSSH private keys from Files or clipboard
    └── SnippetEditorView.swift       # Create/edit reusable shell command snippets
```

---

## Getting Started

### Requirements
- **Xcode** with Swift 5+ and Apple SDKs (supports iOS, iPadOS, macOS, and visionOS targets).
- **No external dependencies** — CoffeeSSH uses only Apple system frameworks (`SwiftUI`, `Observation`, `Network`, `CryptoKit`, `Security`, `CommonCrypto`, `UniformTypeIdentifiers`, `UIKit`/`AppKit`).

### Build & Run
1. Open `CoffeeSSH.xcodeproj` in Xcode.
2. Select the `CoffeeSSH` scheme and your target simulator or device.
3. Update the signing team in **Signing & Capabilities** if deploying to a physical device.
4. Build and run (`⌘R`).

> **Note**: Connecting to LAN hosts (e.g., Raspberry Pi or home servers) on iOS requires granting the Local Network permission (`NSLocalNetworkUsageDescription`). The app is configured with App Sandbox and outgoing network connections enabled.

---

## Current Limitations

- **Client Public Key Algorithms**: Client authentication currently supports **Ed25519** keys (`ssh-keygen -t ed25519`). RSA and ECDSA keys are supported for *server host key* verification, not client authentication.
- **Cipher Suite**: Transport encryption negotiates OpenSSH AES-GCM (`aes256-gcm@openssh.com` / `aes128-gcm@openssh.com`), which is enabled by default on modern OpenSSH servers.
- **Port Forwarding**: Local (`-L`), Remote (`-R`), and Dynamic SOCKS5 (`-D`) forwarding rules can be configured and saved per connection profile, but active TCP tunnel forwarding is not yet implemented in `SSHClient`.
