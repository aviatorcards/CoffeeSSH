# CoffeeSSH

A SwiftUI SSH-2 and SFTP client for iOS, iPadOS, macOS, and visionOS. The SSH transport is Apple's `swift-nio-ssh` on `Network.framework` (`swift-nio-transport-services`), with `CryptoKit` for keys and the Secure Enclave for hardware-backed identities.

---

## Features

### SSH-2 Client
- **Transport**: Apple `swift-nio-ssh` and `swift-nio-transport-services` (`NWConnection`). NIO performs key exchange, packet encryption, and rekeying.
  - **Key Exchange**: `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`
  - **AEAD Ciphers**: `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`
  - **Host Key Verification (TOFU)**: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, with SHA-256 fingerprint prompts and a mismatch warning that requires typing the hostname. RSA host keys are not offered.
- **Authentication**: Ed25519 public key, Secure Enclave P-256, password, and key + password fallback. Keyboard-interactive (PAM / OTP) is not supported.
- **Channel Multiplexing**: Interactive PTY shell (`xterm-256color`) with dynamic window resize (`SIGWINCH`), plus concurrent subsystem channels (used by SFTP).

### VT100 / ANSI Terminal Workspace
- **Terminal Emulator**: Stateful ANSI / VT100 / `xterm-256color` screen buffer with 1,500-line scrollback, 2D cursor positioning, scroll regions, alternate screen buffer (`vim`, `htop`, `nano`), and 16 / 256 / 24-bit TrueColor SGR styling.
- **Multi-Session Support**: Run and switch between multiple concurrent SSH sessions, or launch ad-hoc connections via Quick Connect (`user@host:port`).
- **Extended Accessory Keyboard Bar**: Three rows of 44pt keys so a narrow phone never truncates a label. Row 1 is `Esc`, `/`, `|`, `\`, `Tab`, `Fn`. Row 2 is `Ctrl`, `Alt`, and the arrow keys. Row 3 is `Home`, `End`, `PgUp`, `PgDn`, Paste, and the keyboard button. `Fn` swaps the first row for `F1`–`F10`. On iOS 26 the keys use regular Liquid Glass over a solid plate, with semibold primary labels. Earlier systems keep the solid key caps.
- **Text selection**: Long-press a word in the terminal, including scrollback, then drag or use the handles to extend the selection. Copy from the edit menu or with ⌘C. Copied terminal text stays on the local clipboard and expires after 60 seconds. Paste from that edit menu, ⌘V, or the Paste key. Pastes still go through bracketed paste, escape stripping, and the multi-line confirmation prompt.
- **Ergonomics**: Pinch-to-zoom font scaling with live column/row readout, collapsible command snippets bar, compose bar, haptic feedback, and optional screen-awake mode. On iOS 26, macOS 26, and visionOS 26 the navigation bar, sheets, and menus use the system Liquid Glass material. Snippet chips, the compose bar, and the zoom and copy pills use glass as well. Accessory keys use regular glass over a solid plate so a bright terminal theme does not wash the labels out. The terminal text keeps its theme background. Earlier systems keep the previous materials. Active modifier keys are the only tinted keys.
- **Paste safety**: When the remote side enables bracketed paste (DEC private mode 2004), pasted text is wrapped in `ESC [ 200 ~` … `ESC [ 201 ~` and every ESC / C1 CSI byte is removed from the body so a nested sequence cannot end the paste early. Multi-line pastes and pastes that contain control characters ask for confirmation first.
- **8 Built-in Color Themes**: Solarized Dark, Tokyo Night, Dracula, Monokai, Gruvbox Dark, Solarized Light, Classic Green CRT, and Amber CRT (configurable globally or per host).

### Integrated SFTP Browser
- Connects over a multiplexed SFTP subsystem channel on an active SSH session, or standalone from the Connections tab.
- Browse directories, toggle hidden files, search, and sort by name, size, or modified date.
- Upload and download files with live transfer progress, create folders, rename, and delete files or directories.
- Built-in remote text file editor for configuration files, scripts, and source code.

### Identities, Keys & Security
- **Ed25519 Key Generation**: Generate Ed25519 key pairs in-app with OpenSSH `authorized_keys` export and SHA-256 fingerprints.
- **Secure Enclave Keys**: Generate a non-exportable NIST P-256 signing key in the Secure Enclave. Only the opaque hardware handle is stored. A key can require Face ID, Touch ID, or the device passcode before each login; that prompt runs before NIO uses the key, so it does not block the shared event loop.
- **OpenSSH Key Import**: `openssh-key-v1` parser supporting file import or clipboard paste for both unencrypted and bcrypt-encrypted Ed25519 private keys (`aes256-ctr`, `aes128-ctr`, `aes256-cbc`, `aes128-cbc`, `aes256-gcm@openssh.com`). RSA private keys are rejected.
- **Keychain Storage**: Passwords, Ed25519 private keys, Secure Enclave handles, and trusted known hosts live in the data-protection Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, and `kSecUseDataProtectionKeychain` so macOS does not drop that into the legacy keychain). Connections, identities, snippets, and settings are JSON in Application Support. Known hosts are copied out of `store.json` once; later launches ignore host keys left in that file. If the Keychain read fails, CoffeeSSH refuses to connect and does not replace the saved pins.
- **App Lock & Privacy**: Optional Face ID / device-passcode lock. Turning the lock off asks for authentication again. While locked, a cover window sits above sheets and alerts, and the terminal stops accepting keyboard input. The app-switcher cover hides the dashboard, the session, and anything presented on top of them. Terminal output copied to the clipboard is local-only and expires after 60 seconds.

### Built-in Demo Sandbox
- Includes an interactive local ANSI shell (`DemoShellSession`) and mock SFTP filesystem (`DemoSFTPClient`) so you can test themes, keyboard shortcuts, snippets, and SFTP browsing without connecting to a remote host.

---

## Project Structure

```text
CoffeeSSH/
├── MyApp.swift                       # App entry point
├── ContentView.swift                 # Root view, app lock, and the privacy cover window
├── Models/
│   └── SSHModels.swift               # Connections, identities, snippets, port forward rules, known hosts, themes, settings
├── SSH/
│   ├── SSHClient.swift               # swift-nio-ssh client (auth, PTY, multiplexed channels, host-key checks)
│   ├── SSHWireCodec.swift            # SSH binary wire helpers & SHA-256 fingerprinting
│   ├── OpenSSHKeyParser.swift        # Pure-Swift openssh-key-v1 & bcrypt private key parser
│   └── SFTPClient.swift              # SFTP protocol client & local demo SFTP backend
├── Storage/
│   ├── KeychainService.swift         # Keychain wrapper for passwords, keys, and known hosts
│   └── SSHStore.swift                # @Observable store, Ed25519 / Secure Enclave key generation, known-host checks
├── Terminal/
│   ├── TerminalEmulator.swift        # VT100/ANSI/xterm-256color escape parser & screen buffer
│   ├── TerminalSelection.swift       # Selection ranges, wide glyphs, and copy-out text
│   ├── TerminalSession.swift         # Live SSH / Demo session state, prompts, and input handling
│   ├── SessionManager.swift          # Multi-session lifecycle and active tab management
│   └── DemoShellSession.swift        # Interactive local sandbox shell for offline testing
└── Views/
    ├── DashboardView.swift           # Main tabs: Connections, Identities, Snippets, Settings
    ├── TerminalWorkspaceView.swift   # Full-screen multi-session terminal canvas & controls
    ├── TerminalSelectionOverlay.swift # Selection handles, edit menu, and pinch forwarding
    ├── TerminalKeyCaptureView.swift  # Native UIKit/AppKit zero-lag keyboard input bridge
    ├── CoffeeSSHKeyboardBar.swift    # Accessory keyboard bar (three rows, 44pt targets)
    ├── LiquidGlass.swift             # iOS 26 Liquid Glass for floating controls, with the previous materials as fallback
    ├── SFTPBrowserView.swift         # Remote SFTP file browser, transfers, and text editor
    ├── ConnectionEditorView.swift    # Create/edit host profiles, themes, and startup commands
    ├── IdentityEditorView.swift      # Manage credentials, generate/import Ed25519 and Secure Enclave keys
    ├── HostKeyVerificationSheet.swift # First-connection and host-key mismatch prompts
    ├── ImportSSHKeySheet.swift       # Import & decrypt OpenSSH private keys from Files or clipboard
    └── SnippetEditorView.swift       # Create/edit reusable shell command snippets
```

---

## Getting Started

### Requirements
- **Xcode 27.** The project file is the JSON `CoffeeSSH.xcodeproj/project.xcproj` format (`last-upgrade` 27.0), not a classic `project.pbxproj`. Opening it requires Xcode 27. The app's deployment targets are lower than that, but an older Xcode still cannot open this project.
- **Minimum OS:** iOS 17.0, iPadOS 17.0, macOS 14.0, and visionOS 1.0. That floor matches the Observation framework (`@Observable`) and the SwiftUI APIs the UI uses.
- **Swift packages**, pinned in `CoffeeSSH.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`:
  - `swift-nio-ssh` 0.15.x (up to next minor from 0.15.2)
  - `swift-nio` (up to next major from 2.65.0)
  - `swift-nio-transport-services` (up to next major from 1.20.0)
- **System frameworks**: `SwiftUI`, `Observation`, `Network`, `CryptoKit`, `LocalAuthentication`, `Security`, `CommonCrypto`, `UniformTypeIdentifiers`, `UIKit` / `AppKit`. The target's Swift language mode is Swift 5.

### Build & Run
1. Open `CoffeeSSH.xcodeproj` in Xcode.
2. Select the `CoffeeSSH` scheme and your target simulator or device.
3. Update the signing team in **Signing & Capabilities** if deploying to a physical device.
4. Build and run (`⌘R`).

> **Note**: Connecting to LAN hosts (e.g., Raspberry Pi or home servers) on iOS requires granting the Local Network permission (`NSLocalNetworkUsageDescription`). The app is configured with App Sandbox and outgoing network connections enabled.

---

## Current Limitations

- **No RSA host keys**: The client offers `ssh-ed25519` and ECDSA P-256 / P-384 / P-521 only. A server that has nothing but an RSA host key — including older Dropbear builds and RSA-only OpenSSH configs — will not connect.
- **Host key preference**: When a server offers more than one host key, NIO picks the first algorithm in its own list: Ed25519, then ECDSA P-384, P-256, and P-521. A known host that was pinned under a different algorithm shows a mismatch until you confirm the new fingerprint. That preference is fixed inside swift-nio-ssh 0.15 and is not configurable from CoffeeSSH.
- **Client keys**: Ed25519, or a Secure Enclave P-256 key. Imported RSA and ECDSA user keys are not supported. There is no keyboard-interactive authentication, so PAM prompts and OTP challenges that are not password auth will fail.
- **Cipher Suite**: Transport encryption negotiates OpenSSH AES-GCM (`aes256-gcm@openssh.com` / `aes128-gcm@openssh.com`), which is enabled by default on modern OpenSSH servers. The client does not offer `chacha20-poly1305` or AES-CTR.
- **Rekeying**: `swift-nio-ssh` rekeys during the session. CoffeeSSH does not run its own key exchange after connect.
- **Port Forwarding**: Not available. The connection form does not offer local (`-L`), remote (`-R`), or SOCKS (`-D`) rules, and `SSHClient` does not open tunnels.
- **Hobby client**: The transport is Apple's `swift-nio-ssh`, which CoffeeSSH has not had independently audited. Treat this as a hobby client, and do not trust it with important servers.

---

## License

CoffeeSSH is free software licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE).
