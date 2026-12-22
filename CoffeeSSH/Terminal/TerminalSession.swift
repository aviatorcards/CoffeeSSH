import Foundation
import Observation
import SwiftUI

// MARK: - Session Connection State

enum TerminalSessionState: Equatable, Sendable {
    case connecting(String)
    case connected
    case disconnected(String?)
    case failed(String)

    var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }

    var isConnecting: Bool {
        if case .connecting = self { return true }
        return false
    }

    var statusText: String {
        switch self {
        case .connecting(let step): return step
        case .connected: return "Connected"
        case .disconnected(let reason): return reason ?? "Disconnected"
        case .failed(let error): return error
        }
    }

    var indicatorColor: Color {
        switch self {
        case .connecting: return .orange
        case .connected: return .green
        case .disconnected: return .gray
        case .failed: return .red
        }
    }
}

// MARK: - Pending User Prompts (Host Key / Auth)

struct PendingHostKeyPrompt: Identifiable {
    let id = UUID()
    let challenge: SSHHostKeyChallenge
    let mismatchExpectedFingerprint: String?
    let resolve: (Bool) -> Void

    var isMismatch: Bool { mismatchExpectedFingerprint != nil }
}

struct PendingPasswordPrompt: Identifiable {
    let id = UUID()
    let username: String
    let host: String
    let resolve: (String?) -> Void
}

// MARK: - Special Key Identifiers

enum TerminalSpecialKey: String, CaseIterable, Identifiable, Sendable {
    case esc = "Esc"
    case slash = "/"
    case pipe = "|"
    case backslash = "\\"
    case home = "Home"
    case up = "↑"
    case end = "End"
    case pgUp = "PgUp"
    case fn = "Fn"
    case tab = "Tab"
    case ctrl = "Ctrl"
    case alt = "Alt"
    case left = "←"
    case down = "↓"
    case right = "→"
    case pgDn = "PgDn"

    // Function keys (shown when Fn is toggled)
    case f1 = "F1"
    case f2 = "F2"
    case f3 = "F3"
    case f4 = "F4"
    case f5 = "F5"
    case f6 = "F6"
    case f7 = "F7"
    case f8 = "F8"
    case f9 = "F9"
    case f10 = "F10"

    var id: String { rawValue }

    /// Face shown on the accessory bar. `rawValue` stays the wire label: `/`, `|`, and `\` are sent as typed.
    var accessorySymbolName: String? {
        switch self {
        case .up: return "arrow.up"
        case .down: return "arrow.down"
        case .left: return "arrow.left"
        case .right: return "arrow.right"
        default: return nil
        }
    }

    /// Short word for the key cap. Arrows use a symbol instead, so this is not shown for them.
    var accessoryTitle: String { rawValue }

    var accessoryAccessibilityLabel: String {
        switch self {
        case .esc: return "Escape"
        case .slash: return "Slash"
        case .pipe: return "Pipe"
        case .backslash: return "Backslash"
        case .home: return "Home"
        case .up: return "Up"
        case .end: return "End"
        case .pgUp: return "Page Up"
        case .fn: return "Function"
        case .tab: return "Tab"
        case .ctrl: return "Control"
        case .alt: return "Option"
        case .left: return "Left"
        case .down: return "Down"
        case .right: return "Right"
        case .pgDn: return "Page Down"
        case .f1, .f2, .f3, .f4, .f5, .f6, .f7, .f8, .f9, .f10:
            return rawValue
        }
    }
}

// MARK: - Live Terminal Session

@MainActor
@Observable
final class TerminalSession: Identifiable {
    let id = UUID()
    let connection: SSHConnection
    let effectiveUsername: String

    var state: TerminalSessionState = .connecting("Initializing...")
    var theme: TerminalTheme
    private(set) var hasManualThemeOverride: Bool = false
    var fontSize: CGFloat

    // Sticky accessory-keyboard modifier states
    var isCtrlActive: Bool = false
    var isAltActive: Bool = false
    var isFnActive: Bool = false

    // Active security/auth prompts
    var pendingHostKeyPrompt: PendingHostKeyPrompt?
    var pendingPasswordPrompt: PendingPasswordPrompt?

    /// Set while the app lock is up so hardware keys and the accessory bar cannot reach the PTY.
    var inputSuppressed: Bool = false
    /// Bumped on start and disconnect so a cancelled connect cannot overwrite the new session's state.
    private var connectGeneration: UInt64 = 0

    // Rendered lines snapshot driven by emulator updates
    private(set) var renderedLines: [RenderedTerminalLine] = []
    private(set) var renderVersion: UInt64 = 0

    let emulator: TerminalEmulator
    private weak var store: SSHStore?

    private var sshClient: SSHClient?
    private var demoShell: DemoShellSession?
    private var connectTask: Task<Void, Never>?

    var activeSSHClient: SSHClient? { sshClient }

    var displayTitle: String {
        if !emulator.windowTitle.isEmpty {
            return emulator.windowTitle
        }
        return "\(effectiveUsername)@\(connection.host)"
    }

    init(connection: SSHConnection, store: SSHStore, colorScheme: ColorScheme = .dark) {
        self.connection = connection
        self.store = store
        self.effectiveUsername = store.effectiveUsername(for: connection)
        self.theme = store.theme(for: connection, colorScheme: colorScheme)
        self.fontSize = CGFloat(store.settings.defaultFontSize)
        self.emulator = TerminalEmulator(columns: 80, rows: 24)
    }

    // MARK: - Connection Lifecycle

    func start() {
        connectGeneration &+= 1
        connectTask?.cancel()
        connectTask = nil
        cancelPendingPrompts()

        if connection.isLocalDemo {
            startDemoSession()
        } else {
            startRealSSHSession()
        }
    }

    func reconnect() {
        Task {
            await disconnect()
            emulator.feedString("\r\n\u{1B}[2m─── Reconnecting... ───\u{1B}[0m\r\n")
            refreshRenderedLines()
            start()
        }
    }

    func disconnect() async {
        connectGeneration &+= 1
        connectTask?.cancel()
        connectTask = nil
        cancelPendingPrompts()
        demoShell = nil

        if let client = sshClient {
            sshClient = nil
            await client.disconnect(reason: "Session closed")
        }

        if case .connected = state {
            state = .disconnected("Disconnected")
        } else if case .connecting = state {
            state = .disconnected("Cancelled")
        }
    }

    private func startDemoSession() {
        state = .connected
        store?.markConnected(connection.id)

        let shell = DemoShellSession(
            username: effectiveUsername,
            hostname: connection.host,
            onOutput: { [weak self] data in
                guard let self else { return }
                self.emulator.feed(data)
                self.refreshRenderedLines()
            },
            onExit: { [weak self] in
                guard let self else { return }
                self.state = .disconnected("Demo session exited")
            }
        )
        self.demoShell = shell
        shell.start()
        refreshRenderedLines()

        if !connection.startupCommand.isEmpty {
            sendRawBytes(Data((connection.startupCommand + "\r").utf8))
        }
    }

    private func startRealSSHSession() {
        guard let store else { return }

        state = .connecting("Connecting to \(connection.host):\(connection.port)...")
        emulator.feedString("\u{1B}[2mConnecting to \(effectiveUsername)@\(connection.displayAddress)...\u{1B}[0m\r\n")
        refreshRenderedLines()

        let identity = store.identity(for: connection)
        let savedPassword = identity.flatMap { KeychainService.loadPassword(for: $0.id) }
        let savedPrivateKey = identity.flatMap { KeychainService.loadPrivateKey(for: $0.id) }
        let savedSecureEnclaveKey = identity.flatMap { KeychainService.loadSecureEnclaveKeyRepresentation(for: $0.id) }
        let authMethod = identity?.authMethod ?? .password
        let secureEnclaveRequiresPresence = identity?.effectiveKeyType == .secureEnclaveP256
            && identity?.keyRequiresBiometrics == true

        let authConfig = SSHAuthConfiguration(
            username: effectiveUsername,
            password: savedPassword,
            ed25519PrivateKeyRaw: savedPrivateKey,
            secureEnclaveP256KeyRepresentation: savedSecureEnclaveKey,
            secureEnclaveRequiresUserPresence: secureEnclaveRequiresPresence,
            preferredMethod: authMethod
        )

        let callbacks = SSHClientCallbacks(
            onStatus: { [weak self] status in
                await self?.handleStatusUpdate(status)
            },
            onOutput: { [weak self] data in
                await self?.handleOutputData(data)
            },
            onVerifyHostKey: { [weak self] challenge in
                await self?.verifyHostKey(challenge) ?? .reject
            },
            onRequestPassword: { [weak self] username, host in
                await self?.requestPassword(username: username, host: host)
            },
            onDisconnect: { [weak self] reason in
                await self?.handleDisconnect(reason)
            }
        )

        let client = SSHClient(
            host: connection.host,
            port: connection.port,
            hostKeyIdentifier: connection.hostKeyIdentifier,
            terminalType: store.settings.terminalType,
            callbacks: callbacks
        )
        self.sshClient = client

        let initialCols = emulator.columns
        let initialRows = emulator.rows
        let keepAlive = store.settings.keepAliveIntervalSeconds
        let startupCmd = connection.startupCommand
        let generation = connectGeneration

        connectTask = Task { [weak self] in
            do {
                try await client.connect(
                    auth: authConfig,
                    initialCols: initialCols,
                    initialRows: initialRows,
                    keepAliveSeconds: keepAlive
                )
                guard let self, self.connectGeneration == generation else { return }
                if !startupCmd.isEmpty, !self.inputSuppressed {
                    await client.sendData(Data((startupCmd + "\r").utf8))
                }
            } catch {
                guard let self, self.connectGeneration == generation else { return }
                if Task.isCancelled { return }
                self.handleConnectError(error.localizedDescription)
            }
        }
    }

    private func handleStatusUpdate(_ status: String) {
        if status == "Connected" {
            state = .connected
            store?.markConnected(connection.id)
        } else {
            state = .connecting(status)
        }
    }

    private func handleOutputData(_ data: Data) {
        emulator.feed(data)
        refreshRenderedLines()
    }

    private func handleDisconnect(_ reason: String?) {
        if case .failed = state { return }
        let message = reason ?? "Connection closed"
        state = .disconnected(message)
        emulator.feedString("\r\n\u{1B}[33m[\(message)]\u{1B}[0m\r\n")
        refreshRenderedLines()
    }

    private func handleConnectError(_ description: String) {
        state = .failed(description)
        emulator.feedString("\r\n\u{1B}[1;31mError:\u{1B}[0;31m \(description)\u{1B}[0m\r\n")
        refreshRenderedLines()
    }

    // MARK: - Interactive Security Callbacks

    private func verifyHostKey(_ challenge: SSHHostKeyChallenge) async -> SSHHostKeyVerdict {
        guard let store else { return .reject }
        return await store.evaluateHostKey(challenge) { [weak self] challenge, mismatchExpected in
            guard let self else { return false }
            return await self.presentHostKeyPrompt(challenge: challenge, mismatchExpected: mismatchExpected)
        }
    }

    private func presentHostKeyPrompt(challenge: SSHHostKeyChallenge, mismatchExpected: String?) async -> Bool {
        await withCheckedContinuation { continuation in
            pendingHostKeyPrompt = PendingHostKeyPrompt(
                challenge: challenge,
                mismatchExpectedFingerprint: mismatchExpected
            ) { [weak self] accepted in
                self?.pendingHostKeyPrompt = nil
                continuation.resume(returning: accepted)
            }
        }
    }

    /// Resumes host-key and password continuations so a cancelled connect cannot hang or prompt later.
    private func cancelPendingPrompts() {
        let hostPrompt = pendingHostKeyPrompt
        let passwordPrompt = pendingPasswordPrompt
        pendingHostKeyPrompt = nil
        pendingPasswordPrompt = nil
        hostPrompt?.resolve(false)
        passwordPrompt?.resolve(nil)
    }

    private func requestPassword(username: String, host: String) async -> String? {
        await withCheckedContinuation { continuation in
            pendingPasswordPrompt = PendingPasswordPrompt(username: username, host: host) { [weak self] password in
                self?.pendingPasswordPrompt = nil
                continuation.resume(returning: password)
            }
        }
    }

    // MARK: - Input Handling (PTY Direct Typing + Accessory Bar)

    func sendTextInput(_ text: String) {
        guard !inputSuppressed, !text.isEmpty else { return }

        // If sticky Ctrl or Alt modifier is active, apply it to the first typed character
        if (isCtrlActive || isAltActive), let first = text.first {
            let rest = String(text.dropFirst())
            var bytes = Data()

            if isCtrlActive {
                if let ctrlByte = controlByte(for: first) {
                    if isAltActive { bytes.append(0x1B) }
                    bytes.append(ctrlByte)
                } else {
                    bytes.append(contentsOf: String(first).utf8)
                }
                isCtrlActive = false
                isAltActive = false
            } else if isAltActive {
                bytes.append(0x1B)
                bytes.append(contentsOf: String(first).utf8)
                isAltActive = false
            }

            if !rest.isEmpty {
                bytes.append(contentsOf: rest.replacingOccurrences(of: "\n", with: "\r").utf8)
            }
            sendRawBytes(bytes)
            return
        }

        let normalized = text.replacingOccurrences(of: "\n", with: "\r")
        sendRawBytes(Data(normalized.utf8))
    }

    /// True when a paste could execute a command or inject a terminal control sequence.
    /// Tab is allowed: indented snippets are common and do not execute by themselves.
    /// ESC, C1 CSI, newlines, and other C0 controls (including ^C and ^D) require confirmation.
    nonisolated static func containsMultilineOrControlExecution(_ text: String) -> Bool {
        text.unicodeScalars.contains { scalar in
            let value = scalar.value
            if value == 0x09 { return false }
            if value < 0x20 || value == 0x9B { return true }
            return false
        }
    }

    /// Encodes clipboard text for PTY transmission. When the remote shell has enabled
    /// DEC private mode 2004 (bracketed paste), wraps the payload in `ESC [ 200 ~ ... ESC [ 201 ~`.
    /// Every ESC (U+001B) and C1 CSI (U+009B) code point is dropped from the body so a nested
    /// fragment such as `ESC [ 2` + `ESC [ 200 ~` + `01 ~` cannot reassemble `ESC [ 201 ~`
    /// and end the paste early.
    nonisolated static func encodePastePayload(_ text: String, bracketedPasteMode: Bool) -> Data {
        let normalized = text
            .replacingOccurrences(of: "\r\n", with: "\r")
            .replacingOccurrences(of: "\n", with: "\r")

        guard bracketedPasteMode else {
            return Data(normalized.utf8)
        }

        var body = String.UnicodeScalarView()
        body.reserveCapacity(normalized.unicodeScalars.count)
        for scalar in normalized.unicodeScalars where scalar.value != 0x1B && scalar.value != 0x9B {
            body.append(scalar)
        }
        return Data("\u{1B}[200~\(String(body))\u{1B}[201~".utf8)
    }

    func sendPastedText(_ text: String) {
        guard !inputSuppressed, !text.isEmpty else { return }
        let payload = Self.encodePastePayload(text, bracketedPasteMode: emulator.bracketedPasteMode)
        sendRawBytes(payload)
    }

    func sendBackspace() {
        sendRawBytes(Data([0x7F]))
    }

    func sendReturn() {
        sendRawBytes(Data([0x0D]))
    }

    func sendSnippet(_ snippet: SSHSnippet) {
        let payload = snippet.sendNewline ? "\(snippet.command)\r" : snippet.command
        sendRawBytes(Data(payload.utf8))
    }

    func sendSpecialKey(_ key: TerminalSpecialKey) {
        guard !inputSuppressed else { return }
        let appCursor = emulator.applicationCursorKeys

        switch key {
        case .ctrl:
            isCtrlActive.toggle()
        case .alt:
            isAltActive.toggle()
        case .fn:
            isFnActive.toggle()
        case .esc:
            isCtrlActive = false
            isAltActive = false
            sendRawBytes(Data([0x1B]))
        case .tab:
            sendRawBytes(Data([0x09]))
        case .slash, .pipe, .backslash:
            sendTextInput(key.rawValue)
        case .up:
            sendRawBytes(Data((appCursor ? "\u{1B}OA" : "\u{1B}[A").utf8))
        case .down:
            sendRawBytes(Data((appCursor ? "\u{1B}OB" : "\u{1B}[B").utf8))
        case .right:
            sendRawBytes(Data((appCursor ? "\u{1B}OC" : "\u{1B}[C").utf8))
        case .left:
            sendRawBytes(Data((appCursor ? "\u{1B}OD" : "\u{1B}[D").utf8))
        case .home:
            sendRawBytes(Data("\u{1B}[H".utf8))
        case .end:
            sendRawBytes(Data("\u{1B}[F".utf8))
        case .pgUp:
            sendRawBytes(Data("\u{1B}[5~".utf8))
        case .pgDn:
            sendRawBytes(Data("\u{1B}[6~".utf8))
        case .f1:
            sendRawBytes(Data("\u{1B}OP".utf8))
        case .f2:
            sendRawBytes(Data("\u{1B}OQ".utf8))
        case .f3:
            sendRawBytes(Data("\u{1B}OR".utf8))
        case .f4:
            sendRawBytes(Data("\u{1B}OS".utf8))
        case .f5:
            sendRawBytes(Data("\u{1B}[15~".utf8))
        case .f6:
            sendRawBytes(Data("\u{1B}[17~".utf8))
        case .f7:
            sendRawBytes(Data("\u{1B}[18~".utf8))
        case .f8:
            sendRawBytes(Data("\u{1B}[19~".utf8))
        case .f9:
            sendRawBytes(Data("\u{1B}[20~".utf8))
        case .f10:
            sendRawBytes(Data("\u{1B}[21~".utf8))
        }
    }

    func sendRawBytes(_ data: Data) {
        guard !inputSuppressed, !data.isEmpty else { return }
        if let demoShell {
            demoShell.receiveInput(data)
        } else if let sshClient {
            Task { await sshClient.sendData(data) }
        }
    }

    // MARK: - Appearance & Terminal Sizing

    func updateSize(columns: Int, rows: Int) {
        let clampedCols = max(24, min(240, columns))
        let clampedRows = max(8, min(120, rows))
        guard clampedCols != emulator.columns || clampedRows != emulator.rows else { return }

        emulator.resize(columns: clampedCols, rows: clampedRows)
        refreshRenderedLines()

        if let sshClient {
            Task { await sshClient.resizeTerminal(cols: clampedCols, rows: clampedRows) }
        }
    }

    func updateFontSize(_ newSize: CGFloat) {
        let clamped = min(24, max(9, newSize))
        guard abs(clamped - fontSize) >= 0.25 else { return }
        fontSize = clamped
        refreshRenderedLines()
    }

    func updateTheme(_ newTheme: TerminalTheme, isManualOverride: Bool = true) {
        if isManualOverride {
            hasManualThemeOverride = true
        }
        guard theme != newTheme else { return }
        theme = newTheme
        refreshRenderedLines()
    }

    /// Updates the session theme to follow app settings when neither the connection nor the user overrode it.
    func syncAutomaticTheme(for colorScheme: ColorScheme) {
        guard connection.themeID == nil, !hasManualThemeOverride, let store else { return }
        let resolved = store.theme(for: connection, colorScheme: colorScheme)
        updateTheme(resolved, isManualOverride: false)
    }

    func resetThemeToAutomatic(for colorScheme: ColorScheme) {
        hasManualThemeOverride = false
        guard let store else { return }
        let resolved = store.theme(for: connection, colorScheme: colorScheme)
        updateTheme(resolved, isManualOverride: false)
    }

    func clearScreen() {
        emulator.clearAll()
        refreshRenderedLines()
    }

    func refreshRenderedLines() {
        renderedLines = emulator.renderedLines(
            theme: theme,
            fontSize: fontSize,
            showCursor: state.isConnected
        )
        renderVersion &+= 1
    }

    private func controlByte(for character: Character) -> UInt8? {
        guard let ascii = character.uppercased().first?.asciiValue else { return nil }
        if ascii >= 64 && ascii <= 95 { // @, A-Z, [, \, ], ^, _
            return ascii - 64
        }
        if character == " " { return 0x00 }
        if character == "?" { return 0x7F }
        return nil
    }
}
