import CryptoKit
import Foundation
import Network
import Security

// MARK: - SSH Client Supporting Types

nonisolated struct SSHHostKeyChallenge: Sendable {
    let hostIdentifier: String
    let algorithm: String
    let fingerprintSHA256: String
    let rawPublicKeyBase64: String
}

nonisolated struct SSHInteractivePrompt: Sendable, Identifiable {
    let id = UUID()
    let prompt: String
    let echo: Bool
}

nonisolated struct SSHInteractiveChallenge: Sendable {
    let title: String
    let instruction: String
    let prompts: [SSHInteractivePrompt]
}

nonisolated struct SSHAuthConfiguration: Sendable {
    let username: String
    let password: String?
    let ed25519PrivateKeyRaw: Data?
    let preferredMethod: SSHAuthMethod
}

nonisolated struct SSHClientCallbacks: Sendable {
    let onStatus: @Sendable (String) async -> Void
    let onOutput: @Sendable (Data) async -> Void
    let onVerifyHostKey: @Sendable (SSHHostKeyChallenge) async -> Bool
    let onRequestPassword: @Sendable (_ username: String, _ host: String) async -> String?
    let onKeyboardInteractive: @Sendable (SSHInteractiveChallenge) async -> [String]?
    let onDisconnect: @Sendable (String?) async -> Void
}

nonisolated enum SSHClientError: LocalizedError {
    case invalidPort
    case connectionFailed(String)
    case protocolError(String)
    case algorithmNegotiationFailed(String)
    case hostKeyRejected
    case authenticationFailed(String)
    case channelOpenFailed(String)
    case disconnected(String)

    var errorDescription: String? {
        switch self {
        case .invalidPort:
            return "Invalid SSH port number."
        case .connectionFailed(let msg):
            return "Connection failed: \(msg)"
        case .protocolError(let msg):
            return "SSH protocol error: \(msg)"
        case .algorithmNegotiationFailed(let msg):
            return "No compatible SSH algorithm found: \(msg)"
        case .hostKeyRejected:
            return "Host key verification rejected."
        case .authenticationFailed(let msg):
            return "Authentication failed: \(msg)"
        case .channelOpenFailed(let msg):
            return "Could not open SSH session channel: \(msg)"
        case .disconnected(let msg):
            return "Disconnected: \(msg)"
        }
    }
}

// MARK: - Pure-Swift SSH-2 Client Actor

/// Pure-Swift SSH-2 client built on Apple's `Network` (`NWConnection`) and `CryptoKit`.
/// Supports `curve25519-sha256` key exchange, `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com` AEAD encryption,
/// Ed25519 / ECDSA-P256 / RSA-SHA2 host key verification, Ed25519 public key auth, password auth,
/// keyboard-interactive auth, PTY allocation (`xterm-256color`), and dynamic window resize (`SIGWINCH`).
actor SSHClient {
    private static let clientVersionString = "SSH-2.0-JuiceTerm_1.0"
    private static let supportedKexAlgorithms = [
        "curve25519-sha256",
        "curve25519-sha256@libssh.org"
    ]
    private static let supportedHostKeyAlgorithms = [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-256",
        "rsa-sha2-512"
    ]
    private static let supportedCiphers = [
        SSHAeadCipher.aes256GCM.rawValue,
        SSHAeadCipher.aes128GCM.rawValue
    ]
    private static let supportedMACs = [
        "hmac-sha2-256",
        "hmac-sha2-512"
    ]

    private let host: String
    private let port: Int
    private let hostKeyIdentifier: String
    private let terminalType: String
    private let callbacks: SSHClientCallbacks

    private var connection: NWConnection?
    private let networkQueue = DispatchQueue(label: "com.juiceterm.ssh.network")

    // Buffered TCP read state
    private var readBuffer = Data()

    // Transport crypto state
    private var sendCipher: SSHAesGcmState?
    private var receiveCipher: SSHAesGcmState?
    private var sessionID: Data?

    // Channel state (channel 0 = primary interactive shell; 1+ = multiplexed subsystem channels such as SFTP)
    private struct ChannelState {
        let localID: UInt32
        var remoteID: UInt32
        var localWindowRemaining: UInt32
        let initialLocalWindow: UInt32
        var remoteWindowSize: UInt32
        var remoteMaxPacketSize: UInt32
        let onData: @Sendable (Data) async -> Void
        let onClose: @Sendable () async -> Void
    }

    private let primaryShellChannelID: UInt32 = 0
    private let initialLocalWindow: UInt32 = 2_097_152
    private var channels: [UInt32: ChannelState] = [:]
    private var nextLocalChannelID: UInt32 = 1

    private var pendingChannelOpens: [UInt32: CheckedContinuation<(remoteID: UInt32, window: UInt32, maxPacket: UInt32), Error>] = [:]
    private var pendingChannelRequests: [UInt32: CheckedContinuation<Void, Error>] = [:]
    private var pendingWindowWaiters: [UInt32: [CheckedContinuation<Void, Never>]] = [:]

    private var receiveLoopTask: Task<Void, Never>?
    private var keepAliveTask: Task<Void, Never>?
    private var isClosed = false

    var isAlive: Bool {
        !isClosed && connection != nil
    }

    init(
        host: String,
        port: Int,
        hostKeyIdentifier: String,
        terminalType: String = "xterm-256color",
        callbacks: SSHClientCallbacks
    ) {
        self.host = host
        self.port = port
        self.hostKeyIdentifier = hostKeyIdentifier
        self.terminalType = terminalType
        self.callbacks = callbacks
    }

    // MARK: - Public Lifecycle

    /// Connects, performs key exchange + authentication, and starts the transport receive loop
    /// WITHOUT opening an interactive shell (used for standalone SFTP browsing).
    func connectTransportOnly(
        auth: SSHAuthConfiguration,
        keepAliveSeconds: Int = 30
    ) async throws {
        try await establishAuthenticatedTransport(auth: auth)
        await callbacks.onStatus("Connected")
        startReceiveLoop()
        if keepAliveSeconds > 0 {
            startKeepAliveLoop(intervalSeconds: keepAliveSeconds)
        }
    }

    func connect(
        auth: SSHAuthConfiguration,
        initialCols: Int,
        initialRows: Int,
        keepAliveSeconds: Int = 30
    ) async throws {
        try await establishAuthenticatedTransport(auth: auth)

        // 5. Open Interactive Session Channel + PTY + Shell
        await callbacks.onStatus("Opening interactive shell (\(terminalType))...")
        try await openInteractiveShell(cols: initialCols, rows: initialRows)

        await callbacks.onStatus("Connected")

        // 6. Start Background Receive Loop & Keepalive
        startReceiveLoop()
        if keepAliveSeconds > 0 {
            startKeepAliveLoop(intervalSeconds: keepAliveSeconds)
        }
    }

    private func establishAuthenticatedTransport(auth: SSHAuthConfiguration) async throws {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)), port >= 1, port <= 65535 else {
            throw SSHClientError.invalidPort
        }

        await callbacks.onStatus("Connecting to \(host):\(port)...")

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = 15
        tcpOptions.enableKeepalive = true
        tcpOptions.keepaliveIdle = 30
        let parameters = NWParameters(tls: nil, tcp: tcpOptions)

        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters)
        self.connection = conn

        try await waitForReady(conn)
        await callbacks.onStatus("Exchanging SSH protocol versions...")

        // 1. Version Exchange
        try await sendRaw(Data("\(Self.clientVersionString)\r\n".utf8))
        let serverVersion = try await readServerVersionString()

        // 2. Key Exchange & Host Key Verification
        await callbacks.onStatus("Negotiating encryption (Curve25519 + AES-GCM)...")
        try await performKeyExchange(serverVersion: serverVersion)

        // 3. Request ssh-userauth Service
        await callbacks.onStatus("Authenticating as \(auth.username)...")
        try await requestUserAuthService()

        // 4. User Authentication
        try await authenticate(auth: auth)
    }

    /// Opens a multiplexed SSH subsystem channel (e.g. `"sftp"`) on the active authenticated transport.
    func openSubsystemChannel(
        subsystem: String,
        onData: @escaping @Sendable (Data) async -> Void,
        onClose: @escaping @Sendable () async -> Void
    ) async throws -> UInt32 {
        guard !isClosed else {
            throw SSHClientError.disconnected("SSH transport is closed.")
        }

        let localID = nextLocalChannelID
        nextLocalChannelID &+= 1
        if nextLocalChannelID == primaryShellChannelID {
            nextLocalChannelID = 1
        }

        // 1. CHANNEL_OPEN "session"
        let openInfo: (remoteID: UInt32, window: UInt32, maxPacket: UInt32) = try await withCheckedThrowingContinuation { continuation in
            pendingChannelOpens[localID] = continuation
            Task {
                var writer = SSHBufferWriter()
                writer.writeByte(SSHMessageType.channelOpen.rawValue)
                writer.writeString("session")
                writer.writeUInt32(localID)
                writer.writeUInt32(initialLocalWindow)
                writer.writeUInt32(32_768)
                do {
                    try await self.sendPacket(writer.data)
                } catch {
                    if let pending = self.pendingChannelOpens.removeValue(forKey: localID) {
                        pending.resume(throwing: error)
                    }
                }
            }
        }

        channels[localID] = ChannelState(
            localID: localID,
            remoteID: openInfo.remoteID,
            localWindowRemaining: initialLocalWindow,
            initialLocalWindow: initialLocalWindow,
            remoteWindowSize: openInfo.window,
            remoteMaxPacketSize: openInfo.maxPacket,
            onData: onData,
            onClose: onClose
        )

        // 2. CHANNEL_REQUEST "subsystem"
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                pendingChannelRequests[localID] = continuation
                Task {
                    var req = SSHBufferWriter()
                    req.writeByte(SSHMessageType.channelRequest.rawValue)
                    req.writeUInt32(openInfo.remoteID)
                    req.writeString("subsystem")
                    req.writeBool(true)
                    req.writeString(subsystem)
                    do {
                        try await self.sendPacket(req.data)
                    } catch {
                        if let pending = self.pendingChannelRequests.removeValue(forKey: localID) {
                            pending.resume(throwing: error)
                        }
                    }
                }
            }
        } catch {
            channels.removeValue(forKey: localID)
            throw error
        }

        return localID
    }

    func sendChannelData(_ data: Data, on localID: UInt32) async throws {
        guard !isClosed else {
            throw SSHClientError.disconnected("SSH transport is closed.")
        }
        guard !data.isEmpty else { return }

        var offset = 0
        while offset < data.count {
            guard var channel = channels[localID] else {
                throw SSHClientError.disconnected("SSH channel closed.")
            }

            // Respect remote flow-control window for large SFTP transfers
            while channel.remoteWindowSize == 0 {
                await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                    pendingWindowWaiters[localID, default: []].append(continuation)
                }
                guard let refreshed = channels[localID], !isClosed else {
                    throw SSHClientError.disconnected("SSH channel closed during transfer.")
                }
                channel = refreshed
            }

            let maxChunk = max(1024, Int(min(channel.remoteMaxPacketSize, 32_768)))
            let allowed = min(maxChunk, Int(channel.remoteWindowSize))
            let end = min(data.count, offset + max(1, allowed))
            let chunk = Data(data[data.startIndex + offset ..< data.startIndex + end])

            var writer = SSHBufferWriter()
            writer.writeByte(SSHMessageType.channelData.rawValue)
            writer.writeUInt32(channel.remoteID)
            writer.writeString(chunk)
            try await sendPacket(writer.data)

            if var updated = channels[localID] {
                if updated.remoteWindowSize >= UInt32(chunk.count) {
                    updated.remoteWindowSize -= UInt32(chunk.count)
                } else {
                    updated.remoteWindowSize = 0
                }
                channels[localID] = updated
            }
            offset = end
        }
    }

    func closeChannel(_ localID: UInt32) async {
        guard let channel = channels.removeValue(forKey: localID) else { return }
        if let waiters = pendingWindowWaiters.removeValue(forKey: localID) {
            for w in waiters { w.resume() }
        }
        var writer = SSHBufferWriter()
        writer.writeByte(SSHMessageType.channelClose.rawValue)
        writer.writeUInt32(channel.remoteID)
        try? await sendPacket(writer.data)
    }

    func sendData(_ data: Data) async {
        guard !isClosed, !data.isEmpty else { return }
        do {
            try await sendChannelData(data, on: primaryShellChannelID)
        } catch {
            await handleFatalError(error.localizedDescription)
        }
    }

    func resizeTerminal(cols: Int, rows: Int) async {
        guard !isClosed, let shellChannel = channels[primaryShellChannelID] else { return }
        var writer = SSHBufferWriter()
        writer.writeByte(SSHMessageType.channelRequest.rawValue)
        writer.writeUInt32(shellChannel.remoteID)
        writer.writeString("window-change")
        writer.writeBool(false)
        writer.writeUInt32(UInt32(max(20, cols)))
        writer.writeUInt32(UInt32(max(5, rows)))
        writer.writeUInt32(0)
        writer.writeUInt32(0)
        try? await sendPacket(writer.data)
    }

    func disconnect(reason: String? = nil) async {
        guard !isClosed else { return }
        isClosed = true

        keepAliveTask?.cancel()
        keepAliveTask = nil
        receiveLoopTask?.cancel()
        receiveLoopTask = nil

        // Best-effort graceful disconnect packet
        var writer = SSHBufferWriter()
        writer.writeByte(SSHMessageType.disconnect.rawValue)
        writer.writeUInt32(11) // SSH_DISCONNECT_BY_APPLICATION
        writer.writeString(reason ?? "User disconnected")
        writer.writeString("")
        try? await sendPacket(writer.data)

        let err = SSHClientError.disconnected(reason ?? "Disconnected")
        for (_, cont) in pendingChannelOpens { cont.resume(throwing: err) }
        pendingChannelOpens.removeAll()
        for (_, cont) in pendingChannelRequests { cont.resume(throwing: err) }
        pendingChannelRequests.removeAll()
        for (_, waiters) in pendingWindowWaiters {
            for w in waiters { w.resume() }
        }
        pendingWindowWaiters.removeAll()
        let openChannels = Array(channels.values)
        channels.removeAll()
        for ch in openChannels {
            await ch.onClose()
        }

        connection?.cancel()
        connection = nil
        await callbacks.onDisconnect(reason)
    }

    // MARK: - Connection Setup

    private func waitForReady(_ conn: NWConnection) async throws {
        let hostName = self.host
        let portNum = self.port
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            final class ReadyGate: @unchecked Sendable {
                private let lock = NSLock()
                private var finished = false
                private let continuation: CheckedContinuation<Void, Error>

                init(_ continuation: CheckedContinuation<Void, Error>) {
                    self.continuation = continuation
                }

                func resume(with result: Result<Void, Error>) {
                    lock.lock()
                    defer { lock.unlock() }
                    guard !finished else { return }
                    finished = true
                    continuation.resume(with: result)
                }
            }

            let gate = ReadyGate(continuation)

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    gate.resume(with: .success(()))
                case .failed(let error):
                    gate.resume(with: .failure(SSHClientError.connectionFailed(error.localizedDescription)))
                case .waiting(let error):
                    // Waiting often occurs for unreachable local hosts or refused ports
                    if case .posix(let code) = error, code == .ECONNREFUSED {
                        gate.resume(with: .failure(SSHClientError.connectionFailed("Connection refused by \(hostName):\(portNum).")))
                    }
                case .cancelled:
                    gate.resume(with: .failure(SSHClientError.connectionFailed("Connection cancelled.")))
                default:
                    break
                }
            }

            conn.start(queue: networkQueue)
        }

        // Replace state handler after initial connect so future drops propagate cleanly
        conn.stateUpdateHandler = { [weak self] state in
            if case .failed(let error) = state {
                Task { await self?.handleFatalError(error.localizedDescription) }
            }
        }
    }

    private func readServerVersionString() async throws -> String {
        for _ in 0..<25 {
            let line = try await readLine()
            if line.hasPrefix("SSH-") {
                return line
            }
        }
        throw SSHClientError.protocolError("Server did not send an SSH identification string.")
    }

    // MARK: - Key Exchange (RFC 4253 + RFC 8731)

    private func performKeyExchange(serverVersion: String) async throws {
        // Build & send client KEXINIT
        let clientKexInit = buildKexInitPayload()
        try await sendPacket(clientKexInit)

        // Read server KEXINIT
        let serverKexInit = try await readNextControlPacket(expected: .kexInit)
        var reader = SSHBufferReader(serverKexInit)
        _ = try reader.readByte() // msg type 20
        _ = try reader.readRawBytes(count: 16) // cookie

        let serverKexAlgs = try reader.readNameList()
        let serverHostKeyAlgs = try reader.readNameList()
        let serverCiphersC2S = try reader.readNameList()
        let serverCiphersS2C = try reader.readNameList()
        _ = try reader.readNameList() // mac C2S
        _ = try reader.readNameList() // mac S2C
        _ = try reader.readNameList() // compression C2S
        _ = try reader.readNameList() // compression S2C

        guard let negotiatedKex = firstMatch(client: Self.supportedKexAlgorithms, server: serverKexAlgs) else {
            throw SSHClientError.algorithmNegotiationFailed("KEX (server offers: \(serverKexAlgs.joined(separator: ", ")))")
        }
        _ = negotiatedKex

        guard firstMatch(client: Self.supportedHostKeyAlgorithms, server: serverHostKeyAlgs) != nil else {
            throw SSHClientError.algorithmNegotiationFailed("Host Key (server offers: \(serverHostKeyAlgs.joined(separator: ", ")))")
        }

        guard let cipherC2SName = firstMatch(client: Self.supportedCiphers, server: serverCiphersC2S),
              let cipherS2CName = firstMatch(client: Self.supportedCiphers, server: serverCiphersS2C),
              let cipherC2S = SSHAeadCipher(rawValue: cipherC2SName),
              let cipherS2C = SSHAeadCipher(rawValue: cipherS2CName) else {
            throw SSHClientError.algorithmNegotiationFailed(
                "Cipher (requires aes256-gcm@openssh.com or aes128-gcm@openssh.com; server offers: \(serverCiphersC2S.joined(separator: ", ")))"
            )
        }

        // Curve25519 Ephemeral Key Exchange
        let ephemeralPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let clientEphemeralPub = ephemeralPrivateKey.publicKey.rawRepresentation

        var ecdhInit = SSHBufferWriter()
        ecdhInit.writeByte(SSHMessageType.kexECDHInit.rawValue)
        ecdhInit.writeString(clientEphemeralPub)
        try await sendPacket(ecdhInit.data)

        // Receive KEX_ECDH_REPLY
        let replyPayload = try await readNextControlPacket(expected: .kexECDHReply)
        var replyReader = SSHBufferReader(replyPayload)
        _ = try replyReader.readByte() // msg type 31
        let serverHostKeyBlob = try replyReader.readStringData()
        let serverEphemeralPubBytes = try replyReader.readStringData()
        let signatureBlob = try replyReader.readStringData()

        // Compute Curve25519 shared secret K
        let serverEphemeralPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverEphemeralPubBytes)
        let sharedSecret = try ephemeralPrivateKey.sharedSecretFromKeyAgreement(with: serverEphemeralPub)
        let sharedSecretRaw = sharedSecret.withUnsafeBytes { Data($0) }

        var mpintWriter = SSHBufferWriter()
        mpintWriter.writeUnsignedMPInt(sharedSecretRaw)
        let sharedSecretMPInt = mpintWriter.data

        // Compute exchange hash H
        let exchangeHash = SSHCrypto.computeExchangeHash(
            clientVersion: Self.clientVersionString,
            serverVersion: serverVersion,
            clientKexInit: clientKexInit,
            serverKexInit: serverKexInit,
            serverHostKeyBlob: serverHostKeyBlob,
            clientEphemeralPublicKey: clientEphemeralPub,
            serverEphemeralPublicKey: serverEphemeralPubBytes,
            sharedSecretMPIntEncoded: sharedSecretMPInt
        )

        // Verify cryptographic host key signature over H
        let verifiedAlgorithm = try SSHCrypto.verifyHostKeySignature(
            hostKeyBlob: serverHostKeyBlob,
            signatureBlob: signatureBlob,
            exchangeHash: exchangeHash
        )

        // TOFU Known Hosts check via callback
        let fingerprint = SSHWireCodec.sha256Fingerprint(for: serverHostKeyBlob)
        let challenge = SSHHostKeyChallenge(
            hostIdentifier: hostKeyIdentifier,
            algorithm: verifiedAlgorithm,
            fingerprintSHA256: fingerprint,
            rawPublicKeyBase64: serverHostKeyBlob.base64EncodedString()
        )
        await callbacks.onStatus("Verifying host key (\(fingerprint))...")
        let trusted = await callbacks.onVerifyHostKey(challenge)
        guard trusted else {
            throw SSHClientError.hostKeyRejected
        }

        if sessionID == nil {
            sessionID = exchangeHash
        }
        guard let activeSessionID = sessionID else {
            throw SSHClientError.protocolError("Missing SSH session identifier.")
        }

        // Send NEWKEYS and await server NEWKEYS
        var newKeysWriter = SSHBufferWriter()
        newKeysWriter.writeByte(SSHMessageType.newKeys.rawValue)
        try await sendPacket(newKeysWriter.data)

        _ = try await readNextControlPacket(expected: .newKeys)

        // Derive AEAD IVs (A, B) and Keys (C, D)
        let ivC2S = SSHCrypto.deriveKey(sharedSecretMPInt: sharedSecretMPInt, exchangeHash: exchangeHash, letter: UInt8(ascii: "A"), sessionID: activeSessionID, neededLength: cipherC2S.ivSize)
        let ivS2C = SSHCrypto.deriveKey(sharedSecretMPInt: sharedSecretMPInt, exchangeHash: exchangeHash, letter: UInt8(ascii: "B"), sessionID: activeSessionID, neededLength: cipherS2C.ivSize)
        let keyC2S = SSHCrypto.deriveKey(sharedSecretMPInt: sharedSecretMPInt, exchangeHash: exchangeHash, letter: UInt8(ascii: "C"), sessionID: activeSessionID, neededLength: cipherC2S.keySize)
        let keyS2C = SSHCrypto.deriveKey(sharedSecretMPInt: sharedSecretMPInt, exchangeHash: exchangeHash, letter: UInt8(ascii: "D"), sessionID: activeSessionID, neededLength: cipherS2C.keySize)

        self.sendCipher = SSHAesGcmState(cipher: cipherC2S, key: keyC2S, initialIV: ivC2S)
        self.receiveCipher = SSHAesGcmState(cipher: cipherS2C, key: keyS2C, initialIV: ivS2C)
    }

    private func buildKexInitPayload() -> Data {
        var writer = SSHBufferWriter()
        writer.writeByte(SSHMessageType.kexInit.rawValue)

        var cookie = Data(count: 16)
        let _ = cookie.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        writer.writeRawBytes(cookie)

        writer.writeNameList(Self.supportedKexAlgorithms)
        writer.writeNameList(Self.supportedHostKeyAlgorithms)
        writer.writeNameList(Self.supportedCiphers)
        writer.writeNameList(Self.supportedCiphers)
        writer.writeNameList(Self.supportedMACs)
        writer.writeNameList(Self.supportedMACs)
        writer.writeNameList(["none"])
        writer.writeNameList(["none"])
        writer.writeNameList([])
        writer.writeNameList([])
        writer.writeBool(false) // first_kex_packet_follows
        writer.writeUInt32(0)   // reserved
        return writer.data
    }

    private func firstMatch(client: [String], server: [String]) -> String? {
        for item in client where server.contains(item) {
            return item
        }
        return nil
    }

    // MARK: - User Authentication (RFC 4252)

    private func requestUserAuthService() async throws {
        var writer = SSHBufferWriter()
        writer.writeByte(SSHMessageType.serviceRequest.rawValue)
        writer.writeString("ssh-userauth")
        try await sendPacket(writer.data)

        _ = try await readNextControlPacket(expected: .serviceAccept)
    }

    private func authenticate(auth: SSHAuthConfiguration) async throws {
        guard let activeSessionID = sessionID else {
            throw SSHClientError.protocolError("Missing session ID before authentication.")
        }

        var availableMethods: [String] = []

        // 1. Try Ed25519 public key authentication first when key material is available
        if let privateKeyRaw = auth.ed25519PrivateKeyRaw,
           auth.preferredMethod == .ed25519Key || auth.preferredMethod == .passwordAndKey {
            let (pubBlob, sigBlob) = try SSHCrypto.signEd25519UserAuth(
                privateKeyRaw: privateKeyRaw,
                sessionID: activeSessionID,
                username: auth.username
            )
            var req = SSHBufferWriter()
            req.writeByte(SSHMessageType.userAuthRequest.rawValue)
            req.writeString(auth.username)
            req.writeString("ssh-connection")
            req.writeString("publickey")
            req.writeBool(true)
            req.writeString("ssh-ed25519")
            req.writeString(pubBlob)
            req.writeString(sigBlob)
            try await sendPacket(req.data)

            switch try await awaitAuthResponse() {
            case .success:
                return
            case .failure(let methods):
                availableMethods = methods
                if auth.preferredMethod == .ed25519Key && auth.password == nil {
                    // Fall through only if user can supply interactive password
                }
            }
        }

        // 2. Try password authentication (stored password or interactive prompt)
        var candidatePassword = auth.password
        if candidatePassword == nil {
            candidatePassword = await callbacks.onRequestPassword(auth.username, host)
        }

        if let password = candidatePassword {
            // Try direct `password` method first unless server explicitly excluded it
            if availableMethods.isEmpty || availableMethods.contains("password") {
                var req = SSHBufferWriter()
                req.writeByte(SSHMessageType.userAuthRequest.rawValue)
                req.writeString(auth.username)
                req.writeString("ssh-connection")
                req.writeString("password")
                req.writeBool(false)
                req.writeString(password)
                try await sendPacket(req.data)

                switch try await awaitAuthResponse() {
                case .success:
                    return
                case .failure(let methods):
                    availableMethods = methods
                }
            }

            // 3. Try `keyboard-interactive` (default on macOS sshd and PAM-backed Linux servers)
            if availableMethods.isEmpty || availableMethods.contains("keyboard-interactive") {
                let success = try await attemptKeyboardInteractive(
                    username: auth.username,
                    fallbackPassword: password
                )
                if success { return }
            }
        } else if availableMethods.contains("keyboard-interactive") {
            let success = try await attemptKeyboardInteractive(
                username: auth.username,
                fallbackPassword: nil
            )
            if success { return }
        }

        let hint = availableMethods.isEmpty ? "Invalid credentials." : "Server accepts: \(availableMethods.joined(separator: ", "))."
        throw SSHClientError.authenticationFailed(hint)
    }

    private enum AuthStepOutcome {
        case success
        case failure([String])
    }

    private func awaitAuthResponse() async throws -> AuthStepOutcome {
        while true {
            let packet = try await readTransportPacket()
            guard let firstByte = packet.first else { continue }
            if let type = SSHMessageType(rawValue: firstByte) {
                switch type {
                case .userAuthSuccess:
                    return .success
                case .userAuthFailure:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    let methods = try reader.readNameList()
                    return .failure(methods)
                case .userAuthBanner:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    if let banner = try? reader.readString(), !banner.isEmpty {
                        await callbacks.onOutput(Data(banner.utf8))
                    }
                case .ignore, .debug, .extInfo:
                    continue
                case .disconnect:
                    throw parseDisconnect(packet)
                default:
                    continue
                }
            }
        }
    }

    private func attemptKeyboardInteractive(username: String, fallbackPassword: String?) async throws -> Bool {
        var req = SSHBufferWriter()
        req.writeByte(SSHMessageType.userAuthRequest.rawValue)
        req.writeString(username)
        req.writeString("ssh-connection")
        req.writeString("keyboard-interactive")
        req.writeString("")
        req.writeString("")
        try await sendPacket(req.data)

        var usedFallbackPassword = false

        while true {
            let packet = try await readTransportPacket()
            guard let firstByte = packet.first, let type = SSHMessageType(rawValue: firstByte) else {
                continue
            }

            switch type {
            case .userAuthSuccess:
                return true
            case .userAuthFailure:
                return false
            case .userAuthBanner:
                var reader = SSHBufferReader(packet)
                _ = try reader.readByte()
                if let banner = try? reader.readString(), !banner.isEmpty {
                    await callbacks.onOutput(Data(banner.utf8))
                }
            case .userAuthInfoRequest:
                var reader = SSHBufferReader(packet)
                _ = try reader.readByte()
                let title = try reader.readString()
                let instruction = try reader.readString()
                _ = try reader.readString() // language tag
                let count = Int(try reader.readUInt32())

                var prompts: [SSHInteractivePrompt] = []
                for _ in 0..<count {
                    let text = try reader.readString()
                    let echo = try reader.readBool()
                    prompts.append(SSHInteractivePrompt(prompt: text, echo: echo))
                }

                let responses: [String]
                if prompts.isEmpty {
                    responses = []
                } else if prompts.count == 1,
                          !prompts[0].echo,
                          !usedFallbackPassword,
                          let pwd = fallbackPassword {
                    usedFallbackPassword = true
                    responses = [pwd]
                } else {
                    let challenge = SSHInteractiveChallenge(
                        title: title.isEmpty ? "Authentication" : title,
                        instruction: instruction,
                        prompts: prompts
                    )
                    guard let answered = await callbacks.onKeyboardInteractive(challenge) else {
                        return false
                    }
                    responses = answered
                }

                var respWriter = SSHBufferWriter()
                respWriter.writeByte(SSHMessageType.userAuthInfoResponse.rawValue)
                respWriter.writeUInt32(UInt32(responses.count))
                for answer in responses {
                    respWriter.writeString(answer)
                }
                try await sendPacket(respWriter.data)
            case .ignore, .debug, .extInfo:
                continue
            case .disconnect:
                throw parseDisconnect(packet)
            default:
                continue
            }
        }
    }

    // MARK: - Session Channel, PTY & Shell (RFC 4254)

    private func openInteractiveShell(cols: Int, rows: Int) async throws {
        // 1. CHANNEL_OPEN "session"
        var openWriter = SSHBufferWriter()
        openWriter.writeByte(SSHMessageType.channelOpen.rawValue)
        openWriter.writeString("session")
        openWriter.writeUInt32(primaryShellChannelID)
        openWriter.writeUInt32(initialLocalWindow)
        openWriter.writeUInt32(32_768)
        try await sendPacket(openWriter.data)

        var confirmedRemoteID: UInt32 = 0
        var confirmedRemoteWindow: UInt32 = 0
        var confirmedRemoteMaxPacket: UInt32 = 32_768

        while true {
            let packet = try await readTransportPacket()
            guard let typeByte = packet.first, let type = SSHMessageType(rawValue: typeByte) else { continue }
            switch type {
            case .channelOpenConfirmation:
                var reader = SSHBufferReader(packet)
                _ = try reader.readByte()
                _ = try reader.readUInt32() // recipient channel
                confirmedRemoteID = try reader.readUInt32()
                confirmedRemoteWindow = try reader.readUInt32()
                confirmedRemoteMaxPacket = try reader.readUInt32()
            case .channelOpenFailure:
                var reader = SSHBufferReader(packet)
                _ = try reader.readByte()
                _ = try reader.readUInt32()
                _ = try reader.readUInt32()
                let desc = (try? reader.readString()) ?? "Channel rejected"
                throw SSHClientError.channelOpenFailed(desc)
            case .globalRequest:
                try await handleGlobalRequest(packet)
                continue
            case .ignore, .debug, .extInfo:
                continue
            case .disconnect:
                throw parseDisconnect(packet)
            default:
                continue
            }
            break
        }

        let outputCallback = callbacks.onOutput
        channels[primaryShellChannelID] = ChannelState(
            localID: primaryShellChannelID,
            remoteID: confirmedRemoteID,
            localWindowRemaining: initialLocalWindow,
            initialLocalWindow: initialLocalWindow,
            remoteWindowSize: confirmedRemoteWindow,
            remoteMaxPacketSize: confirmedRemoteMaxPacket,
            onData: outputCallback,
            onClose: {}
        )

        // 2. CHANNEL_REQUEST "pty-req"
        var ptyWriter = SSHBufferWriter()
        ptyWriter.writeByte(SSHMessageType.channelRequest.rawValue)
        ptyWriter.writeUInt32(confirmedRemoteID)
        ptyWriter.writeString("pty-req")
        ptyWriter.writeBool(true)
        ptyWriter.writeString(terminalType)
        ptyWriter.writeUInt32(UInt32(max(20, cols)))
        ptyWriter.writeUInt32(UInt32(max(5, rows)))
        ptyWriter.writeUInt32(0)
        ptyWriter.writeUInt32(0)
        ptyWriter.writeString(Data([0])) // TTY_OP_END
        try await sendPacket(ptyWriter.data)

        try await awaitChannelRequestResult(requestName: "pty-req")

        // 3. CHANNEL_REQUEST "shell"
        var shellWriter = SSHBufferWriter()
        shellWriter.writeByte(SSHMessageType.channelRequest.rawValue)
        shellWriter.writeUInt32(confirmedRemoteID)
        shellWriter.writeString("shell")
        shellWriter.writeBool(true)
        try await sendPacket(shellWriter.data)

        try await awaitChannelRequestResult(requestName: "shell")
    }

    private func awaitChannelRequestResult(requestName: String) async throws {
        while true {
            let packet = try await readTransportPacket()
            guard let typeByte = packet.first, let type = SSHMessageType(rawValue: typeByte) else { continue }
            switch type {
            case .channelSuccess:
                return
            case .channelFailure:
                throw SSHClientError.channelOpenFailed("Server rejected \(requestName) request.")
            case .channelData:
                try await handleChannelDataPacket(packet, isExtended: false)
            case .channelExtendedData:
                try await handleChannelDataPacket(packet, isExtended: true)
            case .channelWindowAdjust:
                try handleWindowAdjust(packet)
            case .globalRequest:
                try await handleGlobalRequest(packet)
            case .disconnect:
                throw parseDisconnect(packet)
            default:
                continue
            }
        }
    }

    // MARK: - Background Receive & Keepalive Loops

    private func startReceiveLoop() {
        receiveLoopTask = Task { [weak self] in
            guard let self else { return }
            await self.runReceiveLoop()
        }
    }

    private func runReceiveLoop() async {
        while !isClosed && !Task.isCancelled {
            do {
                let packet = try await readTransportPacket()
                guard let typeByte = packet.first, let type = SSHMessageType(rawValue: typeByte) else {
                    continue
                }
                switch type {
                case .channelOpenConfirmation:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    let recipient = try reader.readUInt32()
                    let remoteID = try reader.readUInt32()
                    let remoteWindow = try reader.readUInt32()
                    let remoteMaxPkt = try reader.readUInt32()
                    if let cont = pendingChannelOpens.removeValue(forKey: recipient) {
                        cont.resume(returning: (remoteID, remoteWindow, remoteMaxPkt))
                    }
                case .channelOpenFailure:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    let recipient = try reader.readUInt32()
                    _ = try reader.readUInt32()
                    let desc = (try? reader.readString()) ?? "Channel open rejected"
                    if let cont = pendingChannelOpens.removeValue(forKey: recipient) {
                        cont.resume(throwing: SSHClientError.channelOpenFailed(desc))
                    }
                case .channelSuccess:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    let recipient = try reader.readUInt32()
                    if let cont = pendingChannelRequests.removeValue(forKey: recipient) {
                        cont.resume()
                    }
                case .channelFailure:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    let recipient = try reader.readUInt32()
                    if let cont = pendingChannelRequests.removeValue(forKey: recipient) {
                        cont.resume(throwing: SSHClientError.channelOpenFailed("Server rejected channel request (is SFTP enabled on the server?)."))
                    }
                case .channelData:
                    try await handleChannelDataPacket(packet, isExtended: false)
                case .channelExtendedData:
                    try await handleChannelDataPacket(packet, isExtended: true)
                case .channelWindowAdjust:
                    try handleWindowAdjust(packet)
                case .channelEOF:
                    continue
                case .channelClose:
                    var reader = SSHBufferReader(packet)
                    _ = try reader.readByte()
                    let recipient = try reader.readUInt32()
                    if let channel = channels.removeValue(forKey: recipient) {
                        if let waiters = pendingWindowWaiters.removeValue(forKey: recipient) {
                            for w in waiters { w.resume() }
                        }
                        var closeReply = SSHBufferWriter()
                        closeReply.writeByte(SSHMessageType.channelClose.rawValue)
                        closeReply.writeUInt32(channel.remoteID)
                        try? await sendPacket(closeReply.data)
                        await channel.onClose()

                        if recipient == primaryShellChannelID {
                            await handleFatalError("Remote shell closed the session.")
                            return
                        }
                    }
                case .globalRequest:
                    try await handleGlobalRequest(packet)
                case .disconnect:
                    let err = parseDisconnect(packet)
                    await handleFatalError(err.localizedDescription)
                    return
                case .channelRequest, .ignore, .debug, .extInfo, .requestSuccess, .requestFailure:
                    continue
                default:
                    continue
                }
            } catch {
                if !isClosed {
                    await handleFatalError(error.localizedDescription)
                }
                return
            }
        }
    }

    private func startKeepAliveLoop(intervalSeconds: Int) {
        keepAliveTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(intervalSeconds))
                guard let self else { return }
                await self.sendKeepAlive()
            }
        }
    }

    private func sendKeepAlive() async {
        guard !isClosed else { return }
        var writer = SSHBufferWriter()
        writer.writeByte(SSHMessageType.globalRequest.rawValue)
        writer.writeString("keepalive@openssh.com")
        writer.writeBool(true)
        try? await sendPacket(writer.data)
    }

    private func handleChannelDataPacket(_ packet: Data, isExtended: Bool) async throws {
        var reader = SSHBufferReader(packet)
        _ = try reader.readByte()
        let recipient = try reader.readUInt32()
        if isExtended {
            _ = try reader.readUInt32() // data type code (stderr = 1)
        }
        let payload = try reader.readStringData()

        guard var channel = channels[recipient] else { return }
        if !payload.isEmpty {
            await channel.onData(payload)
        }

        let consumed = UInt32(payload.count)
        if channel.localWindowRemaining > consumed {
            channel.localWindowRemaining -= consumed
        } else {
            channel.localWindowRemaining = 0
        }

        // Replenish local receive window once half is consumed so large outputs / downloads never stall
        if channel.localWindowRemaining < channel.initialLocalWindow / 2 {
            let increment = channel.initialLocalWindow - channel.localWindowRemaining
            channel.localWindowRemaining = channel.initialLocalWindow
            channels[recipient] = channel
            var adjust = SSHBufferWriter()
            adjust.writeByte(SSHMessageType.channelWindowAdjust.rawValue)
            adjust.writeUInt32(channel.remoteID)
            adjust.writeUInt32(increment)
            try await sendPacket(adjust.data)
        } else {
            channels[recipient] = channel
        }
    }

    private func handleWindowAdjust(_ packet: Data) throws {
        var reader = SSHBufferReader(packet)
        _ = try reader.readByte()
        let recipient = try reader.readUInt32()
        let bytesToAdd = try reader.readUInt32()
        if var channel = channels[recipient] {
            channel.remoteWindowSize &+= bytesToAdd
            channels[recipient] = channel
            if channel.remoteWindowSize > 0, let waiters = pendingWindowWaiters.removeValue(forKey: recipient) {
                for w in waiters { w.resume() }
            }
        }
    }

    private func handleGlobalRequest(_ packet: Data) async throws {
        var reader = SSHBufferReader(packet)
        _ = try reader.readByte()
        _ = try reader.readString()
        let wantReply = try reader.readBool()
        if wantReply {
            var reply = SSHBufferWriter()
            reply.writeByte(SSHMessageType.requestFailure.rawValue)
            try await sendPacket(reply.data)
        }
    }

    private func handleFatalError(_ reason: String) async {
        guard !isClosed else { return }
        isClosed = true
        keepAliveTask?.cancel()
        keepAliveTask = nil
        receiveLoopTask?.cancel()
        receiveLoopTask = nil

        let err = SSHClientError.disconnected(reason)
        for (_, cont) in pendingChannelOpens { cont.resume(throwing: err) }
        pendingChannelOpens.removeAll()
        for (_, cont) in pendingChannelRequests { cont.resume(throwing: err) }
        pendingChannelRequests.removeAll()
        for (_, waiters) in pendingWindowWaiters {
            for w in waiters { w.resume() }
        }
        pendingWindowWaiters.removeAll()
        let openChannels = Array(channels.values)
        channels.removeAll()
        for ch in openChannels {
            await ch.onClose()
        }

        connection?.cancel()
        connection = nil
        await callbacks.onDisconnect(reason)
    }

    // MARK: - Packet Framing (Cleartext & AES-GCM)

    private func sendPacket(_ payload: Data) async throws {
        if var cipher = sendCipher {
            let encrypted = try cipher.encryptPacket(payload: payload)
            self.sendCipher = cipher
            try await sendRaw(encrypted)
            return
        }

        // Cleartext binary packet framing (RFC 4253 §6)
        let blockSize = 8
        let unpadded = 4 + 1 + payload.count
        var paddingLength = blockSize - (unpadded % blockSize)
        if paddingLength < 4 {
            paddingLength += blockSize
        }

        let packetLength = UInt32(1 + payload.count + paddingLength)
        var writer = SSHBufferWriter()
        writer.writeUInt32(packetLength)
        writer.writeByte(UInt8(paddingLength))
        writer.writeRawBytes(payload)

        var randomPadding = Data(count: paddingLength)
        let _ = randomPadding.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, paddingLength, $0.baseAddress!) }
        writer.writeRawBytes(randomPadding)

        try await sendRaw(writer.data)
    }

    private func readNextControlPacket(expected: SSHMessageType) async throws -> Data {
        while true {
            let packet = try await readTransportPacket()
            guard let firstByte = packet.first, let type = SSHMessageType(rawValue: firstByte) else {
                continue
            }
            if type == expected {
                return packet
            }
            switch type {
            case .ignore, .debug, .extInfo:
                continue
            case .disconnect:
                throw parseDisconnect(packet)
            default:
                throw SSHClientError.protocolError("Expected SSH message \(expected.rawValue), received \(type.rawValue).")
            }
        }
    }

    private func readTransportPacket() async throws -> Data {
        if var cipher = receiveCipher {
            let lengthBytes = try await readExact(count: 4)
            var lenReader = SSHBufferReader(lengthBytes)
            let packetLength = Int(try lenReader.readUInt32())
            guard packetLength >= 2, packetLength <= 350_000 else {
                throw SSHClientError.protocolError("Invalid encrypted packet length: \(packetLength)")
            }
            let ciphertext = try await readExact(count: packetLength)
            let tag = try await readExact(count: cipher.cipher.tagSize)
            let payload = try cipher.decryptPacket(packetLengthBytes: lengthBytes, ciphertext: ciphertext, tag: tag)
            self.receiveCipher = cipher
            return payload
        }

        let lengthBytes = try await readExact(count: 4)
        var lenReader = SSHBufferReader(lengthBytes)
        let packetLength = Int(try lenReader.readUInt32())
        guard packetLength >= 2, packetLength <= 350_000 else {
            throw SSHClientError.protocolError("Invalid cleartext packet length: \(packetLength)")
        }
        let body = try await readExact(count: packetLength)
        guard let paddingLength = body.first else {
            throw SSHClientError.protocolError("Empty SSH packet body.")
        }
        let payloadEnd = body.count - Int(paddingLength)
        guard payloadEnd >= 1 else {
            throw SSHClientError.protocolError("Invalid SSH padding length.")
        }
        return Data(body[body.startIndex + 1 ..< body.startIndex + payloadEnd])
    }

    private func parseDisconnect(_ packet: Data) -> SSHClientError {
        var reader = SSHBufferReader(packet)
        _ = try? reader.readByte()
        _ = try? reader.readUInt32()
        let desc = (try? reader.readString()) ?? "Server closed connection"
        return .disconnected(desc)
    }

    // MARK: - Low-Level TCP Stream I/O

    private func sendRaw(_ data: Data) async throws {
        guard let conn = connection else {
            throw SSHClientError.disconnected("Socket is not connected.")
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: SSHClientError.connectionFailed(error.localizedDescription))
                } else {
                    continuation.resume()
                }
            })
        }
    }

    private func readLine() async throws -> String {
        while true {
            if let newlineIndex = readBuffer.firstIndex(of: 0x0A) {
                let lineData = readBuffer[readBuffer.startIndex ..< newlineIndex]
                readBuffer.removeSubrange(readBuffer.startIndex ... newlineIndex)
                var text = String(decoding: lineData, as: UTF8.self)
                if text.hasSuffix("\r") {
                    text.removeLast()
                }
                return text
            }
            try await fillReadBuffer()
        }
    }

    private func readExact(count: Int) async throws -> Data {
        while readBuffer.count < count {
            try await fillReadBuffer()
        }
        let result = Data(readBuffer.prefix(count))
        readBuffer.removeFirst(count)
        return result
    }

    private func fillReadBuffer() async throws {
        guard let conn = connection else {
            throw SSHClientError.disconnected("Connection closed.")
        }
        let chunk: Data = try await withCheckedThrowingContinuation { continuation in
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
                if let error {
                    continuation.resume(throwing: SSHClientError.disconnected(error.localizedDescription))
                } else if let data, !data.isEmpty {
                    continuation.resume(returning: data)
                } else if isComplete {
                    continuation.resume(throwing: SSHClientError.disconnected("Remote host closed the connection."))
                } else {
                    continuation.resume(throwing: SSHClientError.disconnected("EOF from remote host."))
                }
            }
        }
        readBuffer.append(chunk)
    }
}
