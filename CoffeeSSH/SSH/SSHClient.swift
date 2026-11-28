import CryptoKit
import Foundation
import LocalAuthentication
import Network
import NIOCore
import NIOSSH
import NIOTransportServices

// MARK: - SSH Client Supporting Types

nonisolated struct SSHHostKeyChallenge: Sendable {
    let hostIdentifier: String
    let algorithm: String
    let fingerprintSHA256: String
    let rawPublicKeyBase64: String
}

nonisolated enum SSHHostKeyVerdict: Equatable, Sendable {
    case accept
    case reject
    case unavailable(String)
}

nonisolated struct SSHAuthConfiguration: Sendable {
    let username: String
    let password: String?
    let ed25519PrivateKeyRaw: Data?
    let secureEnclaveP256KeyRepresentation: Data?
    /// When true, the Secure Enclave key's access control includes `.userPresence`.
    /// Authentication is evaluated on the main actor before the key is handed to NIO.
    let secureEnclaveRequiresUserPresence: Bool
    let preferredMethod: SSHAuthMethod

    init(
        username: String,
        password: String?,
        ed25519PrivateKeyRaw: Data?,
        secureEnclaveP256KeyRepresentation: Data? = nil,
        secureEnclaveRequiresUserPresence: Bool = false,
        preferredMethod: SSHAuthMethod
    ) {
        self.username = username
        self.password = password
        self.ed25519PrivateKeyRaw = ed25519PrivateKeyRaw
        self.secureEnclaveP256KeyRepresentation = secureEnclaveP256KeyRepresentation
        self.secureEnclaveRequiresUserPresence = secureEnclaveRequiresUserPresence
        self.preferredMethod = preferredMethod
    }
}

nonisolated struct SSHClientCallbacks: Sendable {
    let onStatus: @Sendable (String) async -> Void
    let onOutput: @Sendable (Data) async -> Void
    let onVerifyHostKey: @Sendable (SSHHostKeyChallenge) async -> SSHHostKeyVerdict
    let onRequestPassword: @Sendable (_ username: String, _ host: String) async -> String?
    let onDisconnect: @Sendable (String?) async -> Void
}

nonisolated enum SSHClientError: LocalizedError {
    case invalidPort
    case connectionFailed(String)
    case protocolError(String)
    case algorithmNegotiationFailed(String)
    case hostKeyRejected
    case knownHostsUnavailable(String)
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
        case .knownHostsUnavailable(let msg):
            return "Known hosts could not be read (\(msg)). Refusing to connect so a saved host key is not replaced."
        case .authenticationFailed(let msg):
            return "Authentication failed: \(msg)"
        case .channelOpenFailed(let msg):
            return "Could not open SSH session channel: \(msg)"
        case .disconnected(let msg):
            return "Disconnected: \(msg)"
        }
    }
}

// MARK: - Apple SwiftNIO SSH Client Actor

/// SSH-2 client powered by Apple's `swift-nio-ssh`, `swift-nio-transport-services` (`Network.framework`),
/// and `CryptoKit`. Handles key exchange (`curve25519-sha256`, `ecdh-sha2-nistp256/384/521`),
/// AEAD transport encryption (`aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`), rekeying,
/// Ed25519 / ECDSA host key verification, Ed25519 / Secure Enclave P-256 / password auth,
/// interactive PTY shells, and multiplexed subsystem channels (SFTP).
actor SSHClient {
    private let host: String
    private let port: Int
    private let hostKeyIdentifier: String
    private let terminalType: String
    private let callbacks: SSHClientCallbacks

    private var parentChannel: (any Channel)?

    private let primaryShellChannelID: UInt32 = 0
    private var nextLocalChannelID: UInt32 = 1
    private var channels: [UInt32: any Channel] = [:]
    private var consumerTasks: [UInt32: Task<Void, Never>] = [:]

    private var isClosed = false
    private var hasNotifiedDisconnect = false

    var isAlive: Bool {
        !isClosed && parentChannel?.isActive == true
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

    /// Connects, performs key exchange + host verification + authentication WITHOUT opening an interactive shell
    /// (used for standalone SFTP browsing).
    func connectTransportOnly(
        auth: SSHAuthConfiguration,
        keepAliveSeconds: Int = 30
    ) async throws {
        try await establishAuthenticatedTransport(auth: auth, keepAliveSeconds: keepAliveSeconds)
        await callbacks.onStatus("Connected")
    }

    /// Connects, authenticates, allocates a PTY, and starts an interactive login shell.
    func connect(
        auth: SSHAuthConfiguration,
        initialCols: Int,
        initialRows: Int,
        keepAliveSeconds: Int = 30
    ) async throws {
        try await establishAuthenticatedTransport(auth: auth, keepAliveSeconds: keepAliveSeconds)
        if isClosed {
            throw SSHClientError.disconnected("Cancelled")
        }

        await callbacks.onStatus("Opening interactive shell (\(terminalType))...")
        try await openInteractiveShell(cols: initialCols, rows: initialRows)

        await callbacks.onStatus("Connected")
    }

    private func establishAuthenticatedTransport(
        auth: SSHAuthConfiguration,
        keepAliveSeconds: Int
    ) async throws {
        guard port >= 1, port <= 65535 else {
            throw SSHClientError.invalidPort
        }
        if isClosed {
            throw SSHClientError.disconnected("Cancelled")
        }

        await callbacks.onStatus("Connecting to \(host):\(port)...")

        let privateKey = try await Self.buildPrivateKey(from: auth)
        if isClosed {
            throw SSHClientError.disconnected("Cancelled")
        }
        let hostKeyDelegate = HostKeyValidationDelegate(
            hostKeyIdentifier: hostKeyIdentifier,
            callbacks: callbacks
        )
        let userAuthDelegate = ClientUserAuthDelegate(
            host: host,
            auth: auth,
            privateKey: privateKey,
            callbacks: callbacks
        )

        let group = NIOTSEventLoopGroup.singleton
        let authPromise = group.next().makePromise(of: Void.self)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = 15
        if keepAliveSeconds > 0 {
            tcpOptions.enableKeepalive = true
            tcpOptions.keepaliveIdle = keepAliveSeconds
        }

        let capturedCallbacks = self.callbacks
        let onTransportClosed: @Sendable (String?) -> Void = { [weak self] reason in
            Task { await self?.handleTransportClosed(reason: reason) }
        }

        let bootstrap = NIOTSConnectionBootstrap(group: group)
            .connectTimeout(.seconds(15))
            .tcpOptions(tcpOptions)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    let sshConfig = SSHClientConfiguration(
                        userAuthDelegate: userAuthDelegate,
                        serverAuthDelegate: hostKeyDelegate
                    )
                    let handler = NIOSSHHandler(
                        role: .client(sshConfig),
                        allocator: channel.allocator,
                        inboundChildChannelInitializer: nil
                    )
                    let lifecycleHandler = TransportLifecycleHandler(
                        authPromise: authPromise,
                        userAuthDelegate: userAuthDelegate,
                        callbacks: capturedCallbacks,
                        onTransportClosed: onTransportClosed
                    )

                    try channel.pipeline.syncOperations.addHandler(handler)
                    try channel.pipeline.syncOperations.addHandler(lifecycleHandler)
                }
            }

        let channel: any Channel
        do {
            channel = try await bootstrap.connect(host: host, port: port).get()
        } catch {
            authPromise.fail(error)
            if isClosed {
                throw SSHClientError.disconnected("Cancelled")
            }
            throw Self.mapError(error, authDelegate: userAuthDelegate)
        }

        // Publish the channel before the closed check so a disconnect that ran
        // while `connect` was in flight cannot leave this channel ownerless.
        self.parentChannel = channel
        if isClosed {
            await abandonOpenChannel(channel)
            throw SSHClientError.disconnected("Cancelled")
        }

        await callbacks.onStatus("Negotiating SSH encryption & authenticating as \(auth.username)...")

        do {
            try await authPromise.futureResult.get()
        } catch {
            let cancelled = isClosed
            isClosed = true
            hasNotifiedDisconnect = true
            try? await channel.close().get()
            self.parentChannel = nil
            if cancelled {
                throw SSHClientError.disconnected("Cancelled")
            }
            throw Self.mapError(error, authDelegate: userAuthDelegate)
        }

        if isClosed {
            await abandonOpenChannel(channel)
            throw SSHClientError.disconnected("Cancelled")
        }
    }

    /// Closes a channel acquired after `disconnect()` already ran (when `parentChannel` was still nil).
    private func abandonOpenChannel(_ channel: any Channel) async {
        if let parent = parentChannel, parent === channel {
            parentChannel = nil
        }
        try? await channel.close().get()
    }

    // MARK: - Interactive Shell & Multiplexed Subsystem Channels

    private func openInteractiveShell(cols: Int, rows: Int) async throws {
        let outputCallback = callbacks.onOutput
        let (childChannel, sessionHandler, consumerTask) = try await openSessionChildChannel(
            forwardStdErr: true,
            onData: outputCallback,
            onClose: { [weak self] in
                await self?.handlePrimaryShellClosed()
            }
        )

        channels[primaryShellChannelID] = childChannel
        consumerTasks[primaryShellChannelID] = consumerTask

        let ptyRequest = SSHChannelRequestEvent.PseudoTerminalRequest(
            wantReply: true,
            term: terminalType,
            terminalCharacterWidth: max(20, cols),
            terminalRowHeight: max(5, rows),
            terminalPixelWidth: 0,
            terminalPixelHeight: 0,
            terminalModes: SSHTerminalModes([:])
        )
        try await sendChannelRequest(
            ptyRequest,
            on: childChannel,
            handler: sessionHandler,
            failureMessage: "Server rejected pty-req request."
        )

        let shellRequest = SSHChannelRequestEvent.ShellRequest(wantReply: true)
        try await sendChannelRequest(
            shellRequest,
            on: childChannel,
            handler: sessionHandler,
            failureMessage: "Server rejected shell request."
        )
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

        let (childChannel, sessionHandler, consumerTask) = try await openSessionChildChannel(
            forwardStdErr: false,
            onData: onData,
            onClose: { [weak self] in
                await self?.removeTrackedChannel(localID)
                await onClose()
            }
        )

        channels[localID] = childChannel
        consumerTasks[localID] = consumerTask

        do {
            let subsystemRequest = SSHChannelRequestEvent.SubsystemRequest(
                subsystem: subsystem,
                wantReply: true
            )
            try await sendChannelRequest(
                subsystemRequest,
                on: childChannel,
                handler: sessionHandler,
                failureMessage: "Server rejected '\(subsystem)' subsystem request (is SFTP enabled on the server?)."
            )
        } catch {
            channels.removeValue(forKey: localID)
            consumerTasks.removeValue(forKey: localID)?.cancel()
            childChannel.close(promise: nil)
            throw error
        }

        return localID
    }

    func sendChannelData(_ data: Data, on localID: UInt32) async throws {
        guard !isClosed else {
            throw SSHClientError.disconnected("SSH transport is closed.")
        }
        guard !data.isEmpty else { return }
        guard let channel = channels[localID], channel.isActive else {
            throw SSHClientError.disconnected("SSH channel closed.")
        }

        let eventLoop = channel.eventLoop
        try await eventLoop.flatSubmit {
            var buffer = channel.allocator.buffer(capacity: data.count)
            buffer.writeBytes(data)
            let payload = SSHChannelData(type: .channel, data: .byteBuffer(buffer))
            return channel.writeAndFlush(payload)
        }.get()
    }

    func closeChannel(_ localID: UInt32) async {
        guard let channel = channels.removeValue(forKey: localID) else { return }
        try? await channel.close().get()
        consumerTasks.removeValue(forKey: localID)?.cancel()
    }

    func sendData(_ data: Data) async {
        guard !isClosed, !data.isEmpty else { return }
        do {
            try await sendChannelData(data, on: primaryShellChannelID)
        } catch {
            await handleTransportClosed(reason: error.localizedDescription)
        }
    }

    func resizeTerminal(cols: Int, rows: Int) async {
        guard !isClosed, let shellChannel = channels[primaryShellChannelID], shellChannel.isActive else {
            return
        }
        let resizeEvent = SSHChannelRequestEvent.WindowChangeRequest(
            terminalCharacterWidth: max(20, cols),
            terminalRowHeight: max(5, rows),
            terminalPixelWidth: 0,
            terminalPixelHeight: 0
        )
        shellChannel.eventLoop.execute {
            shellChannel.triggerUserOutboundEvent(resizeEvent, promise: nil)
        }
    }

    func disconnect(reason: String? = nil) async {
        guard !isClosed else { return }
        isClosed = true

        let openChannels = Array(channels.values)
        channels.removeAll()
        for ch in openChannels {
            ch.close(promise: nil)
        }

        for task in consumerTasks.values {
            task.cancel()
        }
        consumerTasks.removeAll()

        if let parent = parentChannel {
            parentChannel = nil
            try? await parent.close().get()
        }

        await notifyDisconnectOnce(reason: reason)
    }

    // MARK: - Internal Helpers

    private func openSessionChildChannel(
        forwardStdErr: Bool,
        onData: @escaping @Sendable (Data) async -> Void,
        onClose: @escaping @Sendable () async -> Void
    ) async throws -> (any Channel, SessionChannelHandler, Task<Void, Never>) {
        guard !isClosed, let parentChannel else {
            throw SSHClientError.disconnected("SSH transport is not connected.")
        }

        // Strict FIFO AsyncStream guarantees ordered delivery from NIO EventLoop into async consumers (Shell / SFTP)
        let (dataStream, continuation) = AsyncStream.makeStream(of: Data.self)
        let consumerTask = Task {
            for await chunk in dataStream {
                await onData(chunk)
            }
            await onClose()
        }

        let sessionHandler = SessionChannelHandler(
            forwardStdErr: forwardStdErr,
            continuation: continuation
        )

        let promise = parentChannel.eventLoop.makePromise(of: (any Channel).self)
        parentChannel.eventLoop.execute {
            do {
                let handler = try parentChannel.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
                handler.createChannel(promise, channelType: .session) { childChannel, channelType in
                    guard channelType == .session else {
                        return childChannel.eventLoop.makeFailedFuture(
                            SSHClientError.channelOpenFailed("Unexpected SSH channel type.")
                        )
                    }
                    return childChannel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).flatMap {
                        childChannel.eventLoop.makeCompletedFuture {
                            try childChannel.pipeline.syncOperations.addHandler(sessionHandler)
                        }
                    }
                }
            } catch {
                promise.fail(error)
            }
        }

        do {
            let childChannel = try await promise.futureResult.get()
            return (childChannel, sessionHandler, consumerTask)
        } catch {
            continuation.finish()
            consumerTask.cancel()
            throw SSHClientError.channelOpenFailed(error.localizedDescription)
        }
    }

    private func sendChannelRequest<Event: Sendable>(
        _ event: Event,
        on channel: any Channel,
        handler: SessionChannelHandler,
        failureMessage: String
    ) async throws {
        let replyPromise = channel.eventLoop.makePromise(of: Void.self)
        channel.eventLoop.execute {
            handler.enqueueReplyPromise(replyPromise, failureMessage: failureMessage)
            channel.triggerUserOutboundEvent(event, promise: nil)
        }
        try await replyPromise.futureResult.get()
    }

    private func removeTrackedChannel(_ localID: UInt32) {
        channels.removeValue(forKey: localID)
        consumerTasks.removeValue(forKey: localID)
    }

    private func handlePrimaryShellClosed() async {
        channels.removeValue(forKey: primaryShellChannelID)
        consumerTasks.removeValue(forKey: primaryShellChannelID)
        guard !isClosed else { return }
        await handleTransportClosed(reason: "Remote shell closed the session.")
    }

    private func handleTransportClosed(reason: String?) async {
        guard !isClosed else {
            await notifyDisconnectOnce(reason: reason)
            return
        }
        isClosed = true

        let openChannels = Array(channels.values)
        channels.removeAll()
        for ch in openChannels {
            ch.close(promise: nil)
        }

        for task in consumerTasks.values {
            task.cancel()
        }
        consumerTasks.removeAll()

        if let parent = parentChannel {
            parentChannel = nil
            parent.close(promise: nil)
        }

        await notifyDisconnectOnce(reason: reason)
    }

    private func notifyDisconnectOnce(reason: String?) async {
        guard !hasNotifiedDisconnect else { return }
        hasNotifiedDisconnect = true
        await callbacks.onDisconnect(reason)
    }

    private static func buildPrivateKey(from auth: SSHAuthConfiguration) async throws -> NIOSSHPrivateKey? {
        guard auth.preferredMethod == .ed25519Key || auth.preferredMethod == .passwordAndKey else {
            return nil
        }

        if let enclaveRep = auth.secureEnclaveP256KeyRepresentation {
            if auth.secureEnclaveRequiresUserPresence {
                // Evaluate Face ID / passcode on the main actor and bind that LAContext
                // to the key. Signing later on the NIO event loop then does not present UI.
                return try await authenticatedSecureEnclaveKey(dataRepresentation: enclaveRep)
            }
            let enclaveKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: enclaveRep)
            return NIOSSHPrivateKey(secureEnclaveP256Key: enclaveKey)
        }

        if let rawEd25519 = auth.ed25519PrivateKeyRaw {
            let ed25519Key = try Curve25519.Signing.PrivateKey(rawRepresentation: rawEd25519)
            return NIOSSHPrivateKey(ed25519Key: ed25519Key)
        }

        return nil
    }

    @MainActor
    private static func authenticatedSecureEnclaveKey(dataRepresentation: Data) async throws -> NIOSSHPrivateKey {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        // Touch ID consults this window when the signature happens a moment later on the NIO loop.
        // Face ID and passcode use the evaluated context passed into the Secure Enclave key.
        context.touchIDAuthenticationAllowableReuseDuration = 60

        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            throw SSHClientError.authenticationFailed(
                policyError?.localizedDescription
                    ?? "Device authentication is not available for this Secure Enclave key."
            )
        }

        let approved: Bool
        do {
            approved = try await context.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: "Authorize CoffeeSSH to sign in with your Secure Enclave key."
            )
        } catch {
            throw SSHClientError.authenticationFailed(error.localizedDescription)
        }
        guard approved else {
            throw SSHClientError.authenticationFailed("Secure Enclave authentication was cancelled.")
        }

        let enclaveKey = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: dataRepresentation,
            authenticationContext: context
        )
        return NIOSSHPrivateKey(secureEnclaveP256Key: enclaveKey)
    }

    private static func mapError(_ error: Error, authDelegate: ClientUserAuthDelegate) -> SSHClientError {
        if let clientErr = error as? SSHClientError {
            return clientErr
        }

        if let sshErr = error as? NIOSSHError {
            switch sshErr.type {
            case .keyExchangeNegotiationFailure:
                return .algorithmNegotiationFailed(
                    "Server must support Curve25519/ECDH key exchange, AES-GCM encryption, and an Ed25519 or ECDSA host key."
                )
            case .invalidHostKeyForKeyExchange:
                return .hostKeyRejected
            default:
                return .protocolError(sshErr.description)
            }
        }

        // Only an unfinished authentication may be explained by the delegate's detail.
        // A detail recorded before success must not relabel a later network drop.
        if !authDelegate.authenticationSucceeded, let detail = authDelegate.failureDetail {
            return .authenticationFailed(detail)
        }

        return .connectionFailed(error.localizedDescription)
    }
}

// MARK: - SwiftNIO Supporting Types (Nonisolated for EventLoop Execution)

/// Validates server host keys via CoffeeSSH's TOFU Known Hosts callback using Apple `NIOSSHPublicKey`.
private nonisolated final class HostKeyValidationDelegate: NIOSSHClientServerAuthenticationDelegate, @unchecked Sendable {
    private let hostKeyIdentifier: String
    private let callbacks: SSHClientCallbacks

    init(hostKeyIdentifier: String, callbacks: SSHClientCallbacks) {
        self.hostKeyIdentifier = hostKeyIdentifier
        self.callbacks = callbacks
    }

    func validateHostKey(
        hostKey: NIOSSHPublicKey,
        validationCompletePromise: EventLoopPromise<Void>
    ) {
        let formatted = SSHWireCodec.formatOpenSSHPublicKey(hostKey)
        guard !formatted.rawBase64.isEmpty else {
            validationCompletePromise.fail(SSHClientError.protocolError("Server presented an invalid host key."))
            return
        }

        let challenge = SSHHostKeyChallenge(
            hostIdentifier: hostKeyIdentifier,
            algorithm: formatted.algorithm,
            fingerprintSHA256: formatted.fingerprint,
            rawPublicKeyBase64: formatted.rawBase64
        )

        Task {
            await callbacks.onStatus("Verifying host key (\(formatted.fingerprint))...")
            switch await callbacks.onVerifyHostKey(challenge) {
            case .accept:
                validationCompletePromise.succeed(())
            case .reject:
                validationCompletePromise.fail(SSHClientError.hostKeyRejected)
            case .unavailable(let reason):
                validationCompletePromise.fail(SSHClientError.knownHostsUnavailable(reason))
            }
        }
    }
}

/// Drives client user authentication strictly respecting the identity's configured auth method
/// (never silently downgrading a key-only identity to password auth).
private nonisolated final class ClientUserAuthDelegate: NIOSSHClientUserAuthenticationDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private let host: String
    private let auth: SSHAuthConfiguration
    private let privateKey: NIOSSHPrivateKey?
    private let callbacks: SSHClientCallbacks

    private var triedPublicKey = false
    private var triedPassword = false
    private var _failureDetail: String?
    private var _authenticationSucceeded = false

    var failureDetail: String? {
        lock.lock()
        defer { lock.unlock() }
        return _failureDetail
    }

    var authenticationSucceeded: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _authenticationSucceeded
    }

    func markAuthenticationSucceeded() {
        lock.lock()
        _authenticationSucceeded = true
        _failureDetail = nil
        lock.unlock()
    }

    init(
        host: String,
        auth: SSHAuthConfiguration,
        privateKey: NIOSSHPrivateKey?,
        callbacks: SSHClientCallbacks
    ) {
        self.host = host
        self.auth = auth
        self.privateKey = privateKey
        self.callbacks = callbacks
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        lock.lock()

        // 1. Public key authentication (when configured and available)
        if !triedPublicKey,
           auth.preferredMethod == .ed25519Key || auth.preferredMethod == .passwordAndKey {
            if let key = privateKey {
                if availableMethods.contains(.publicKey) {
                    triedPublicKey = true
                    lock.unlock()
                    nextChallengePromise.succeed(
                        NIOSSHUserAuthenticationOffer(
                            username: auth.username,
                            serviceName: "",
                            offer: .privateKey(.init(privateKey: key))
                        )
                    )
                    return
                } else {
                    triedPublicKey = true
                    // A key+password identity can still authenticate. Don't record a terminal
                    // failure that would later mask a network error.
                    if auth.preferredMethod == .ed25519Key {
                        _failureDetail = "Server does not accept public key authentication."
                        lock.unlock()
                        nextChallengePromise.succeed(nil)
                        return
                    }
                }
            } else if auth.preferredMethod == .ed25519Key {
                _failureDetail = "No SSH private key is configured for this identity."
                lock.unlock()
                nextChallengePromise.succeed(nil)
                return
            }
        }

        // 2. Enforce strict key-only policy: do NOT fall back to password auth
        if auth.preferredMethod == .ed25519Key {
            if _failureDetail == nil {
                _failureDetail = "Server rejected the SSH public key."
            }
            lock.unlock()
            nextChallengePromise.succeed(nil)
            return
        }

        // 3. Password authentication (for `.password` or `.passwordAndKey`)
        if !triedPassword {
            guard availableMethods.contains(.password) else {
                _failureDetail = "Server does not accept password authentication (enable PasswordAuthentication or use an Ed25519/ECDSA SSH key)."
                lock.unlock()
                nextChallengePromise.succeed(nil)
                return
            }

            triedPassword = true
            let storedPassword = auth.password
            let username = auth.username
            let targetHost = host
            let cbs = callbacks
            lock.unlock()

            if let storedPassword, !storedPassword.isEmpty {
                nextChallengePromise.succeed(
                    NIOSSHUserAuthenticationOffer(
                        username: username,
                        serviceName: "",
                        offer: .password(.init(password: storedPassword))
                    )
                )
            } else {
                Task {
                    if let entered = await cbs.onRequestPassword(username, targetHost) {
                        nextChallengePromise.succeed(
                            NIOSSHUserAuthenticationOffer(
                                username: username,
                                serviceName: "",
                                offer: .password(.init(password: entered))
                            )
                        )
                    } else {
                        self.setFailureDetail("Password authentication cancelled.")
                        nextChallengePromise.succeed(nil)
                    }
                }
            }
            return
        }

        if _failureDetail == nil {
            _failureDetail = "Invalid credentials or unsupported authentication method."
        }
        lock.unlock()
        nextChallengePromise.succeed(nil)
    }

    private func setFailureDetail(_ message: String) {
        lock.lock()
        _failureDetail = message
        lock.unlock()
    }
}

/// Observes parent SSH connection events (`UserAuthSuccessEvent`, login banners, errors, and close).
private nonisolated final class TransportLifecycleHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = Any

    private var authPromise: EventLoopPromise<Void>?
    private let userAuthDelegate: ClientUserAuthDelegate
    private let callbacks: SSHClientCallbacks
    private let onTransportClosed: @Sendable (String?) -> Void
    private var lastError: Error?

    init(
        authPromise: EventLoopPromise<Void>,
        userAuthDelegate: ClientUserAuthDelegate,
        callbacks: SSHClientCallbacks,
        onTransportClosed: @escaping @Sendable (String?) -> Void
    ) {
        self.authPromise = authPromise
        self.userAuthDelegate = userAuthDelegate
        self.callbacks = callbacks
        self.onTransportClosed = onTransportClosed
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent {
            userAuthDelegate.markAuthenticationSucceeded()
            if let promise = authPromise {
                authPromise = nil
                promise.succeed(())
            }
            return
        }

        if let banner = event as? NIOUserAuthBannerEvent, !banner.message.isEmpty {
            let bannerData = Data(banner.message.utf8)
            let onOutput = callbacks.onOutput
            Task { await onOutput(bannerData) }
            return
        }

        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        lastError = error
        if let promise = authPromise {
            authPromise = nil
            promise.fail(error)
        }
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        let failureError: Error
        if let lastError {
            failureError = lastError
        } else if authPromise != nil,
                  !userAuthDelegate.authenticationSucceeded,
                  let detail = userAuthDelegate.failureDetail {
            failureError = SSHClientError.authenticationFailed(detail)
        } else {
            failureError = SSHClientError.disconnected("Remote host closed the connection.")
        }

        if let promise = authPromise {
            authPromise = nil
            promise.fail(failureError)
        } else {
            onTransportClosed(failureError.localizedDescription)
        }

        context.fireChannelInactive()
    }
}

/// Handles inbound data and channel-request replies on a multiplexed `.session` child channel.
/// Yields data synchronously into a FIFO `AsyncStream` to guarantee strict packet ordering.
private nonisolated final class SessionChannelHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = SSHChannelData

    private let forwardStdErr: Bool
    private let continuation: AsyncStream<Data>.Continuation

    private var pendingReplies: [(promise: EventLoopPromise<Void>, failureMessage: String)] = []
    private var didFinishStream = false

    init(
        forwardStdErr: Bool,
        continuation: AsyncStream<Data>.Continuation
    ) {
        self.forwardStdErr = forwardStdErr
        self.continuation = continuation
    }

    func enqueueReplyPromise(_ promise: EventLoopPromise<Void>, failureMessage: String) {
        pendingReplies.append((promise, failureMessage))
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let channelData = unwrapInboundIn(data)
        guard case .byteBuffer(let buffer) = channelData.data else {
            return
        }

        let shouldForward: Bool
        switch channelData.type {
        case .channel:
            shouldForward = true
        case .stdErr:
            shouldForward = forwardStdErr
        default:
            shouldForward = false
        }

        guard shouldForward, buffer.readableBytes > 0 else { return }
        continuation.yield(Data(buffer.readableBytesView))
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is ChannelSuccessEvent {
            if !pendingReplies.isEmpty {
                let next = pendingReplies.removeFirst()
                next.promise.succeed(())
            }
            return
        }

        if event is ChannelFailureEvent {
            if !pendingReplies.isEmpty {
                let next = pendingReplies.removeFirst()
                next.promise.fail(SSHClientError.channelOpenFailed(next.failureMessage))
            }
            return
        }

        if let channelEvent = event as? ChannelEvent, channelEvent == .inputClosed {
            context.close(promise: nil)
            return
        }

        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        failPendingReplies(with: error)
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        failPendingReplies(with: SSHClientError.disconnected("SSH session channel closed."))
        if !didFinishStream {
            didFinishStream = true
            continuation.finish()
        }
        context.fireChannelInactive()
    }

    private func failPendingReplies(with error: Error) {
        let replies = pendingReplies
        pendingReplies.removeAll()
        for entry in replies {
            entry.promise.fail(error)
        }
    }
}
