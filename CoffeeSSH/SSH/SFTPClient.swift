import Foundation

// MARK: - SFTP Data Models

nonisolated struct SFTPFileItem: Identifiable, Hashable, Sendable {
    var id: String { fullPath }
    let name: String
    let fullPath: String
    let isDirectory: Bool
    let isSymlink: Bool
    let size: UInt64
    let permissions: UInt32
    let modifiedAt: Date?

    var isHidden: Bool {
        name.hasPrefix(".")
    }

    var fileExtension: String {
        (name as NSString).pathExtension.lowercased()
    }

    var formattedPermissions: String {
        let typeChar: Character
        if isDirectory {
            typeChar = "d"
        } else if isSymlink {
            typeChar = "l"
        } else {
            typeChar = "-"
        }
        let bits: [(UInt32, Character)] = [
            (0o400, "r"), (0o200, "w"), (0o100, "x"),
            (0o040, "r"), (0o020, "w"), (0o010, "x"),
            (0o004, "r"), (0o002, "w"), (0o001, "x")
        ]
        var result = String(typeChar)
        for (mask, ch) in bits {
            result.append((permissions & mask) != 0 ? ch : "-")
        }
        return result
    }

    var formattedSize: String {
        if isDirectory { return "Folder" }
        return ByteCountFormatter.string(fromByteCount: Int64(clamping: size), countStyle: .file)
    }

    var isLikelyTextEditable: Bool {
        guard !isDirectory else { return false }
        let textExtensions: Set<String> = [
            "txt", "md", "json", "yml", "yaml", "toml", "ini", "cfg", "conf",
            "env", "sh", "bash", "zsh", "py", "rb", "js", "ts", "tsx", "jsx",
            "swift", "go", "rs", "c", "h", "cpp", "hpp", "java", "kt", "html",
            "css", "xml", "sql", "log", "csv", "service", "dockerfile", "gitignore",
            "pub", "authorized_keys", "hosts", "fstab", "php", "pl"
        ]
        if textExtensions.contains(fileExtension) { return true }
        let knownNames: Set<String> = [
            "dockerfile", "makefile", "readme", "license", "authorized_keys",
            "known_hosts", "config", ".bashrc", ".zshrc", ".profile", ".env",
            "hosts", "syslog", "nginx.conf"
        ]
        return knownNames.contains(name.lowercased())
    }

    var iconName: String {
        if isDirectory { return "folder.fill" }
        if isSymlink { return "link" }
        switch fileExtension {
        case "sh", "bash", "zsh", "py", "swift", "js", "ts", "go", "rs", "c", "cpp", "java", "rb", "php":
            return "doc.text.fill"
        case "json", "yml", "yaml", "toml", "xml", "conf", "cfg", "ini", "env":
            return "gearshape.2.fill"
        case "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar":
            return "doc.zipper"
        case "png", "jpg", "jpeg", "gif", "webp", "svg", "heic":
            return "photo.fill"
        case "pdf":
            return "doc.richtext.fill"
        case "log":
            return "text.alignleft"
        case "pem", "key", "pub", "crt", "cer":
            return "key.fill"
        default:
            return (permissions & 0o111) != 0 ? "terminal.fill" : "doc.fill"
        }
    }
}

nonisolated enum SFTPError: LocalizedError {
    case notInitialized
    case unexpectedPacket(UInt8)
    case serverStatus(code: UInt32, message: String)
    case channelClosed
    case invalidPath(String)

    var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "SFTP session is not initialized."
        case .unexpectedPacket(let type):
            return "Unexpected SFTP packet type (\(type))."
        case .serverStatus(let code, let message):
            let friendly: String
            switch code {
            case 2: friendly = "No such file or directory"
            case 3: friendly = "Permission denied"
            case 4: friendly = "Operation failed"
            case 8: friendly = "Operation not supported by server"
            default: friendly = "SFTP error \(code)"
            }
            return message.isEmpty ? friendly : "\(friendly): \(message)"
        case .channelClosed:
            return "SFTP channel closed."
        case .invalidPath(let path):
            return "Invalid remote path: \(path)"
        }
    }
}

// MARK: - SFTP Backend Protocol

nonisolated protocol SFTPBackend: Sendable {
    func initialize() async throws
    func realPath(_ path: String) async throws -> String
    func listDirectory(_ path: String) async throws -> [SFTPFileItem]
    func readFile(_ path: String, expectedSize: UInt64?, onProgress: @Sendable (Int64, Int64?) async -> Void) async throws -> Data
    func writeFile(_ path: String, data: Data, onProgress: @Sendable (Int64, Int64) async -> Void) async throws
    func makeDirectory(_ path: String) async throws
    func removeFile(_ path: String) async throws
    func removeDirectory(_ path: String) async throws
    func rename(from oldPath: String, to newPath: String) async throws
    func close() async
}

// MARK: - SFTP v3 Packet Constants

private nonisolated enum SFTPPacketType: UInt8 {
    case initRequest = 1
    case version = 2
    case open = 3
    case close = 4
    case read = 5
    case write = 6
    case lstat = 7
    case fstat = 8
    case setstat = 9
    case opendir = 11
    case readdir = 12
    case remove = 13
    case mkdir = 14
    case rmdir = 15
    case realpath = 16
    case stat = 17
    case rename = 18
    case status = 101
    case handle = 102
    case data = 103
    case name = 104
    case attrs = 105
}

private nonisolated enum SFTPStatusCode {
    static let ok: UInt32 = 0
    static let eof: UInt32 = 1
}

private nonisolated enum SFTPOpenFlags {
    static let read: UInt32 = 0x0000_0001
    static let write: UInt32 = 0x0000_0002
    static let append: UInt32 = 0x0000_0004
    static let create: UInt32 = 0x0000_0008
    static let truncate: UInt32 = 0x0000_0010
}

private nonisolated enum SFTPAttrFlags {
    static let size: UInt32 = 0x0000_0001
    static let uidGid: UInt32 = 0x0000_0002
    static let permissions: UInt32 = 0x0000_0004
    static let acModTime: UInt32 = 0x0000_0008
    static let extended: UInt32 = 0x8000_0000
}

// MARK: - Real SFTP v3 Client Actor (Multiplexed over SSHClient)

/// Pure-Swift SFTP v3 client operating over a multiplexed `"sftp"` SSH subsystem channel.
actor SFTPClient: SFTPBackend {
    private let sshClient: SSHClient
    private let ownsSSHClient: Bool

    private var channelID: UInt32?
    private var nextRequestID: UInt32 = 1
    private var isClosed = false

    // Buffered SFTP stream framing
    private var incomingBuffer = Data()
    private var pendingVersionContinuation: CheckedContinuation<Data, Error>?
    private var pendingRequests: [UInt32: CheckedContinuation<Data, Error>] = [:]

    init(sshClient: SSHClient, ownsSSHClient: Bool) {
        self.sshClient = sshClient
        self.ownsSSHClient = ownsSSHClient
    }

    func initialize() async throws {
        let id = try await sshClient.openSubsystemChannel(
            subsystem: "sftp",
            onData: { [weak self] data in
                await self?.ingestChannelData(data)
            },
            onClose: { [weak self] in
                await self?.handleChannelClosed()
            }
        )
        self.channelID = id

        // Send SSH_FXP_INIT (version 3)
        var payload = SSHBufferWriter()
        payload.writeByte(SFTPPacketType.initRequest.rawValue)
        payload.writeUInt32(3)

        let versionPacket: Data = try await withCheckedThrowingContinuation { continuation in
            pendingVersionContinuation = continuation
            Task {
                do {
                    try await self.sendFramedSFTPPacket(payload.data)
                } catch {
                    if let cont = self.pendingVersionContinuation {
                        self.pendingVersionContinuation = nil
                        cont.resume(throwing: error)
                    }
                }
            }
        }

        guard versionPacket.first == SFTPPacketType.version.rawValue else {
            throw SFTPError.unexpectedPacket(versionPacket.first ?? 0)
        }
    }

    func realPath(_ path: String) async throws -> String {
        let reqID = allocateRequestID()
        var writer = SSHBufferWriter()
        writer.writeByte(SFTPPacketType.realpath.rawValue)
        writer.writeUInt32(reqID)
        writer.writeString(path)

        let response = try await sendRequest(id: reqID, payload: writer.data)
        var reader = SSHBufferReader(response)
        let type = try reader.readByte()
        _ = try reader.readUInt32()

        if type == SFTPPacketType.status.rawValue {
            throw try parseStatusError(&reader)
        }
        guard type == SFTPPacketType.name.rawValue else {
            throw SFTPError.unexpectedPacket(type)
        }
        let count = try reader.readUInt32()
        guard count >= 1 else { throw SFTPError.invalidPath(path) }
        return try reader.readString()
    }

    func listDirectory(_ path: String) async throws -> [SFTPFileItem] {
        // 1. OPENDIR
        let openReqID = allocateRequestID()
        var openWriter = SSHBufferWriter()
        openWriter.writeByte(SFTPPacketType.opendir.rawValue)
        openWriter.writeUInt32(openReqID)
        openWriter.writeString(path)

        let openResp = try await sendRequest(id: openReqID, payload: openWriter.data)
        let dirHandle = try parseHandleResponse(openResp)

        defer {
            Task { await self.closeHandle(dirHandle) }
        }

        // 2. READDIR loop until SSH_FX_EOF
        var items: [SFTPFileItem] = []
        let cleanDir = path == "/" ? "" : (path.hasSuffix("/") ? String(path.dropLast()) : path)

        while true {
            let readReqID = allocateRequestID()
            var readWriter = SSHBufferWriter()
            readWriter.writeByte(SFTPPacketType.readdir.rawValue)
            readWriter.writeUInt32(readReqID)
            readWriter.writeString(dirHandle)

            let resp = try await sendRequest(id: readReqID, payload: readWriter.data)
            var reader = SSHBufferReader(resp)
            let type = try reader.readByte()
            _ = try reader.readUInt32()

            if type == SFTPPacketType.status.rawValue {
                let code = try reader.readUInt32()
                if code == SFTPStatusCode.eof {
                    break
                }
                let msg = (try? reader.readString()) ?? ""
                throw SFTPError.serverStatus(code: code, message: msg)
            }

            guard type == SFTPPacketType.name.rawValue else {
                throw SFTPError.unexpectedPacket(type)
            }

            let count = try reader.readUInt32()
            for _ in 0..<count {
                let filename = try reader.readString()
                let longname = try reader.readString()
                let attrs = try parseAttrs(&reader)

                if filename == "." || filename == ".." || filename.contains("/") || filename.contains("\0") {
                    continue
                }

                let fullPath = cleanDir.isEmpty ? "/\(filename)" : "\(cleanDir)/\(filename)"
                let fileTypeBits = attrs.permissions & 0o170000
                let isDir: Bool
                let isLink: Bool
                if fileTypeBits != 0 {
                    isDir = (fileTypeBits == 0o040000)
                    isLink = (fileTypeBits == 0o120000)
                } else {
                    isDir = longname.hasPrefix("d")
                    isLink = longname.hasPrefix("l")
                }

                items.append(
                    SFTPFileItem(
                        name: filename,
                        fullPath: fullPath,
                        isDirectory: isDir,
                        isSymlink: isLink,
                        size: attrs.size,
                        permissions: attrs.permissions,
                        modifiedAt: attrs.modifiedAt
                    )
                )
            }
        }

        return items
    }

    func readFile(
        _ path: String,
        expectedSize: UInt64?,
        onProgress: @Sendable (Int64, Int64?) async -> Void
    ) async throws -> Data {
        // 1. OPEN for reading
        let openReqID = allocateRequestID()
        var openWriter = SSHBufferWriter()
        openWriter.writeByte(SFTPPacketType.open.rawValue)
        openWriter.writeUInt32(openReqID)
        openWriter.writeString(path)
        openWriter.writeUInt32(SFTPOpenFlags.read)
        openWriter.writeUInt32(0) // empty ATTRS flags

        let openResp = try await sendRequest(id: openReqID, payload: openWriter.data)
        let handle = try parseHandleResponse(openResp)

        defer {
            Task { await self.closeHandle(handle) }
        }

        var result = Data()
        if let expectedSize, expectedSize < 50_000_000 {
            result.reserveCapacity(Int(expectedSize))
        }

        var offset: UInt64 = 0
        let chunkSize: UInt32 = 32_768
        let totalSigned = expectedSize.map { Int64(clamping: $0) }

        while true {
            let reqID = allocateRequestID()
            var readWriter = SSHBufferWriter()
            readWriter.writeByte(SFTPPacketType.read.rawValue)
            readWriter.writeUInt32(reqID)
            readWriter.writeString(handle)
            writeUInt64(&readWriter, offset)
            readWriter.writeUInt32(chunkSize)

            let resp = try await sendRequest(id: reqID, payload: readWriter.data)
            var reader = SSHBufferReader(resp)
            let type = try reader.readByte()
            _ = try reader.readUInt32()

            if type == SFTPPacketType.status.rawValue {
                let code = try reader.readUInt32()
                if code == SFTPStatusCode.eof {
                    break
                }
                let msg = (try? reader.readString()) ?? ""
                throw SFTPError.serverStatus(code: code, message: msg)
            }

            guard type == SFTPPacketType.data.rawValue else {
                throw SFTPError.unexpectedPacket(type)
            }

            let chunk = try reader.readStringData()
            if chunk.isEmpty { break }
            guard result.count + chunk.count <= Self.maxInMemoryFileSize else {
                throw SFTPError.serverStatus(code: 4, message: "File exceeds maximum in-memory transfer limit (256 MB).")
            }
            result.append(chunk)
            offset += UInt64(chunk.count)
            await onProgress(Int64(clamping: offset), totalSigned)
        }

        return result
    }

    func writeFile(
        _ path: String,
        data: Data,
        onProgress: @Sendable (Int64, Int64) async -> Void
    ) async throws {
        // 1. OPEN for write + create + truncate
        let openReqID = allocateRequestID()
        var openWriter = SSHBufferWriter()
        openWriter.writeByte(SFTPPacketType.open.rawValue)
        openWriter.writeUInt32(openReqID)
        openWriter.writeString(path)
        openWriter.writeUInt32(SFTPOpenFlags.write | SFTPOpenFlags.create | SFTPOpenFlags.truncate)
        openWriter.writeUInt32(0) // empty ATTRS flags

        let openResp = try await sendRequest(id: openReqID, payload: openWriter.data)
        let handle = try parseHandleResponse(openResp)

        defer {
            Task { await self.closeHandle(handle) }
        }

        let total = Int64(data.count)
        let chunkSize = 32_768
        var offset = 0

        if data.isEmpty {
            await onProgress(0, 0)
            return
        }

        while offset < data.count {
            let end = min(data.count, offset + chunkSize)
            let chunk = Data(data[data.startIndex + offset ..< data.startIndex + end])

            let reqID = allocateRequestID()
            var writeWriter = SSHBufferWriter()
            writeWriter.writeByte(SFTPPacketType.write.rawValue)
            writeWriter.writeUInt32(reqID)
            writeWriter.writeString(handle)
            writeUInt64(&writeWriter, UInt64(offset))
            writeWriter.writeString(chunk)

            let resp = try await sendRequest(id: reqID, payload: writeWriter.data)
            try verifyStatusOK(resp)

            offset = end
            await onProgress(Int64(offset), total)
        }
    }

    func makeDirectory(_ path: String) async throws {
        let reqID = allocateRequestID()
        var writer = SSHBufferWriter()
        writer.writeByte(SFTPPacketType.mkdir.rawValue)
        writer.writeUInt32(reqID)
        writer.writeString(path)
        writer.writeUInt32(0) // default server umask permissions
        let resp = try await sendRequest(id: reqID, payload: writer.data)
        try verifyStatusOK(resp)
    }

    func removeFile(_ path: String) async throws {
        let reqID = allocateRequestID()
        var writer = SSHBufferWriter()
        writer.writeByte(SFTPPacketType.remove.rawValue)
        writer.writeUInt32(reqID)
        writer.writeString(path)
        let resp = try await sendRequest(id: reqID, payload: writer.data)
        try verifyStatusOK(resp)
    }

    func removeDirectory(_ path: String) async throws {
        let reqID = allocateRequestID()
        var writer = SSHBufferWriter()
        writer.writeByte(SFTPPacketType.rmdir.rawValue)
        writer.writeUInt32(reqID)
        writer.writeString(path)
        let resp = try await sendRequest(id: reqID, payload: writer.data)
        try verifyStatusOK(resp)
    }

    func rename(from oldPath: String, to newPath: String) async throws {
        let reqID = allocateRequestID()
        var writer = SSHBufferWriter()
        writer.writeByte(SFTPPacketType.rename.rawValue)
        writer.writeUInt32(reqID)
        writer.writeString(oldPath)
        writer.writeString(newPath)
        let resp = try await sendRequest(id: reqID, payload: writer.data)
        try verifyStatusOK(resp)
    }

    func close() async {
        guard !isClosed else { return }
        isClosed = true

        if let id = channelID {
            channelID = nil
            await sshClient.closeChannel(id)
        }
        failAllPending(SFTPError.channelClosed)
        if ownsSSHClient {
            await sshClient.disconnect(reason: "SFTP closed")
        }
    }

    // MARK: - Internal SFTP Framing & Parsing

    private func allocateRequestID() -> UInt32 {
        let id = nextRequestID
        nextRequestID &+= 1
        return id
    }

    private func sendFramedSFTPPacket(_ payload: Data) async throws {
        guard let channelID, !isClosed else {
            throw SFTPError.notInitialized
        }
        var framed = SSHBufferWriter()
        framed.writeUInt32(UInt32(payload.count))
        framed.writeRawBytes(payload)
        try await sshClient.sendChannelData(framed.data, on: channelID)
    }

    private func sendRequest(id: UInt32, payload: Data) async throws -> Data {
        guard !isClosed else { throw SFTPError.channelClosed }
        return try await withCheckedThrowingContinuation { continuation in
            pendingRequests[id] = continuation
            Task {
                do {
                    try await self.sendFramedSFTPPacket(payload)
                } catch {
                    if let cont = self.pendingRequests.removeValue(forKey: id) {
                        cont.resume(throwing: error)
                    }
                }
            }
        }
    }

    private func closeHandle(_ handle: Data) async {
        guard !isClosed else { return }
        let reqID = allocateRequestID()
        var writer = SSHBufferWriter()
        writer.writeByte(SFTPPacketType.close.rawValue)
        writer.writeUInt32(reqID)
        writer.writeString(handle)
        _ = try? await sendRequest(id: reqID, payload: writer.data)
    }

    private static let maxSFTPPacketLength: UInt32 = 4 * 1024 * 1024
    private static let maxInMemoryFileSize: Int = 256 * 1024 * 1024

    private func ingestChannelData(_ data: Data) {
        incomingBuffer.append(data)

        while incomingBuffer.count >= 4 {
            let lengthBytes = Data(incomingBuffer.prefix(4))
            var lenReader = SSHBufferReader(lengthBytes)
            guard let packetLen = try? lenReader.readUInt32() else { break }
            guard packetLen >= 1, packetLen <= Self.maxSFTPPacketLength else {
                incomingBuffer.removeAll()
                isClosed = true
                failAllPending(SFTPError.unexpectedPacket(0))
                if let id = channelID {
                    channelID = nil
                    Task { await self.sshClient.closeChannel(id) }
                }
                return
            }
            let totalNeeded = 4 + Int(packetLen)
            guard incomingBuffer.count >= totalNeeded else { break }

            let payload = Data(incomingBuffer[incomingBuffer.startIndex + 4 ..< incomingBuffer.startIndex + totalNeeded])
            incomingBuffer.removeFirst(totalNeeded)

            dispatchSFTPPacket(payload)
        }
    }

    private func dispatchSFTPPacket(_ packet: Data) {
        guard let typeByte = packet.first else { return }

        if typeByte == SFTPPacketType.version.rawValue {
            if let cont = pendingVersionContinuation {
                pendingVersionContinuation = nil
                cont.resume(returning: packet)
            }
            return
        }

        guard packet.count >= 5 else { return }
        var reader = SSHBufferReader(packet)
        _ = try? reader.readByte()
        if let reqID = try? reader.readUInt32(),
           let cont = pendingRequests.removeValue(forKey: reqID) {
            cont.resume(returning: packet)
        }
    }

    private func handleChannelClosed() {
        isClosed = true
        failAllPending(SFTPError.channelClosed)
    }

    private func failAllPending(_ error: Error) {
        if let cont = pendingVersionContinuation {
            pendingVersionContinuation = nil
            cont.resume(throwing: error)
        }
        for (_, cont) in pendingRequests {
            cont.resume(throwing: error)
        }
        pendingRequests.removeAll()
    }

    private func parseHandleResponse(_ packet: Data) throws -> Data {
        var reader = SSHBufferReader(packet)
        let type = try reader.readByte()
        _ = try reader.readUInt32()
        if type == SFTPPacketType.status.rawValue {
            throw try parseStatusError(&reader)
        }
        guard type == SFTPPacketType.handle.rawValue else {
            throw SFTPError.unexpectedPacket(type)
        }
        return try reader.readStringData()
    }

    private func verifyStatusOK(_ packet: Data) throws {
        var reader = SSHBufferReader(packet)
        let type = try reader.readByte()
        _ = try reader.readUInt32()
        guard type == SFTPPacketType.status.rawValue else {
            throw SFTPError.unexpectedPacket(type)
        }
        let code = try reader.readUInt32()
        if code != SFTPStatusCode.ok {
            let msg = (try? reader.readString()) ?? ""
            throw SFTPError.serverStatus(code: code, message: msg)
        }
    }

    private func parseStatusError(_ reader: inout SSHBufferReader) throws -> SFTPError {
        let code = try reader.readUInt32()
        let msg = (try? reader.readString()) ?? ""
        return .serverStatus(code: code, message: msg)
    }

    private struct ParsedAttrs {
        var size: UInt64 = 0
        var permissions: UInt32 = 0
        var modifiedAt: Date?
    }

    private func parseAttrs(_ reader: inout SSHBufferReader) throws -> ParsedAttrs {
        let flags = try reader.readUInt32()
        var attrs = ParsedAttrs()

        if (flags & SFTPAttrFlags.size) != 0 {
            let high = try reader.readUInt32()
            let low = try reader.readUInt32()
            attrs.size = (UInt64(high) << 32) | UInt64(low)
        }
        if (flags & SFTPAttrFlags.uidGid) != 0 {
            _ = try reader.readUInt32() // uid
            _ = try reader.readUInt32() // gid
        }
        if (flags & SFTPAttrFlags.permissions) != 0 {
            attrs.permissions = try reader.readUInt32()
        }
        if (flags & SFTPAttrFlags.acModTime) != 0 {
            _ = try reader.readUInt32() // atime
            let mtime = try reader.readUInt32()
            attrs.modifiedAt = Date(timeIntervalSince1970: TimeInterval(mtime))
        }
        if (flags & SFTPAttrFlags.extended) != 0 {
            let extCount = try reader.readUInt32()
            for _ in 0..<extCount {
                _ = try reader.readStringData()
                _ = try reader.readStringData()
            }
        }

        return attrs
    }

    private func writeUInt64(_ writer: inout SSHBufferWriter, _ value: UInt64) {
        writer.writeUInt32(UInt32((value >> 32) & 0xFFFF_FFFF))
        writer.writeUInt32(UInt32(value & 0xFFFF_FFFF))
    }
}

// MARK: - Interactive Demo SFTP Backend (for Local Sandbox)

actor DemoSFTPBackend: SFTPBackend {
    private struct Node {
        var isDirectory: Bool
        var content: Data
        var permissions: UInt32
        var modifiedAt: Date
    }

    private var nodes: [String: Node] = [:]

    init() {
        let now = Date()
        nodes = [
            "/": Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: now),
            "/home": Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: now),
            "/home/admin": Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: now),
            "/home/admin/.ssh": Node(isDirectory: true, content: Data(), permissions: 0o040700, modifiedAt: now),
            "/home/admin/.ssh/authorized_keys": Node(
                isDirectory: false,
                content: Data("# Add your CoffeeSSH Ed25519 public key here\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyExampleOnly admin@coffeessh\n".utf8),
                permissions: 0o100600,
                modifiedAt: now.addingTimeInterval(-86_400 * 3)
            ),
            "/home/admin/docker-compose.yml": Node(
                isDirectory: false,
                content: Data("""
                services:
                  proxy:
                    image: nginx:1.27-alpine
                    ports:
                      - "80:80"
                      - "443:443"
                    restart: unless-stopped

                  api:
                    image: ghcr.io/acme/api:latest
                    environment:
                      - LOG_LEVEL=info
                    restart: unless-stopped
                """.utf8),
                permissions: 0o100644,
                modifiedAt: now.addingTimeInterval(-3_600 * 5)
            ),
            "/home/admin/deploy.sh": Node(
                isDirectory: false,
                content: Data("""
                #!/usr/bin/env bash
                set -euo pipefail

                echo "Pulling latest containers..."
                docker compose pull
                docker compose up -d --remove-orphans
                echo "Deployment complete!"
                """.utf8),
                permissions: 0o100755,
                modifiedAt: now.addingTimeInterval(-86_400)
            ),
            "/home/admin/services": Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: now),
            "/home/admin/services/nginx.conf": Node(
                isDirectory: false,
                content: Data("""
                server {
                    listen 443 ssl http2;
                    server_name demo.coffeessh.local;

                    location / {
                        proxy_pass http://api:8080;
                    }
                }
                """.utf8),
                permissions: 0o100644,
                modifiedAt: now.addingTimeInterval(-7_200)
            ),
            "/var": Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: now),
            "/var/log": Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: now),
            "/var/log/syslog": Node(
                isDirectory: false,
                content: Data("""
                Nov 28 00:09:11 demo sshd[4821]: Accepted publickey for admin from 192.168.1.42 port 51204 ssh2: ED25519
                Nov 28 00:10:02 demo systemd[1]: Started Daily apt download activities.
                Nov 28 00:11:45 demo nginx[2204]: 200 GET /healthz (0.4ms)
                """.utf8),
                permissions: 0o100640,
                modifiedAt: now
            )
        ]
    }

    func initialize() async throws {}

    func realPath(_ path: String) async throws -> String {
        if path == "." || path.isEmpty || path == "~" {
            return "/home/admin"
        }
        return normalize(path)
    }

    func listDirectory(_ path: String) async throws -> [SFTPFileItem] {
        let dir = normalize(path)
        guard let dirNode = nodes[dir], dirNode.isDirectory else {
            throw SFTPError.serverStatus(code: 2, message: dir)
        }

        let prefix = dir == "/" ? "/" : "\(dir)/"
        var items: [SFTPFileItem] = []

        for (nodePath, node) in nodes where nodePath != dir && nodePath.hasPrefix(prefix) {
            let remainder = String(nodePath.dropFirst(prefix.count))
            if !remainder.contains("/") && !remainder.isEmpty {
                items.append(
                    SFTPFileItem(
                        name: remainder,
                        fullPath: nodePath,
                        isDirectory: node.isDirectory,
                        isSymlink: false,
                        size: UInt64(node.content.count),
                        permissions: node.permissions,
                        modifiedAt: node.modifiedAt
                    )
                )
            }
        }
        return items
    }

    func readFile(
        _ path: String,
        expectedSize: UInt64?,
        onProgress: @Sendable (Int64, Int64?) async -> Void
    ) async throws -> Data {
        let key = normalize(path)
        guard let node = nodes[key], !node.isDirectory else {
            throw SFTPError.serverStatus(code: 2, message: key)
        }
        let size = Int64(node.content.count)
        await onProgress(size, size)
        return node.content
    }

    func writeFile(
        _ path: String,
        data: Data,
        onProgress: @Sendable (Int64, Int64) async -> Void
    ) async throws {
        let key = normalize(path)
        let perms = nodes[key]?.permissions ?? 0o100644
        nodes[key] = Node(isDirectory: false, content: data, permissions: perms, modifiedAt: Date())
        let size = Int64(data.count)
        await onProgress(size, size)
    }

    func makeDirectory(_ path: String) async throws {
        let key = normalize(path)
        nodes[key] = Node(isDirectory: true, content: Data(), permissions: 0o040755, modifiedAt: Date())
    }

    func removeFile(_ path: String) async throws {
        let key = normalize(path)
        guard nodes.removeValue(forKey: key) != nil else {
            throw SFTPError.serverStatus(code: 2, message: key)
        }
    }

    func removeDirectory(_ path: String) async throws {
        let key = normalize(path)
        let prefix = "\(key)/"
        let hasChildren = nodes.keys.contains { $0.hasPrefix(prefix) }
        if hasChildren {
            throw SFTPError.serverStatus(code: 4, message: "Directory is not empty")
        }
        nodes.removeValue(forKey: key)
    }

    func rename(from oldPath: String, to newPath: String) async throws {
        let src = normalize(oldPath)
        let dst = normalize(newPath)
        guard let existing = nodes.removeValue(forKey: src) else {
            throw SFTPError.serverStatus(code: 2, message: src)
        }
        nodes[dst] = existing
        if existing.isDirectory {
            let oldPrefix = "\(src)/"
            let children = nodes.filter { $0.key.hasPrefix(oldPrefix) }
            for (childPath, childNode) in children {
                nodes.removeValue(forKey: childPath)
                let newChild = "\(dst)/" + childPath.dropFirst(oldPrefix.count)
                nodes[newChild] = childNode
            }
        }
    }

    func close() async {}

    private func normalize(_ path: String) -> String {
        let parts = path.split(separator: "/")
        var stack: [Substring] = []
        for part in parts {
            if part == "." || part.isEmpty { continue }
            if part == ".." {
                if !stack.isEmpty { stack.removeLast() }
            } else {
                stack.append(part)
            }
        }
        return "/" + stack.joined(separator: "/")
    }
}
