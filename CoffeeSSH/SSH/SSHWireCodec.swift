import CryptoKit
import Foundation

// MARK: - SSH Message Numbers (RFC 4250 - 4254, RFC 8308)

nonisolated enum SSHMessageType: UInt8, Sendable {
    case disconnect = 1
    case ignore = 2
    case unimplemented = 3
    case debug = 4
    case serviceRequest = 5
    case serviceAccept = 6
    case extInfo = 7
    case kexInit = 20
    case newKeys = 21
    case kexECDHInit = 30
    case kexECDHReply = 31
    case userAuthRequest = 50
    case userAuthFailure = 51
    case userAuthSuccess = 52
    case userAuthBanner = 53
    case userAuthInfoRequest = 60
    case userAuthInfoResponse = 61
    case globalRequest = 80
    case requestSuccess = 81
    case requestFailure = 82
    case channelOpen = 90
    case channelOpenConfirmation = 91
    case channelOpenFailure = 92
    case channelWindowAdjust = 93
    case channelData = 94
    case channelExtendedData = 95
    case channelEOF = 96
    case channelClose = 97
    case channelRequest = 98
    case channelSuccess = 99
    case channelFailure = 100
}

// MARK: - SSH Binary Buffer Writer

nonisolated struct SSHBufferWriter: Sendable {
    private(set) var data = Data()

    mutating func writeByte(_ value: UInt8) {
        data.append(value)
    }

    mutating func writeBool(_ value: Bool) {
        data.append(value ? 1 : 0)
    }

    mutating func writeUInt32(_ value: UInt32) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }

    mutating func writeRawBytes(_ bytes: Data) {
        data.append(bytes)
    }

    mutating func writeString(_ bytes: Data) {
        writeUInt32(UInt32(bytes.count))
        data.append(bytes)
    }

    mutating func writeString(_ string: String) {
        writeString(Data(string.utf8))
    }

    mutating func writeNameList(_ names: [String]) {
        writeString(names.joined(separator: ","))
    }

    /// Encodes a non-negative big-endian byte array as an SSH `mpint` (RFC 4251 §5).
    mutating func writeUnsignedMPInt(_ unsignedBigEndian: Data) {
        var trimmed = unsignedBigEndian
        while let first = trimmed.first, first == 0 {
            trimmed.removeFirst()
        }
        if trimmed.isEmpty {
            writeUInt32(0)
            return
        }
        if let first = trimmed.first, (first & 0x80) != 0 {
            var padded = Data([0x00])
            padded.append(trimmed)
            writeString(padded)
        } else {
            writeString(trimmed)
        }
    }
}

// MARK: - SSH Binary Buffer Reader

nonisolated struct SSHBufferReader: Sendable {
    enum ReadError: LocalizedError {
        case unexpectedEOF
        case invalidUTF8

        var errorDescription: String? {
            switch self {
            case .unexpectedEOF: return "Unexpected end of SSH packet."
            case .invalidUTF8: return "Invalid UTF-8 string in SSH packet."
            }
        }
    }

    private let data: Data
    private(set) var offset: Int = 0

    init(_ data: Data) {
        self.data = data
    }

    var remainingCount: Int {
        max(0, data.count - offset)
    }

    mutating func readByte() throws -> UInt8 {
        guard offset < data.count else { throw ReadError.unexpectedEOF }
        let value = data[data.startIndex + offset]
        offset += 1
        return value
    }

    mutating func readBool() throws -> Bool {
        try readByte() != 0
    }

    mutating func readUInt32() throws -> UInt32 {
        let bytes = try readRawBytes(count: 4)
        return (UInt32(bytes[bytes.startIndex]) << 24)
            | (UInt32(bytes[bytes.startIndex + 1]) << 16)
            | (UInt32(bytes[bytes.startIndex + 2]) << 8)
            | UInt32(bytes[bytes.startIndex + 3])
    }

    mutating func readRawBytes(count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else {
            throw ReadError.unexpectedEOF
        }
        let start = data.startIndex + offset
        let slice = data[start ..< (start + count)]
        offset += count
        return Data(slice)
    }

    mutating func readStringData() throws -> Data {
        let length = Int(try readUInt32())
        return try readRawBytes(count: length)
    }

    mutating func readString() throws -> String {
        let bytes = try readStringData()
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw ReadError.invalidUTF8
        }
        return str
    }

    mutating func readNameList() throws -> [String] {
        let raw = try readString()
        if raw.isEmpty { return [] }
        return raw.split(separator: ",").map(String.init)
    }
}

// MARK: - OpenSSH Key Blob & Fingerprint Utilities

nonisolated enum SSHWireCodec {
    /// Encodes a 32-byte raw Ed25519 public key into the SSH wire blob format (`string "ssh-ed25519" || string key`).
    static func encodeEd25519PublicKeyBlob(_ rawPublicKey: Data) -> Data {
        var writer = SSHBufferWriter()
        writer.writeString("ssh-ed25519")
        writer.writeString(rawPublicKey)
        return writer.data
    }

    /// Computes OpenSSH-style `SHA256:...` fingerprint (unpadded base64 of SHA-256 digest of the host key blob).
    static func sha256Fingerprint(for keyBlob: Data) -> String {
        let digest = SHA256.hash(data: keyBlob)
        let base64 = Data(digest).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
        return "SHA256:\(base64)"
    }
}
