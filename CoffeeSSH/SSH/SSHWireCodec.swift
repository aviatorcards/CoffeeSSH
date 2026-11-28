import CryptoKit
import Foundation
import NIOSSH

// MARK: - Binary Buffer Writer (SFTP & OpenSSH Key Utilities)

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
}

// MARK: - Binary Buffer Reader (SFTP & OpenSSH Key Utilities)

nonisolated struct SSHBufferReader: Sendable {
    enum ReadError: LocalizedError {
        case unexpectedEOF
        case invalidUTF8
        case lengthLimitExceeded

        var errorDescription: String? {
            switch self {
            case .unexpectedEOF: return "Unexpected end of SSH/SFTP packet."
            case .invalidUTF8: return "Invalid UTF-8 string in SSH/SFTP packet."
            case .lengthLimitExceeded: return "Packet field exceeded maximum safe size."
            }
        }
    }

    /// Maximum single length-prefixed field allowed (16 MiB) to guard against malformed length fields.
    private static let maxFieldLength = 16 * 1024 * 1024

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
        guard count >= 0, count <= Self.maxFieldLength else {
            throw ReadError.lengthLimitExceeded
        }
        guard count <= data.count - offset else {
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
}

// MARK: - OpenSSH Public Key & Fingerprint Utilities (Backed by Apple NIOSSH & CryptoKit)

nonisolated enum SSHWireCodec {
    /// Formats a `NIOSSHPublicKey` into its OpenSSH authorized_keys line and SHA-256 fingerprint.
    static func formatOpenSSHPublicKey(
        _ publicKey: NIOSSHPublicKey,
        comment: String = ""
    ) -> (openSSH: String, fingerprint: String, algorithm: String, rawBase64: String) {
        let baseLine = String(openSSHPublicKey: publicKey)
        let parts = baseLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        let algorithm = parts.first.map(String.init) ?? "unknown"
        let rawBase64 = parts.count >= 2 ? String(parts[1]) : ""
        let keyBlob = Data(base64Encoded: rawBase64) ?? Data()
        let fingerprint = sha256Fingerprint(for: keyBlob)
        let cleanComment = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        let openSSH = cleanComment.isEmpty ? baseLine : "\(baseLine) \(cleanComment)"
        return (openSSH, fingerprint, algorithm, rawBase64)
    }

    /// Computes OpenSSH-style `SHA256:...` fingerprint (unpadded Base64 of SHA-256 digest of the key blob).
    static func sha256Fingerprint(for keyBlob: Data) -> String {
        let digest = SHA256.hash(data: keyBlob)
        let base64 = Data(digest).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
        return "SHA256:\(base64)"
    }
}
