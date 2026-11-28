import CommonCrypto
import CryptoKit
import Foundation

// MARK: - OpenSSH Private Key Parser (openssh-key-v1)

nonisolated struct ParsedOpenSSHKey: Sendable {
    let keyType: String
    let ed25519PrivateKeyRaw: Data // 32-byte seed for Curve25519.Signing.PrivateKey
    let publicKeyOpenSSH: String
    let fingerprintSHA256: String
    let comment: String
}

nonisolated struct OpenSSHKeyInspection: Sendable {
    let cipherName: String
    let kdfName: String
    let isEncrypted: Bool
    let publicKeyOpenSSH: String?
    let fingerprintSHA256: String?
}

nonisolated enum OpenSSHKeyError: LocalizedError {
    case invalidPEMFormat
    case unsupportedPEMType(String)
    case invalidBase64
    case invalidHeader
    case passphraseRequired
    case wrongPassphrase
    case unsupportedCipher(String)
    case unsupportedKDF(String)
    case unsupportedKeyType(String)
    case malformedKeyData(String)

    var errorDescription: String? {
        switch self {
        case .invalidPEMFormat:
            return "Could not find an OpenSSH private key header (-----BEGIN OPENSSH PRIVATE KEY-----)."
        case .unsupportedPEMType(let header):
            return "Unsupported legacy key format (\(header)). Please convert or generate an Ed25519 OpenSSH key using: ssh-keygen -t ed25519"
        case .invalidBase64:
            return "The private key contains invalid Base64 data."
        case .invalidHeader:
            return "Unrecognized OpenSSH private key magic header."
        case .passphraseRequired:
            return "This private key is encrypted and requires a passphrase."
        case .wrongPassphrase:
            return "Incorrect passphrase (key integrity check failed)."
        case .unsupportedCipher(let cipher):
            return "Unsupported private key encryption cipher: \(cipher)."
        case .unsupportedKDF(let kdf):
            return "Unsupported key derivation function: \(kdf)."
        case .unsupportedKeyType(let type):
            return "Only Ed25519 keys are currently supported for client authentication (found: \(type))."
        case .malformedKeyData(let detail):
            return "Malformed private key data: \(detail)"
        }
    }
}

/// Pure-Swift parser for `openssh-key-v1` private keys (both unencrypted and bcrypt-encrypted
/// with `aes256-ctr`, `aes128-ctr`, `aes256-cbc`, `aes128-cbc`, or `aes256-gcm@openssh.com`).
nonisolated enum OpenSSHKeyParser {
    private static let magicHeader = Data("openssh-key-v1\0".utf8)
    private static let beginMarker = "-----BEGIN OPENSSH PRIVATE KEY-----"
    private static let endMarker = "-----END OPENSSH PRIVATE KEY-----"

    /// Quickly inspects an OpenSSH private key string to check whether it is valid and whether a passphrase is required.
    static func inspect(_ pemText: String) throws -> OpenSSHKeyInspection {
        let raw = try extractBody(from: pemText)
        let envelope = try parseEnvelope(raw)
        let isEncrypted = envelope.cipherName != "none"

        var pubOpenSSH: String?
        var fp: String?
        if let pubBlob = envelope.publicKeyBlob {
            var pubReader = SSHBufferReader(pubBlob)
            if let keyType = try? pubReader.readString() {
                pubOpenSSH = "\(keyType) \(pubBlob.base64EncodedString())"
                fp = SSHWireCodec.sha256Fingerprint(for: pubBlob)
            }
        }

        return OpenSSHKeyInspection(
            cipherName: envelope.cipherName,
            kdfName: envelope.kdfName,
            isEncrypted: isEncrypted,
            publicKeyOpenSSH: pubOpenSSH,
            fingerprintSHA256: fp
        )
    }

    /// Parses (and optionally decrypts with `passphrase`) an OpenSSH Ed25519 private key.
    static func parse(_ pemText: String, passphrase: String? = nil) throws -> ParsedOpenSSHKey {
        let raw = try extractBody(from: pemText)
        let envelope = try parseEnvelope(raw)

        let decryptedPrivateSection: Data
        if envelope.cipherName == "none" {
            decryptedPrivateSection = envelope.privateSection
        } else {
            guard let passphrase, !passphrase.isEmpty else {
                throw OpenSSHKeyError.passphraseRequired
            }
            decryptedPrivateSection = try decryptPrivateSection(
                envelope.privateSection,
                cipherName: envelope.cipherName,
                kdfName: envelope.kdfName,
                kdfOptions: envelope.kdfOptions,
                passphrase: passphrase
            )
        }

        var reader = SSHBufferReader(decryptedPrivateSection)
        let check1 = try reader.readUInt32()
        let check2 = try reader.readUInt32()
        guard check1 == check2 else {
            throw OpenSSHKeyError.wrongPassphrase
        }

        let keyType = try reader.readString()
        guard keyType == "ssh-ed25519" else {
            throw OpenSSHKeyError.unsupportedKeyType(keyType)
        }

        let publicKeyBytes = try reader.readStringData()
        let privateKeyCombined = try reader.readStringData()
        let comment = try reader.readString()

        guard publicKeyBytes.count == 32, privateKeyCombined.count == 64 else {
            throw OpenSSHKeyError.malformedKeyData("Expected 32-byte public and 64-byte Ed25519 private key fields.")
        }

        let seed32 = Data(privateKeyCombined.prefix(32))
        // Verify seed reproduces the exact public key via CryptoKit
        let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed32)
        guard signingKey.publicKey.rawRepresentation == publicKeyBytes else {
            throw OpenSSHKeyError.malformedKeyData("Ed25519 public/private key mismatch.")
        }

        let pubBlob = SSHWireCodec.encodeEd25519PublicKeyBlob(publicKeyBytes)
        let base64Pub = pubBlob.base64EncodedString()
        let cleanComment = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        let openSSHPublic = cleanComment.isEmpty
            ? "ssh-ed25519 \(base64Pub)"
            : "ssh-ed25519 \(base64Pub) \(cleanComment)"
        let fingerprint = SSHWireCodec.sha256Fingerprint(for: pubBlob)

        return ParsedOpenSSHKey(
            keyType: keyType,
            ed25519PrivateKeyRaw: seed32,
            publicKeyOpenSSH: openSSHPublic,
            fingerprintSHA256: fingerprint,
            comment: cleanComment
        )
    }

    // MARK: - Envelope Parsing

    private struct Envelope {
        let cipherName: String
        let kdfName: String
        let kdfOptions: Data
        let publicKeyBlob: Data?
        let privateSection: Data
    }

    private static func extractBody(from pemText: String) throws -> Data {
        let normalized = pemText.replacingOccurrences(of: "\r\n", with: "\n")

        if !normalized.contains(beginMarker) {
            if normalized.contains("-----BEGIN RSA PRIVATE KEY-----") {
                throw OpenSSHKeyError.unsupportedPEMType("PKCS#1 RSA")
            } else if normalized.contains("-----BEGIN EC PRIVATE KEY-----") {
                throw OpenSSHKeyError.unsupportedPEMType("SEC1 ECDSA")
            } else if normalized.contains("-----BEGIN PRIVATE KEY-----") {
                throw OpenSSHKeyError.unsupportedPEMType("PKCS#8")
            }
            throw OpenSSHKeyError.invalidPEMFormat
        }

        guard let startRange = normalized.range(of: beginMarker),
              let endRange = normalized.range(of: endMarker, range: startRange.upperBound..<normalized.endIndex) else {
            throw OpenSSHKeyError.invalidPEMFormat
        }

        let base64Body = normalized[startRange.upperBound..<endRange.lowerBound]
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()

        guard let decoded = Data(base64Encoded: base64Body) else {
            throw OpenSSHKeyError.invalidBase64
        }
        return decoded
    }

    private static func parseEnvelope(_ data: Data) throws -> Envelope {
        guard data.starts(with: magicHeader) else {
            throw OpenSSHKeyError.invalidHeader
        }
        var reader = SSHBufferReader(Data(data.dropFirst(magicHeader.count)))
        let cipherName = try reader.readString()
        let kdfName = try reader.readString()
        let kdfOptions = try reader.readStringData()
        let numKeys = try reader.readUInt32()
        guard numKeys >= 1 else {
            throw OpenSSHKeyError.malformedKeyData("Key file contains 0 keys.")
        }

        var firstPubKey: Data?
        for i in 0..<numKeys {
            let pub = try reader.readStringData()
            if i == 0 { firstPubKey = pub }
        }
        let privateSection = try reader.readStringData()

        return Envelope(
            cipherName: cipherName,
            kdfName: kdfName,
            kdfOptions: kdfOptions,
            publicKeyBlob: firstPubKey,
            privateSection: privateSection
        )
    }

    // MARK: - Decryption (bcrypt_pbkdf + AES-CTR / AES-CBC / AES-GCM)

    private static func decryptPrivateSection(
        _ ciphertext: Data,
        cipherName: String,
        kdfName: String,
        kdfOptions: Data,
        passphrase: String
    ) throws -> Data {
        guard kdfName == "bcrypt" else {
            throw OpenSSHKeyError.unsupportedKDF(kdfName)
        }

        var optReader = SSHBufferReader(kdfOptions)
        let salt = try optReader.readStringData()
        let rounds = try optReader.readUInt32()
        guard rounds >= 1 && rounds <= 1_000_000 else {
            throw OpenSSHKeyError.malformedKeyData("Invalid bcrypt rounds: \(rounds)")
        }

        let keyLength: Int
        let ivLength: Int
        enum Mode { case ctr, cbc, gcm }
        let mode: Mode

        switch cipherName {
        case "aes256-ctr":
            keyLength = 32; ivLength = 16; mode = .ctr
        case "aes128-ctr":
            keyLength = 16; ivLength = 16; mode = .ctr
        case "aes256-cbc":
            keyLength = 32; ivLength = 16; mode = .cbc
        case "aes128-cbc":
            keyLength = 16; ivLength = 16; mode = .cbc
        case "aes256-gcm@openssh.com":
            keyLength = 32; ivLength = 12; mode = .gcm
        case "aes128-gcm@openssh.com":
            keyLength = 16; ivLength = 12; mode = .gcm
        default:
            throw OpenSSHKeyError.unsupportedCipher(cipherName)
        }

        let derived = BcryptPBKDF.derive(
            password: Data(passphrase.utf8),
            salt: salt,
            rounds: Int(rounds),
            outputLength: keyLength + ivLength
        )
        let key = Data(derived.prefix(keyLength))
        let iv = Data(derived.dropFirst(keyLength).prefix(ivLength))

        switch mode {
        case .ctr:
            return try aesCTRDecrypt(ciphertext: ciphertext, key: key, iv: iv)
        case .cbc:
            return try aesCBCDecrypt(ciphertext: ciphertext, key: key, iv: iv)
        case .gcm:
            guard ciphertext.count > 16 else { throw OpenSSHKeyError.wrongPassphrase }
            let ct = ciphertext.dropLast(16)
            let tag = ciphertext.suffix(16)
            let nonce = try AES.GCM.Nonce(data: iv)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            do {
                return try AES.GCM.open(box, using: SymmetricKey(data: key))
            } catch {
                throw OpenSSHKeyError.wrongPassphrase
            }
        }
    }

    private static func aesCTRDecrypt(ciphertext: Data, key: Data, iv: Data) throws -> Data {
        var cryptor: CCCryptorRef?
        let status = key.withUnsafeBytes { keyPtr in
            iv.withUnsafeBytes { ivPtr in
                CCCryptorCreateWithMode(
                    CCOperation(kCCDecrypt),
                    CCMode(kCCModeCTR),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCPadding(ccNoPadding),
                    ivPtr.baseAddress,
                    keyPtr.baseAddress,
                    key.count,
                    nil,
                    0,
                    0,
                    CCModeOptions(kCCModeOptionCTR_BE),
                    &cryptor
                )
            }
        }
        guard status == kCCSuccess, let cryptor else {
            throw OpenSSHKeyError.malformedKeyData("Failed to initialize AES-CTR decryptor.")
        }
        defer { CCCryptorRelease(cryptor) }

        var output = Data(count: ciphertext.count)
        var moved = 0
        let updateStatus = output.withUnsafeMutableBytes { outPtr in
            ciphertext.withUnsafeBytes { inPtr in
                CCCryptorUpdate(cryptor, inPtr.baseAddress, ciphertext.count, outPtr.baseAddress, ciphertext.count, &moved)
            }
        }
        guard updateStatus == kCCSuccess else {
            throw OpenSSHKeyError.malformedKeyData("AES-CTR decryption failed.")
        }
        return Data(output.prefix(moved))
    }

    private static func aesCBCDecrypt(ciphertext: Data, key: Data, iv: Data) throws -> Data {
        var output = Data(count: ciphertext.count)
        var moved = 0
        let status = output.withUnsafeMutableBytes { outPtr in
            ciphertext.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            0, // OpenSSH uses deterministic internal padding, not PKCS7
                            keyPtr.baseAddress,
                            key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress,
                            ciphertext.count,
                            outPtr.baseAddress,
                            ciphertext.count,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw OpenSSHKeyError.malformedKeyData("AES-CBC decryption failed.")
        }
        return Data(output.prefix(moved))
    }
}

// MARK: - OpenBSD bcrypt_pbkdf (Pure Swift)

/// Implements OpenBSD's `bcrypt_pbkdf` used by OpenSSH to encrypt private keys.
/// Generates the Blowfish initial P/S tables directly from pi - 3 via Machin's formula
/// so no large hardcoded lookup tables are needed.
nonisolated enum BcryptPBKDF {
    private static let hashSize = 32
    private static let magicString = Array("OxychromaticBlowfishSwatDynamite".utf8)

    private struct BlowfishTables: Sendable {
        let initialP: [UInt32]
        let initialS: [UInt32] // Flattened 4 x 256
    }

    /// Cached initial Blowfish P-array (18 UInt32) and S-boxes (1024 UInt32) computed from hex digits of pi - 3.
    private static let tables: BlowfishTables = {
        let words = computePiFractionWords(wordCount: 18 + 1024)
        let p = Array(words[0..<18])
        let s = Array(words[18..<(18 + 1024)])
        return BlowfishTables(initialP: p, initialS: s)
    }()

    static func derive(password: Data, salt: Data, rounds: Int, outputLength: Int) -> Data {
        guard outputLength > 0, rounds > 0 else { return Data() }

        let sha2Pass = Array(SHA512.hash(data: password))
        let strideCount = (outputLength + hashSize - 1) / hashSize
        var output = [UInt8](repeating: 0, count: outputLength)

        var countSalt = Array(salt)
        countSalt.append(contentsOf: [0, 0, 0, 0])

        for count in 1...strideCount {
            let c = UInt32(count)
            countSalt[countSalt.count - 4] = UInt8((c >> 24) & 0xFF)
            countSalt[countSalt.count - 3] = UInt8((c >> 16) & 0xFF)
            countSalt[countSalt.count - 2] = UInt8((c >> 8) & 0xFF)
            countSalt[countSalt.count - 1] = UInt8(c & 0xFF)

            var sha2Salt = Array(SHA512.hash(data: countSalt))
            var tmpOut = bcryptHash(sha2Pass: sha2Pass, sha2Salt: sha2Salt)
            var outBlock = tmpOut

            if rounds > 1 {
                for _ in 1..<rounds {
                    sha2Salt = Array(SHA512.hash(data: tmpOut))
                    tmpOut = bcryptHash(sha2Pass: sha2Pass, sha2Salt: sha2Salt)
                    for i in 0..<hashSize {
                        outBlock[i] ^= tmpOut[i]
                    }
                }
            }

            let amt = min(hashSize, (outputLength - (count - 1) + strideCount - 1) / strideCount)
            for i in 0..<amt {
                let dest = i * strideCount + (count - 1)
                if dest < outputLength {
                    output[dest] = outBlock[i]
                }
            }
        }

        return Data(output)
    }

    // MARK: - EksBlowfish Core

    private static func bcryptHash(sha2Pass: [UInt8], sha2Salt: [UInt8]) -> [UInt8] {
        var p = tables.initialP
        var s = tables.initialS

        expandState(p: &p, s: &s, salt: sha2Salt, key: sha2Pass)
        for _ in 0..<64 {
            expand0State(p: &p, s: &s, key: sha2Salt)
            expand0State(p: &p, s: &s, key: sha2Pass)
        }

        var cdata = [UInt32](repeating: 0, count: 8)
        for i in 0..<8 {
            let base = i * 4
            cdata[i] = (UInt32(magicString[base]) << 24)
                | (UInt32(magicString[base + 1]) << 16)
                | (UInt32(magicString[base + 2]) << 8)
                | UInt32(magicString[base + 3])
        }

        for _ in 0..<64 {
            for i in stride(from: 0, to: 8, by: 2) {
                var l = cdata[i]
                var r = cdata[i + 1]
                encipher(p: p, s: s, xl: &l, xr: &r)
                cdata[i] = l
                cdata[i + 1] = r
            }
        }

        // OpenBSD bcrypt_hash outputs cdata in little-endian 32-bit word order
        var result = [UInt8](repeating: 0, count: 32)
        for i in 0..<8 {
            let w = cdata[i]
            result[i * 4 + 0] = UInt8(w & 0xFF)
            result[i * 4 + 1] = UInt8((w >> 8) & 0xFF)
            result[i * 4 + 2] = UInt8((w >> 16) & 0xFF)
            result[i * 4 + 3] = UInt8((w >> 24) & 0xFF)
        }
        return result
    }

    @inline(__always)
    private static func nextStreamWord(_ data: [UInt8], index: inout Int) -> UInt32 {
        var word: UInt32 = 0
        let count = data.count
        for _ in 0..<4 {
            word = (word << 8) | UInt32(data[index])
            index += 1
            if index >= count { index = 0 }
        }
        return word
    }

    private static func expandState(p: inout [UInt32], s: inout [UInt32], salt: [UInt8], key: [UInt8]) {
        var keyIdx = 0
        for i in 0..<18 {
            p[i] ^= nextStreamWord(key, index: &keyIdx)
        }

        var saltIdx = 0
        var datal: UInt32 = 0
        var datar: UInt32 = 0

        for i in stride(from: 0, to: 18, by: 2) {
            datal ^= nextStreamWord(salt, index: &saltIdx)
            datar ^= nextStreamWord(salt, index: &saltIdx)
            encipher(p: p, s: s, xl: &datal, xr: &datar)
            p[i] = datal
            p[i + 1] = datar
        }

        for i in stride(from: 0, to: 1024, by: 2) {
            datal ^= nextStreamWord(salt, index: &saltIdx)
            datar ^= nextStreamWord(salt, index: &saltIdx)
            encipher(p: p, s: s, xl: &datal, xr: &datar)
            s[i] = datal
            s[i + 1] = datar
        }
    }

    private static func expand0State(p: inout [UInt32], s: inout [UInt32], key: [UInt8]) {
        var keyIdx = 0
        for i in 0..<18 {
            p[i] ^= nextStreamWord(key, index: &keyIdx)
        }

        var datal: UInt32 = 0
        var datar: UInt32 = 0

        for i in stride(from: 0, to: 18, by: 2) {
            encipher(p: p, s: s, xl: &datal, xr: &datar)
            p[i] = datal
            p[i + 1] = datar
        }

        for i in stride(from: 0, to: 1024, by: 2) {
            encipher(p: p, s: s, xl: &datal, xr: &datar)
            s[i] = datal
            s[i + 1] = datar
        }
    }

    @inline(__always)
    private static func encipher(p: [UInt32], s: [UInt32], xl: inout UInt32, xr: inout UInt32) {
        var l = xl
        var r = xr

        l ^= p[0]
        for round in stride(from: 1, to: 17, by: 2) {
            r ^= fFunction(s: s, x: l) ^ p[round]
            l ^= fFunction(s: s, x: r) ^ p[round + 1]
        }
        r ^= p[17]

        xl = r
        xr = l
    }

    @inline(__always)
    private static func fFunction(s: [UInt32], x: UInt32) -> UInt32 {
        let a = Int((x >> 24) & 0xFF)
        let b = Int((x >> 16) & 0xFF)
        let c = Int((x >> 8) & 0xFF)
        let d = Int(x & 0xFF)
        return ((s[a] &+ s[256 + b]) ^ s[512 + c]) &+ s[768 + d]
    }

    // MARK: - Pi Fractional Words Generator (Machin's Formula)

    /// Computes the first `wordCount` 32-bit big-endian fractional words of (pi - 3)
    /// using Machin's identity: pi = 16 * atan(1/5) - 4 * atan(1/239).
    private static func computePiFractionWords(wordCount: Int) -> [UInt32] {
        let guardWords = 4
        let total = wordCount + guardWords + 1 // index 0 = integer part, 1... = fractional 32-bit words

        func arctan(invX: UInt64, multiplier: UInt64) -> [UInt32] {
            var sum = [UInt32](repeating: 0, count: total)
            var power = [UInt32](repeating: 0, count: total)
            var term = [UInt32](repeating: 0, count: total)

            // power = multiplier / invX
            power[0] = UInt32(multiplier)
            divideInPlace(&power, by: invX)
            addInPlace(&sum, power)

            let invXSquared = invX * invX
            var k: UInt64 = 1
            var subtract = true

            while true {
                divideInPlace(&power, by: invXSquared)
                // Check if power is zero
                var nonZero = false
                for i in 0..<total where power[i] != 0 {
                    nonZero = true
                    break
                }
                if !nonZero { break }

                term = power
                divideInPlace(&term, by: 2 * k + 1)

                if subtract {
                    subtractInPlace(&sum, term)
                } else {
                    addInPlace(&sum, term)
                }
                subtract.toggle()
                k += 1
            }
            return sum
        }

        var pi = arctan(invX: 5, multiplier: 16)
        let part2 = arctan(invX: 239, multiplier: 4)
        subtractInPlace(&pi, part2)

        return Array(pi[1...(wordCount)])
    }

    private static func divideInPlace(_ digits: inout [UInt32], by divisor: UInt64) {
        var remainder: UInt64 = 0
        for i in 0..<digits.count {
            let cur = (remainder << 32) | UInt64(digits[i])
            digits[i] = UInt32(cur / divisor)
            remainder = cur % divisor
        }
    }

    private static func addInPlace(_ dest: inout [UInt32], _ src: [UInt32]) {
        var carry: UInt64 = 0
        for i in stride(from: dest.count - 1, through: 0, by: -1) {
            let sum = UInt64(dest[i]) + UInt64(src[i]) + carry
            dest[i] = UInt32(sum & 0xFFFF_FFFF)
            carry = sum >> 32
        }
    }

    private static func subtractInPlace(_ dest: inout [UInt32], _ src: [UInt32]) {
        var borrow: Int64 = 0
        for i in stride(from: dest.count - 1, through: 0, by: -1) {
            var diff = Int64(dest[i]) - Int64(src[i]) - borrow
            if diff < 0 {
                diff += 1 << 32
                borrow = 1
            } else {
                borrow = 0
            }
            dest[i] = UInt32(diff)
        }
    }
}
