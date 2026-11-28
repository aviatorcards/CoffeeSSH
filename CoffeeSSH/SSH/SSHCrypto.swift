import CryptoKit
import Foundation
import Security

// MARK: - SSH Cipher Algorithms (AEAD AES-GCM)

nonisolated enum SSHAeadCipher: String, Sendable {
    case aes256GCM = "aes256-gcm@openssh.com"
    case aes128GCM = "aes128-gcm@openssh.com"

    var keySize: Int {
        switch self {
        case .aes256GCM: return 32
        case .aes128GCM: return 16
        }
    }

    var ivSize: Int { 12 }
    var tagSize: Int { 16 }
    var blockSize: Int { 16 }
}

// MARK: - AES-GCM Packet State (RFC 5647 / OpenSSH aes*-gcm@openssh.com)

nonisolated struct SSHAesGcmState: Sendable {
    let cipher: SSHAeadCipher
    private let symmetricKey: SymmetricKey
    private let fixedIV: Data // 4 bytes
    private var invocationCounter: UInt64 // 8 bytes, incremented after every packet

    init(cipher: SSHAeadCipher, key: Data, initialIV: Data) {
        self.cipher = cipher
        self.symmetricKey = SymmetricKey(data: key.prefix(cipher.keySize))
        self.fixedIV = Data(initialIV.prefix(4))
        var counter: UInt64 = 0
        let counterBytes = initialIV.dropFirst(4).prefix(8)
        for byte in counterBytes {
            counter = (counter << 8) | UInt64(byte)
        }
        self.invocationCounter = counter
    }

    private mutating func nextNonce() throws -> AES.GCM.Nonce {
        var nonceData = Data(capacity: 12)
        nonceData.append(fixedIV)
        var counterBE = invocationCounter.bigEndian
        withUnsafeBytes(of: &counterBE) { nonceData.append(contentsOf: $0) }
        invocationCounter &+= 1
        return try AES.GCM.Nonce(data: nonceData)
    }

    /// Encrypts an SSH payload into `[4-byte cleartext length (AAD)] || [ciphertext] || [16-byte tag]`.
    mutating func encryptPacket(payload: Data) throws -> Data {
        // RFC 5647 §7.3 & OpenSSH: encrypted part (1 + payload + padding) must be a multiple of 16 bytes, padding >= 4.
        let unpaddedLength = 1 + payload.count
        var paddingLength = cipher.blockSize - (unpaddedLength % cipher.blockSize)
        if paddingLength < 4 {
            paddingLength += cipher.blockSize
        }

        let packetLength = UInt32(unpaddedLength + paddingLength)
        var aad = Data(capacity: 4)
        var lengthBE = packetLength.bigEndian
        withUnsafeBytes(of: &lengthBE) { aad.append(contentsOf: $0) }

        var plaintext = Data(capacity: Int(packetLength))
        plaintext.append(UInt8(paddingLength))
        plaintext.append(payload)
        var randomPadding = Data(count: paddingLength)
        let _ = randomPadding.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, paddingLength, $0.baseAddress!) }
        plaintext.append(randomPadding)

        let nonce = try nextNonce()
        let sealed = try AES.GCM.seal(plaintext, using: symmetricKey, nonce: nonce, authenticating: aad)

        var wirePacket = Data(capacity: 4 + sealed.ciphertext.count + sealed.tag.count)
        wirePacket.append(aad)
        wirePacket.append(sealed.ciphertext)
        wirePacket.append(sealed.tag)
        return wirePacket
    }

    /// Decrypts `[ciphertext]` and verifies `[16-byte tag]` with `[4-byte packetLengthBytes]` as AAD,
    /// returning the stripped SSH payload.
    mutating func decryptPacket(packetLengthBytes: Data, ciphertext: Data, tag: Data) throws -> Data {
        let nonce = try nextNonce()
        let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        let plaintext = try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: packetLengthBytes)
        guard let paddingLength = plaintext.first else {
            throw SSHCryptoError.malformedPacket
        }
        let payloadEnd = plaintext.count - Int(paddingLength)
        guard payloadEnd >= 1 else {
            throw SSHCryptoError.malformedPacket
        }
        return Data(plaintext[plaintext.startIndex + 1 ..< plaintext.startIndex + payloadEnd])
    }
}

// MARK: - SSH Crypto Helpers

enum SSHCryptoError: LocalizedError {
    case malformedPacket
    case unsupportedHostKeyAlgorithm(String)
    case invalidHostKeySignature
    case invalidKeyData

    var errorDescription: String? {
        switch self {
        case .malformedPacket:
            return "Malformed encrypted SSH packet."
        case .unsupportedHostKeyAlgorithm(let alg):
            return "Unsupported server host key algorithm: \(alg)"
        case .invalidHostKeySignature:
            return "Server host key cryptographic signature verification failed."
        case .invalidKeyData:
            return "Invalid cryptographic key data."
        }
    }
}

nonisolated enum SSHCrypto {
    /// Derives key material according to RFC 4253 §7.2 using SHA-256.
    static func deriveKey(
        sharedSecretMPInt: Data,
        exchangeHash: Data,
        letter: UInt8,
        sessionID: Data,
        neededLength: Int
    ) -> Data {
        var result = Data()

        var firstInput = Data()
        firstInput.append(sharedSecretMPInt)
        firstInput.append(exchangeHash)
        firstInput.append(letter)
        firstInput.append(sessionID)
        result.append(Data(SHA256.hash(data: firstInput)))

        while result.count < neededLength {
            var nextInput = Data()
            nextInput.append(sharedSecretMPInt)
            nextInput.append(exchangeHash)
            nextInput.append(result)
            result.append(Data(SHA256.hash(data: nextInput)))
        }

        return Data(result.prefix(neededLength))
    }

    /// Computes the Curve25519-SHA256 exchange hash `H` (RFC 8731 / RFC 4253).
    static func computeExchangeHash(
        clientVersion: String,
        serverVersion: String,
        clientKexInit: Data,
        serverKexInit: Data,
        serverHostKeyBlob: Data,
        clientEphemeralPublicKey: Data,
        serverEphemeralPublicKey: Data,
        sharedSecretMPIntEncoded: Data
    ) -> Data {
        var writer = SSHBufferWriter()
        writer.writeString(clientVersion)
        writer.writeString(serverVersion)
        writer.writeString(clientKexInit)
        writer.writeString(serverKexInit)
        writer.writeString(serverHostKeyBlob)
        writer.writeString(clientEphemeralPublicKey)
        writer.writeString(serverEphemeralPublicKey)
        writer.writeRawBytes(sharedSecretMPIntEncoded)
        return Data(SHA256.hash(data: writer.data))
    }

    /// Verifies the server's host key signature over the exchange hash `H`.
    /// Supports `ssh-ed25519`, `ecdsa-sha2-nistp256`, and `rsa-sha2-256` / `rsa-sha2-512`.
    static func verifyHostKeySignature(
        hostKeyBlob: Data,
        signatureBlob: Data,
        exchangeHash: Data
    ) throws -> String {
        var keyReader = SSHBufferReader(hostKeyBlob)
        let keyType = try keyReader.readString()

        var sigReader = SSHBufferReader(signatureBlob)
        let sigAlgorithm = try sigReader.readString()
        let sigBytes = try sigReader.readStringData()

        switch keyType {
        case "ssh-ed25519":
            let pubKeyBytes = try keyReader.readStringData()
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyBytes)
            guard publicKey.isValidSignature(sigBytes, for: exchangeHash) else {
                throw SSHCryptoError.invalidHostKeySignature
            }
            return keyType

        case "ecdsa-sha2-nistp256":
            _ = try keyReader.readString() // curve name "nistp256"
            let x963Point = try keyReader.readStringData()
            let publicKey = try P256.Signing.PublicKey(x963Representation: x963Point)

            // SSH ECDSA signature encodes r and s as two mpints
            var rsReader = SSHBufferReader(sigBytes)
            let rMP = try rsReader.readStringData()
            let sMP = try rsReader.readStringData()
            let rRaw = normalizeFixedBigEndian(rMP, targetLength: 32)
            let sRaw = normalizeFixedBigEndian(sMP, targetLength: 32)

            var rawSig = Data(capacity: 64)
            rawSig.append(rRaw)
            rawSig.append(sRaw)
            let ecdsaSig = try P256.Signing.ECDSASignature(rawRepresentation: rawSig)
            guard publicKey.isValidSignature(ecdsaSig, for: exchangeHash) else {
                throw SSHCryptoError.invalidHostKeySignature
            }
            return keyType

        case "ssh-rsa":
            let exponent = try keyReader.readStringData()
            let modulus = try keyReader.readStringData()
            let secAlgorithm: SecKeyAlgorithm
            switch sigAlgorithm {
            case "rsa-sha2-256":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
            case "ssh-rsa":
                secAlgorithm = .rsaSignatureMessagePKCS1v15SHA1
            default:
                throw SSHCryptoError.unsupportedHostKeyAlgorithm(sigAlgorithm)
            }
            let derPublicKey = encodeRSAPublicKeyPKCS1DER(modulus: modulus, exponent: exponent)
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPublic
            ]
            var cfError: Unmanaged<CFError>?
            guard let secKey = SecKeyCreateWithData(derPublicKey as CFData, attributes as CFDictionary, &cfError) else {
                throw SSHCryptoError.invalidKeyData
            }
            let valid = SecKeyVerifySignature(
                secKey,
                secAlgorithm,
                exchangeHash as CFData,
                sigBytes as CFData,
                &cfError
            )
            guard valid else {
                throw SSHCryptoError.invalidHostKeySignature
            }
            return sigAlgorithm

        default:
            throw SSHCryptoError.unsupportedHostKeyAlgorithm(keyType)
        }
    }

    /// Signs an RFC 4252 `publickey` authentication request using an Ed25519 private key.
    static func signEd25519UserAuth(
        privateKeyRaw: Data,
        sessionID: Data,
        username: String
    ) throws -> (publicKeyBlob: Data, signatureBlob: Data) {
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyRaw)
        let publicKeyBlob = SSHWireCodec.encodeEd25519PublicKeyBlob(privateKey.publicKey.rawRepresentation)

        var toSign = SSHBufferWriter()
        toSign.writeString(sessionID)
        toSign.writeByte(SSHMessageType.userAuthRequest.rawValue)
        toSign.writeString(username)
        toSign.writeString("ssh-connection")
        toSign.writeString("publickey")
        toSign.writeBool(true)
        toSign.writeString("ssh-ed25519")
        toSign.writeString(publicKeyBlob)

        let rawSignature = try privateKey.signature(for: toSign.data)

        var sigBlobWriter = SSHBufferWriter()
        sigBlobWriter.writeString("ssh-ed25519")
        sigBlobWriter.writeString(rawSignature)

        return (publicKeyBlob, sigBlobWriter.data)
    }

    // MARK: - Helpers

    private static func normalizeFixedBigEndian(_ data: Data, targetLength: Int) -> Data {
        var bytes = data
        while bytes.count > targetLength, bytes.first == 0 {
            bytes.removeFirst()
        }
        if bytes.count < targetLength {
            var padded = Data(repeating: 0, count: targetLength - bytes.count)
            padded.append(bytes)
            return padded
        }
        return Data(bytes.suffix(targetLength))
    }

    /// Builds an ASN.1 DER PKCS#1 RSAPublicKey sequence (`SEQUENCE { INTEGER n, INTEGER e }`).
    private static func encodeRSAPublicKeyPKCS1DER(modulus: Data, exponent: Data) -> Data {
        func derInteger(_ raw: Data) -> Data {
            var bytes = raw
            while bytes.count > 1, bytes.first == 0 {
                bytes.removeFirst()
            }
            if let first = bytes.first, (first & 0x80) != 0 {
                bytes.insert(0x00, at: 0)
            }
            return derTag(0x02, content: bytes)
        }

        func derLength(_ length: Int) -> Data {
            if length < 0x80 {
                return Data([UInt8(length)])
            }
            var lenBytes = Data()
            var value = length
            while value > 0 {
                lenBytes.insert(UInt8(value & 0xFF), at: 0)
                value >>= 8
            }
            return Data([0x80 | UInt8(lenBytes.count)]) + lenBytes
        }

        func derTag(_ tag: UInt8, content: Data) -> Data {
            Data([tag]) + derLength(content.count) + content
        }

        let seqContent = derInteger(modulus) + derInteger(exponent)
        return derTag(0x30, content: seqContent)
    }
}
