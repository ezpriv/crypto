import Clibsodium

public enum EzprivError: Error {
    case unsupportedVersion, tooShort, badKeyLength, cannotOpen, wrongContext
    case badPadding, badSignature, notSigned, signedNeedsSignerKey
}

let sealBytes = 48 // crypto_box_SEALBYTES
let keyBytes = 32
let xwingPublicKeyBytes = 1216
let xwingCiphertextBytes = 1120
let nonceBytes = 24
let tagBytes = 16
let signatureBytes = 64

/// Opens what `sealForUser` made, suite 0x01 (X25519) or 0x02 (X-Wing), for an iOS Notification Service Extension.
/// With `signerPublicKey` the value must be signed by it; without, it must be unsigned. See SPEC.md, "Ciphertexts".
public func openSealed(
    _ sealed: [UInt8], context: String, publicKey: [UInt8], privateKey: [UInt8], signerPublicKey: [UInt8]? = nil
) throws -> [UInt8] {
    guard sodium_init() >= 0 else { throw EzprivError.cannotOpen }
    // libsodium's C functions read keys without checking their length.
    guard privateKey.count == keyBytes else { throw EzprivError.badKeyLength }
    guard let suite = sealed.first, suite == 1 || suite == 2 else { throw EzprivError.unsupportedVersion }
    let rest = Array(sealed.dropFirst())
    var opened: [UInt8]
    if suite == 1 {
        guard publicKey.count == keyBytes else { throw EzprivError.badKeyLength }
        guard rest.count >= sealBytes else { throw EzprivError.tooShort }
        opened = [UInt8](repeating: 0, count: rest.count - sealBytes)
        guard crypto_box_seal_open(&opened, rest, UInt64(rest.count), publicKey, privateKey) == 0 else {
            throw EzprivError.cannotOpen
        }
    } else {
        guard rest.count >= xwingCiphertextBytes + nonceBytes + tagBytes else { throw EzprivError.tooShort }
        var sharedSecret = [UInt8](repeating: 0, count: keyBytes)
        guard crypto_kem_xwing_dec(&sharedSecret, Array(rest[0..<xwingCiphertextBytes]), privateKey) == 0 else {
            throw EzprivError.cannotOpen
        }
        let nonce = Array(rest[xwingCiphertextBytes..<(xwingCiphertextBytes + nonceBytes)])
        let box = Array(rest[(xwingCiphertextBytes + nonceBytes)...])
        opened = [UInt8](repeating: 0, count: box.count - tagBytes)
        var length: UInt64 = 0
        guard crypto_aead_xchacha20poly1305_ietf_decrypt(
            &opened, &length, nil, box, UInt64(box.count), nil, 0, nonce, sharedSecret
        ) == 0 else { throw EzprivError.cannotOpen }
    }
    let plain = strip(opened, frame([String(suite), "ezpriv/value", context]))
    let signed = strip(opened, frame([String(suite), "ezpriv/signed-value", context]))
    guard let signerPublicKey else {
        if let plain { return try unpad(plain) }
        throw signed == nil ? EzprivError.wrongContext : EzprivError.signedNeedsSignerKey
    }
    guard let signed else { throw plain == nil ? EzprivError.wrongContext : EzprivError.notSigned }
    guard signerPublicKey.count == keyBytes else { throw EzprivError.badKeyLength }
    guard signed.count >= signatureBytes else { throw EzprivError.tooShort }
    let value = try unpad(Array(signed[signatureBytes...]))
    let message = Array(frame(["ezpriv/sig", "ezpriv/signed-value", context]).utf8) + publicKey + value
    guard crypto_sign_verify_detached(Array(signed[0..<signatureBytes]), message, UInt64(message.count), signerPublicKey) == 0 else {
        throw EzprivError.badSignature
    }
    return value
}

/// The bytes after `header`, or nil when `opened` starts with something else.
func strip(_ opened: [UInt8], _ header: String) -> [UInt8]? {
    let bytes = Array(header.utf8)
    return opened.starts(with: bytes) ? Array(opened.dropFirst(bytes.count)) : nil
}

/// Drops the trailing zeros and the 0x80 before them. See SPEC.md, "Padding".
func unpad(_ padded: [UInt8]) throws -> [UInt8] {
    guard let end = padded.lastIndex(where: { $0 != 0 }), padded[end] == 0x80 else { throw EzprivError.badPadding }
    return Array(padded[..<end])
}

/// Netstrings, as in SPEC.md "Frames".
public func frame(_ fields: [String]) -> String {
    fields.map { "\($0.utf8.count):\($0)," }.joined()
}
