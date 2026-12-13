import Clibsodium

public enum EzprivError: Error {
    case unsupportedVersion, tooShort, badKeyLength, cannotOpen, wrongContext
}

let sealBytes = 48 // crypto_box_SEALBYTES
let keyBytes = 32
let xwingPublicKeyBytes = 1216
let xwingCiphertextBytes = 1120
let nonceBytes = 24
let tagBytes = 16

/// Opens what `sealForUser` made, suite 0x01 (X25519) or 0x02 (X-Wing), for an iOS Notification Service Extension.
/// See SPEC.md, "Suites" and "Ciphertexts".
public func openSealed(_ sealed: [UInt8], context: String, publicKey: [UInt8], privateKey: [UInt8]) throws -> [UInt8] {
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
    let header = Array(frame([String(suite), "ezpriv/user", context]).utf8)
    guard opened.starts(with: header) else { throw EzprivError.wrongContext }
    return Array(opened.dropFirst(header.count))
}

/// Netstrings, as in SPEC.md "Frames".
public func frame(_ fields: [String]) -> String {
    fields.map { "\($0.utf8.count):\($0)," }.joined()
}
