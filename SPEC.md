# @ezpriv/crypto format, version 2

Every byte this library writes is described here. A port to another language is correct when it follows this file and passes [`vectors/vectors.json`](vectors/vectors.json), [`vectors/xwing.json`](vectors/xwing.json) and every file in [`vectors/cross/`](vectors/cross).

Version 2 adds suite `0x02` (X-Wing) for Sealed and Linked ciphertexts. Everything version 1 wrote still opens, byte for byte, when `"X25519"` is accepted.

## Primitives

All from [libsodium](https://doc.libsodium.org) 1.0.22 or later. Nothing is implemented here.

| Use | libsodium function |
|---|---|
| Key pairs | `crypto_kem_xwing_keypair` (suite `0x02`) or `crypto_box_keypair` (suite `0x01`, X25519) |
| Sealed messages, suite `0x02` | `crypto_kem_xwing_enc` / `crypto_kem_xwing_dec` ([X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), draft 11: ML-KEM-768 + X25519, combined with SHA3-256), then `crypto_aead_xchacha20poly1305_ietf` under the shared secret |
| Sealed messages, suite `0x01` | `crypto_box_seal` / `crypto_box_seal_open` (ephemeral X25519 + XSalsa20-Poly1305, 48 bytes of overhead) |
| Symmetric encryption | `crypto_aead_xchacha20poly1305_ietf` (random 24-byte nonce, 16-byte tag) |
| Password hashing | `crypto_pwhash`, Argon2id v1.3 |
| Subkeys | `crypto_kdf_derive_from_key` (BLAKE2b) |
| Hash | `crypto_generichash` (BLAKE2b) |
| Randomness | `randombytes_buf` |

## Frames

A frame is a list of text fields written as [netstrings](https://cr.yp.to/proto/netstrings.txt): for each field, its length in UTF-8 bytes in decimal, `:`, the field, `,`. Two different lists never produce the same frame.

```
frame(["1", "ezpriv/row", "expense", "42"]) = "1:1,10:ezpriv/row,7:expense,2:42,"
```

The first field is always the ciphertext's first byte in decimal: `"1"` for Encrypted and suite `0x01`, `"2"` for suite `0x02`. The second is a label naming the purpose.

## Suites

A Sealed ciphertext's first byte names its suite. A public key's length names its suite, so keys carry no extra byte.

| Byte | Name (`kem` setting) | Public key | Private key | KEM | AEAD | NIST category |
|---|---|---|---|---|---|---|
| `0x01` | `"X25519"` | 32 bytes | 32 bytes | X25519 (`crypto_box_seal`) | XSalsa20-Poly1305 | none (classical) |
| `0x02` | `"X-Wing"` | 1216 bytes | 32 bytes (the X-Wing seed) | X-Wing | XChaCha20-Poly1305 | 3 (ML-KEM-768) |

`createCrypto(sodium, { kem, accept })`: `kem` (default `"X-Wing"`) is the kind of key pair `createUserKeys` and `newLinkRequest` make; `accept` (default `[kem]`) lists the suites an instance seals to and opens. Sealing to, or opening, any other suite fails with `suite not accepted`, so a server can't move a user back to X25519 by handing out a classical key. The suite a ciphertext uses is always the recipient key's, never the instance's `kem`.

## Ciphertexts

An Encrypted ciphertext starts with `0x01`; a Sealed or Linked one with its suite byte. Anything else is refused.

| Kind | Bytes |
|---|---|
| Encrypted | `0x01 ‖ nonce (24) ‖ AEAD ciphertext and tag (n + 16)` |
| Sealed, suite `0x01` | `0x01 ‖ crypto_box_seal(header ‖ payload)` |
| Sealed, suite `0x02` | `0x02 ‖ X-Wing ciphertext (1120) ‖ nonce (24) ‖ XChaCha20-Poly1305(header ‖ payload) and tag (n + 16)` |
| Linked | a Sealed ciphertext (either suite) whose payload is `0x01 ‖ nonce (24) ‖ AEAD ciphertext and tag (32 + public key + 16)` |

- **Encrypted:** the associated data is the UTF-8 encoding of `frame(["1", label, ...fields])`. It is passed to libsodium as a string because `react-native-libsodium` takes no other type on iOS and Android.
- **Sealed:** `header` is the UTF-8 encoding of `frame([suite, label, ...fields])`, `suite` being `"1"` or `"2"`. Opening checks that the plaintext starts with exactly the expected header, then returns the rest.
- **Suite `0x02`:** `(ciphertext, sharedSecret) = crypto_kem_xwing_enc(publicKey)`; the AEAD key is `sharedSecret`, the nonce 24 random bytes, the associated data empty. The key is new for every message; the random nonce is a second guard. Opening runs `crypto_kem_xwing_dec(ciphertext, privateKey)` and the AEAD's decryption; either failing is `cannot open`. A changed X-Wing ciphertext doesn't fail at decapsulation (ML-KEM rejects implicitly with a pseudorandom secret), so the AEAD tag is what refuses it. libsodium refuses public keys whose X25519 half has small order or whose ML-KEM half is out of range: `invalid public key`.
- **Linked:** a Sealed ciphertext whose payload is an Encrypted ciphertext with the same label and fields, under the 32-byte secret from the QR code. Its plaintext is the user's private key (32 bytes) followed by their public key (32 or 1216 bytes). The secret goes from screen to camera and never to the server, so only someone who read the QR code can make one. A photo of the QR code counts as reading it, so it stays secret until it's used.

| Function | Kind | Label | Fields | Payload |
|---|---|---|---|---|
| `wrapKey` | Encrypted | `ezpriv/wrap` | `userId`, `kind` | The key (usually `key_A`, 32 bytes) |
| `encryptRow` | Encrypted | `ezpriv/row` | `table`, `rowId` | The row's bytes |
| `sealGroupKey` | Sealed | `ezpriv/group-key` | `groupId` | The group key (32 bytes) |
| `sealForUser` | Sealed | `ezpriv/user` | `context` | The value |
| `sealForLink` | Linked | `ezpriv/link` | `channelId`, `userId` | Private key (32) ‖ public key (32 or 1216) |

`kind` names the way to unlock (for example `password`, `recovery`, `passkey:<credentialId>`, `device`). `context` names what a sealed value is (for example `movement`, `notification`).

`openLink` also refuses a private key and public key that don't belong together, by sealing an empty value to the public key under the label `ezpriv/link-check` and opening it with the private key.

## Derived keys

| Key | Derivation |
|---|---|
| `master` | `crypto_pwhash(32, UTF-8(NFC(password)), salt, opsLimit, memLimit, ARGON2ID13)`, salt 16 random bytes |
| `keyP` | `crypto_kdf_derive_from_key(32, 1, "ezprivpw", master)` |
| `authKey` | `crypto_kdf_derive_from_key(32, 2, "ezprivpw", master)` |
| `key_R` | `crypto_generichash(32, entropy, UTF-8(label))`, where `entropy` is the 24 bytes behind 18 English BIP-39 words (label `ezpriv recovery v2`) or the 16 bytes behind 12 (label `ezpriv recovery v1`, what version 1 made). Any other count is refused |
| `key_F` | `crypto_kdf_derive_from_key(32, 1, "ezprivpk", prf)`, where `prf` is a passkey's 32-byte PRF output |

- **Argon2id parameters:** the default is `opsLimit` 3 and `memLimit` 64 MiB. Anything below `opsLimit` 2 or 19 MiB (OWASP's minimum for Argon2id) is refused, so a server can't hand out weak parameters to make `authKey` cheap to crack. Anything above `opsLimit` 16 or 256 MiB, or not an integer, is refused too, so a malformed or oversized value fails with a clear error instead of an out-of-memory crash or a C integer overflow on React Native. The cap must stay below 2³¹ bytes for that reason.
- **Passwords** are normalized to Unicode NFC before hashing, so "ñ" typed on different keyboards gives the same key.
- **Recovery words** are trimmed, lowercased and joined with single spaces. The BIP-39 checksum is checked. `newRecoveryWords` makes 18 (192 bits, NIST category 3 against a quantum search).

## Limits

- **Post-quantum for confidentiality only.** Suite `0x02` protects recorded ciphertexts from a future quantum computer (NIST category 3). XChaCha20 and BLAKE2b have 256-bit keys and outputs, but aren't on NIST's lists. Nothing is signed yet, so authenticity is neither classical nor post-quantum (next item).
- **An active server can read group data.** Sealed messages are anonymous: anyone with a public key can seal to it. `openGroupKey` can't tell who sealed a group key, so a server could seal a key it knows. Public keys aren't authenticated either: a server could hand out its own in place of a member's and receive the group key. Until signatures (`crypto_sign`) and key fingerprints arrive in a later version, the data is only safe from a server that stores and reads but doesn't tamper.
- **Linking trusts whoever shows the QR code.** `sealForLink` sends the private key to the browser behind the code the phone scanned. If an attacker gets a user to scan theirs, they get the key. The app must ask the user to confirm on the phone.
- **No forward secrecy.** Whoever gets a private key can open everything sealed to it.
- **No key rotation bookkeeping.** The caller records which group key encrypted each row.
- **JavaScript can't wipe memory.** Keys stay until garbage collection.

## Test vectors

All binary values are lowercase hex.

- [`vectors/xwing.json`](vectors/xwing.json): the X-Wing draft's own vectors (seed → public key, encapsulation seed → ciphertext and shared secret). Every libsodium binding a port uses must reproduce them.
- [`vectors/vectors.json`](vectors/vectors.json): fixed inputs with expected outputs for the derived keys, ciphertexts of both suites made with fixed keys that every port must open, and `sealForUserFixed`, a suite `0x02` ciphertext built on the first X-Wing vector with a fixed nonce, whose every byte is known. `pnpm vectors` regenerates the file; the derived keys and `sealForUserFixed` never change, the other ciphertexts do because nonces and ephemeral keys are random.
- [`vectors/cross/`](vectors/cross): `sealForUser` ciphertexts of both suites made by each port's own libsodium binding, to the keys in `vectors.json`. Every implementation opens every file, so each binding is checked against each other one.
