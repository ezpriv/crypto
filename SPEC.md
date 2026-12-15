# @ezpriv/crypto format, version 3

Every byte this library writes is described here. A port to another language is correct when it follows this file and passes [`vectors/vectors.json`](vectors/vectors.json), [`vectors/xwing.json`](vectors/xwing.json) and every file in [`vectors/cross/`](vectors/cross).

Version 2 added suite `0x02` (X-Wing) for Sealed and Linked ciphertexts. Version 3 adds:

- **Signatures** (Ed25519): group keys are signed by the member who seals them, values sealed to a user can be signed, a user signs their own public key (identity), and members sign a group's list of rows.
- **Padding** for rows and sealed values, so lengths leak only a size bucket.
- **Key versions and key commitment** for rows: a row is bound to the group key's version and opens under one key only.

Version 3 writes group keys, rows and sealed values under new labels. What version 2 wrote opens with `openOldGroupKey`, `decryptOldRow` and `openOldSealed`, so an app can read it once and write it again. Wraps and links are unchanged.

Package 0.4.0 adds **devices** (see "Devices"): a linked browser keeps its own key pair and only the group keys the user picked, under three new labels, `ezpriv/device`, `ezpriv/devices` and `ezpriv/device-link`, with their own version, device version 1. Nothing format 3 already wrote changes, so the ports and every existing ciphertext are unaffected.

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
| Hash, key commitment | `crypto_generichash` (BLAKE2b) |
| Signatures | `crypto_sign_seed_keypair`, `crypto_sign_detached`, `crypto_sign_verify_detached` (Ed25519) |
| Randomness | `randombytes_buf` |

## Frames

A frame is a list of text fields written as [netstrings](https://cr.yp.to/proto/netstrings.txt): for each field, its length in UTF-8 bytes in decimal, `:`, the field, `,`. Two different lists never produce the same frame.

```
frame(["1", "ezpriv/row", "expense", "42"]) = "1:1,10:ezpriv/row,7:expense,2:42,"
```

The first field is always the ciphertext's first byte in decimal: `"1"` or `"2"` for Encrypted, `"1"` for suite `0x01`, `"2"` for suite `0x02`. The second is a label naming the purpose. What a signature covers starts with `"ezpriv/sig"` instead (see "Signatures").

## Suites

A Sealed ciphertext's first byte names its suite. A public key's length names its suite, so keys carry no extra byte.

| Byte | Name (`kem` setting) | Public key | Private key | KEM | AEAD | NIST category |
|---|---|---|---|---|---|---|
| `0x01` | `"X25519"` | 32 bytes | 32 bytes | X25519 (`crypto_box_seal`) | XSalsa20-Poly1305 | none (classical) |
| `0x02` | `"X-Wing"` | 1216 bytes | 32 bytes (the X-Wing seed) | X-Wing | XChaCha20-Poly1305 | 3 (ML-KEM-768) |

`createCrypto(sodium, { kem, accept })`: `kem` (default `"X-Wing"`) is the kind of key pair `createUserKeys`, `newDeviceKeys` and `newLinkRequest` make; `accept` (default `[kem]`) lists the suites an instance seals to and opens. Sealing to, or opening, any other suite fails with `suite not accepted`, so a server can't move a user back to X25519 by handing out a classical key. The suite a ciphertext uses is always the recipient key's, never the instance's `kem`.

## Ciphertexts

An Encrypted ciphertext starts with `0x01`, or `0x02` when it carries a key commitment; a Sealed or Linked one with its suite byte. Anything else is refused.

| Kind | Bytes |
|---|---|
| Encrypted | `0x01 ‖ nonce (24) ‖ AEAD ciphertext and tag (n + 16)` |
| Encrypted, committed | `0x02 ‖ nonce (24) ‖ commitment (32) ‖ AEAD(pad(value)) and tag (padded + 16)` |
| Sealed, suite `0x01` | `0x01 ‖ crypto_box_seal(header ‖ payload)` |
| Sealed, suite `0x02` | `0x02 ‖ X-Wing ciphertext (1120) ‖ nonce (24) ‖ XChaCha20-Poly1305(header ‖ payload) and tag (n + 16)` |
| Linked | a Sealed ciphertext (either suite) whose payload is `0x01 ‖ nonce (24) ‖ AEAD ciphertext and tag (n + 16)` |

- **Encrypted:** the associated data is the UTF-8 encoding of `frame(["1", label, ...fields])`. It is passed to libsodium as a string because `react-native-libsodium` takes no other type on iOS and Android.
- **Encrypted, committed:** the associated data is `frame(["2", label, ...fields])`, and `commitment = crypto_generichash(32, nonce ‖ UTF-8(associated data), key)`, BLAKE2b keyed with the encryption key. Opening recomputes it and compares all 32 bytes before decrypting, so a ciphertext crafted to verify under two keys (XChaCha20-Poly1305 alone allows that) opens under one only. The plaintext is padded (see "Padding").
- **Sealed:** `header` is the UTF-8 encoding of `frame([suite, label, ...fields])`, `suite` being `"1"` or `"2"`. Opening checks that the plaintext starts with exactly the expected header, then returns the rest.
- **Suite `0x02`:** `(ciphertext, sharedSecret) = crypto_kem_xwing_enc(publicKey)`; the AEAD key is `sharedSecret`, the nonce 24 random bytes, the associated data empty. The key is new for every message; the random nonce is a second guard. Opening runs `crypto_kem_xwing_dec(ciphertext, privateKey)` and the AEAD's decryption; either failing is `cannot open`. A changed X-Wing ciphertext doesn't fail at decapsulation (ML-KEM rejects implicitly with a pseudorandom secret), so the AEAD tag is what refuses it. libsodium refuses public keys whose X25519 half has small order or whose ML-KEM half is out of range: `invalid public key`.
- **Linked:** a Sealed ciphertext whose payload is an Encrypted ciphertext with the same label and fields, under the 32-byte secret from the QR code. The secret goes from screen to camera and never to the server, so only someone who read the QR code can make one. A photo of the QR code counts as reading it, so it stays secret until it's used. Two kinds exist: `linkDevice`'s box (see "Devices") and the deprecated `sealForLink`, whose plaintext is the user's private key (32 bytes) followed by their public key (32 or 1216 bytes).

| Function | Kind | Label | Fields | Payload |
|---|---|---|---|---|
| `wrapKey` | Encrypted | `ezpriv/wrap` | `userId`, `kind` | The key (usually `key_A`, 32 bytes) |
| `encryptRow` | Encrypted, committed | `ezpriv/row` | `table`, `rowId`, `keyVersion` | The row's bytes, padded |
| `sealGroupKey` | Sealed | `ezpriv/signed-group-key` | `groupId`, `keyVersion` | Signature (64) ‖ group key (32) |
| `sealForUser` | Sealed | `ezpriv/value` | `context` | The value, padded |
| `sealForUser` with `signer` | Sealed | `ezpriv/signed-value` | `context` | Signature (64) ‖ the value, padded |
| `linkDevice` (`box`) | Linked | `ezpriv/device-link` | `channelId`, `userId` | Signing public key (32) ‖ device hash (32) |
| `sealForLink` (deprecated) | Linked | `ezpriv/link` | `channelId`, `userId` | Private key (32) ‖ public key (32 or 1216) |

`keyVersion` is a non-negative integer in decimal. What version 2 wrote, opened only by the `Old` functions:

| Function | Kind | Label | Fields | Payload |
|---|---|---|---|---|
| `decryptOldRow` | Encrypted | `ezpriv/row` | `table`, `rowId` | The row's bytes |
| `openOldGroupKey` | Sealed | `ezpriv/group-key` | `groupId` | The group key (32 bytes) |
| `openOldSealed` | Sealed | `ezpriv/user` | `context` | The value |

`openSealed` without `signerPublicKey` accepts only `ezpriv/value`, and with it only `ezpriv/signed-value`, so neither can pass for the other.

`kind` names the way to unlock (for example `password`, `recovery`, `passkey:<credentialId>`, `device`). `context` names what a sealed value is (for example `movement`, `notification`).

`openLink` also refuses a private key and public key that don't belong together, by sealing an empty value to the public key under the label `ezpriv/link-check` and opening it with the private key.

## Padding

Rows and sealed values are padded before encryption: the value, then `0x80`, then zeros up to `paddedLength(n + 1)` bytes. Opening drops the trailing zeros and checks the byte before them is `0x80`, else `bad padding`.

`paddedLength(n)` is 32 for `n ≤ 32`, else [Padmé](https://petsymposium.org/popets/2019/popets-2019-0056.pdf): with `e = ⌊log2 n⌋` and `step = 2^(e − ⌊log2 e⌋ − 1)`, `n` rounded up to a multiple of `step`. A length then leaks O(log log n) bits, at most 12% more bytes. `vectors.json` lists examples.

## Signatures

Every signature is Ed25519 (`crypto_sign_detached`, 64 bytes) over `UTF-8(frame(["ezpriv/sig", label, ...fields])) ‖ bytes`:

| Signed by | Label | Fields | `bytes` |
|---|---|---|---|
| `signIdentity` | `ezpriv/identity` | `userId` | The user's public key |
| `sealGroupKey` | `ezpriv/signed-group-key` | `groupId`, `keyVersion` | Recipient's public key ‖ group key |
| `sealForUser` with `signer` | `ezpriv/signed-value` | `context` | Recipient's public key ‖ the value, unpadded |
| `signRows` | `ezpriv/rows` | `groupId`, `sequence` | The rows digest |
| `signDevice` | `ezpriv/device` | `"1"`, `userId`, `deviceId`, `createdAt`, groups kind, groups | The device's public key |
| `signDeviceList` | `ezpriv/devices` | `"1"`, `userId`, `sequence` | The devices digest |

- **Signing keys** need no storage: `crypto_sign_seed_keypair(crypto_kdf_derive_from_key(32, 1, "ezprivsg", key_A))`. A user publishes their public key, signing public key and identity signature together.
- **A signature is checked against the key the app expects**, which the app gets from a member it trusts: `openGroupKey` and `openSealed` take a `signerPublicKey`, never the one inside the ciphertext. A wrong one is `bad signature`.
- **Rows digest:** for each row, `id = UTF-8(frame([table, rowId]))` and `hash = crypto_generichash(32, encrypted, UTF-8("ezpriv/row-hash"))`; sort by `id` (bytewise), refuse two equal ids (`duplicate row`), then `crypto_generichash(32, id₁ ‖ hash₁ ‖ id₂ ‖ hash₂ ‖ …, UTF-8("ezpriv/rows"))`. A hidden, added or changed row changes it. `sequence` is a non-negative integer the signer raises on every change; a reader refuses one lower than it has seen, which the library can't check for it.
- **Fingerprint:** `crypto_generichash(32, signingPublicKey ‖ publicKey, UTF-8("ezpriv/fingerprint"))`; each of its first six 5-byte groups, read as a big-endian integer modulo 100000, gives five digits. Two people compare the 30 digits in person or on a call.

## Devices

A device (a browser, on a phone or a computer) never holds `key_A`. It makes its own key pair, of kind `kem` (`newDeviceKeys`, or the key pair of `newLinkRequest`), keeps the private key, and receives group keys sealed to its public key. The user's signing key vouches for it in a **device entry**, and lists every device they have in a signed **device list**.

**Device entry.** `{ userId, deviceId, devicePublicKey, groups, createdAt }`, where `groups` is a list of group ids or `"all"` (every group, present and future) and `createdAt` a non-negative integer (milliseconds since 1970). `signDevice` signs it as in "Signatures": the fields are `"1"` (device version), `userId`, `deviceId`, `createdAt` in decimal, then two fields for the groups, `"all"` and `""`, or `"list"` and `frame(ids)` with the ids sorted by their UTF-8 bytes (two equal ids: `duplicate group`); `bytes` is the device's public key. The order the app lists the groups in doesn't matter.

```
frame(["ezpriv/sig", "ezpriv/device", "1", "user-1", "laptop", "1765800000000", "list", frame(["home", "trip"])]) ‖ devicePublicKey
```

`verifyDevice` throws unless the user's identity checks out (`verifyIdentity`: `bad signature`), the entry's `userId` is that identity's (`wrong user`), and the entry's signature is the identity's signing key's (`bad signature`). The device's public key must be of a suite the instance accepts (`suite not accepted`).

**Device hash:** `crypto_generichash(32, message, UTF-8("ezpriv/device-hash"))`, `message` being the bytes `signDevice` signs.

**Device list.** `signDeviceList` signs `{ userId, sequence, devices }`: the devices digest is `crypto_generichash(32, id₁ ‖ hash₁ ‖ id₂ ‖ hash₂ ‖ …, UTF-8("ezpriv/devices"))`, with `id = UTF-8(frame([deviceId]))` and `hash` the device hash, sorted by `id` (bytewise). Two equal `deviceId`s are refused (`duplicate device`), and so is an entry naming another user (`wrong user`).

- **Removal is a new list.** The user removes a device by signing the list again without it, with `sequence` raised. A device is linked only while it is in the newest list; `checkDevice` finds it there or throws `device removed`.
- **Readers refuse a lower `sequence`.** `verifyDeviceList` takes `lastSequence`, the highest the reader has verified (0 at first), and throws `old device list` below it, after checking the signature. So the server can't hide a removal by serving an older list, or bring a removed device back: any change to a list needs the user's signature. The reader stores the new `sequence`.
- **Before sealing a group key to a device**, a member verifies the device's user's list and calls `checkDevice` with the group: `group not in device entry` unless the entry names it, or says `"all"`.

**Group keys to a device** use `sealGroupKey` and `openGroupKey` unchanged, with the device's public key as the recipient and the sealing user as the signer. No recipient kind is needed: the signature already covers the recipient's public key, and a device's key pair is its own, so a group key sealed to a device opens only on that device and verifies only for that key; one sealed to a member can't be passed off as a device's, or the other way round. Whether a device may get a group is the device entry's to say, checked by `checkDevice` before sealing.

**Values sealed to a device** use `sealForUser` and `openSealed` unchanged, with the device's public key and key pair: a push is sealed once per device (or per phone app, to the user's key).

**Linking a device from the phone** (`linkDevice`, then `openDeviceLink`):

1. The device makes `newLinkRequest`: its key pair, kept, and a 32-byte `secret`. The app shows both public parts in the QR code; the server gives it a `channelId`.
2. The phone reads the QR code, the user confirms and ticks groups, and `linkDevice` with `key_A` (which stays on the phone): signs the device entry with `devicePublicKey` from the QR code, seals each ticked group key to it with `sealGroupKey` (a group key for a group outside `groups` is refused: `group not in device entry`), and makes `box`, a Linked ciphertext with label `ezpriv/device-link` and fields `channelId`, `userId`, whose plaintext is the phone's signing public key (32) followed by the device hash (32). The phone sends the entry, its signature, the sealed group keys and `box`.
3. The device, with `openDeviceLink`, checks before saving anything, in this order:
   1. `box` opens with its private key under this `channelId` and `userId` (`wrong context` when either differs, `cannot open` when the box was for another device or changed);
   2. its payload decrypts under the QR code's `secret` (`cannot decrypt`), so only the phone that read the code can have made it;
   3. the identity the server gave is for `userId` (`wrong user`) and its signing key is the one in `box` (`device link doesn't match`), so the server can't substitute a key of its own;
   4. the entry verifies against that identity (`verifyDevice`), names this device's public key (`wrong device`) and its device hash is the one in `box` (`device link doesn't match`);
   5. each group key is for a group in the entry (`group not in device entry`) and opens with `openGroupKey`, signed by that signing key (`bad signature`).

   It returns the entry and the opened group keys. Someone who knows only the device's public key (the server, or a photo of half the code) can't make a `box` that decrypts, so can't plant an entry or group keys; a `box` for one channel or user can't be replayed to another.
4. The phone signs a new device list with the entry added and `sequence` raised.

**Unlinking** removes the device from a new list (raised `sequence`), then, for each group the device had, makes a new group key version and seals it to the remaining members and to their devices that `checkDevice` allows for that group (example 11). The removed device keeps what it already opened, as a removed member does (example 08).

## Derived keys

| Key | Derivation |
|---|---|
| `master` | `crypto_pwhash(32, UTF-8(NFC(password)), salt, opsLimit, memLimit, ARGON2ID13)`, salt 16 random bytes |
| `keyP` | `crypto_kdf_derive_from_key(32, 1, "ezprivpw", master)` |
| `authKey` | `crypto_kdf_derive_from_key(32, 2, "ezprivpw", master)` |
| `key_R` | `crypto_generichash(32, entropy, UTF-8(label))`, where `entropy` is the 24 bytes behind 18 English BIP-39 words (label `ezpriv recovery v2`) or the 16 bytes behind 12 (label `ezpriv recovery v1`, what version 1 made). Any other count is refused |
| `key_F` | `crypto_kdf_derive_from_key(32, 1, "ezprivpk", prf)`, where `prf` is a passkey's 32-byte PRF output |
| signing seed | `crypto_kdf_derive_from_key(32, 1, "ezprivsg", key_A)`, the seed of the user's Ed25519 key pair |

- **Argon2id parameters:** the default is `opsLimit` 3 and `memLimit` 64 MiB. Anything below `opsLimit` 2 or 19 MiB (OWASP's minimum for Argon2id) is refused, so a server can't hand out weak parameters to make `authKey` cheap to crack. Anything above `opsLimit` 16 or 256 MiB, or not an integer, is refused too, so a malformed or oversized value fails with a clear error instead of an out-of-memory crash or a C integer overflow on React Native. The cap must stay below 2³¹ bytes for that reason.
- **Passwords** are normalized to Unicode NFC before hashing, so "ñ" typed on different keyboards gives the same key.
- **Recovery words** are trimmed, lowercased and joined with single spaces. The BIP-39 checksum is checked. `newRecoveryWords` makes 18 (192 bits, NIST category 3 against a quantum search).

## Limits

- **Post-quantum for confidentiality only.** Suite `0x02` protects recorded ciphertexts from a future quantum computer (NIST category 3). XChaCha20 and BLAKE2b have 256-bit keys and outputs, but aren't on NIST's lists. Signatures are Ed25519, classical: libsodium has no ML-DSA. A quantum computer could forge them later, but not change what was already checked.
- **Signatures prove a key, not a person.** A server can still hand out its own key pair as a member's. Members catch it by comparing fingerprints, or by noticing that one changed after they trusted it. Until they do, the data is only safe from a server that stores and reads but doesn't tamper.
- **The server can guess passwords offline.** `authKey` comes from the same Argon2id output as `keyP`, so whoever holds it (the server, or anyone who dumps its database) can test guesses at Argon2id's cost each, and a correct one gives `key_A`. Apps must refuse weak passwords before calling `passwordKeys`: see the README, "Passwords".
- **A new password doesn't change `key_A`.** A wrap copied under the old password still opens it. After a leak, `rotateUserKeys` moves the user to a new `key_A`; the groups that key opened also need a new key version (example 08).
- **Linking trusts whoever shows the QR code.** If an attacker gets a user to scan theirs (QR phishing), `linkDevice` gives the attacker's browser the groups the user ticked, until the user removes it and the groups get new keys. The deprecated `sealForLink` gives away the private key itself, forever. The app must ask the user to confirm on the phone, and should offer passkeys first.
- **A removed device keeps what it read.** Unlinking stops new key versions, not old ones it already opened.
- **The device list's rollback check needs the reader's memory.** `verifyDeviceList` refuses a `sequence` below `lastSequence`; a reader that has never seen the list (a new member) trusts the first one it gets.
- **Rollback is the app's to catch.** `signRows` makes a hidden or changed row visible, but an old, correctly signed list is still valid: the app remembers the highest `sequence` it has seen.
- **Metadata is visible.** The server sees who is in which group, how many rows there are, when they change, each value's size bucket and each sealed value's `context`.
- **No forward secrecy.** Whoever gets a private key can open everything sealed to it.
- **JavaScript can't wipe memory.** Keys stay until garbage collection.

## Test vectors

All binary values are lowercase hex.

- [`vectors/xwing.json`](vectors/xwing.json): the X-Wing draft's own vectors (seed → public key, encapsulation seed → ciphertext and shared secret). Every libsodium binding a port uses must reproduce them.
- [`vectors/vectors.json`](vectors/vectors.json): fixed inputs with expected outputs for the derived keys, signatures (Ed25519 is deterministic: identities, rows, device entries in `signDevice` and the device list in `signDeviceList`), fingerprints and padded lengths, `linkDevice` boxes of both suites with their entries and group keys, ciphertexts of both suites made with fixed keys that every port must open, `sealForUserFixed`, a suite `0x02` ciphertext built on the first X-Wing vector with a fixed nonce, whose every byte is known, and `old`, what version 2 wrote. `pnpm vectors` regenerates the file and keeps its keys; the derived keys, signatures and `sealForUserFixed` never change, the other ciphertexts do because nonces and ephemeral keys are random.
- [`vectors/cross/`](vectors/cross): `sealForUser` ciphertexts of both suites made by each port's own libsodium binding, to the keys in `vectors.json`. Every implementation opens every file, so each binding is checked against each other one.
