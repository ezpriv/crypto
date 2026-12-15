# @ezpriv/crypto

End-to-end encryption for apps, built only on [libsodium](https://doc.libsodium.org). Docs and animated examples: **[ezpriv.xyz](https://ezpriv.xyz)**. It gives an app the pieces to keep its users' data unreadable to its own server:

- a post-quantum key pair per user ([X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/): ML-KEM-768 + X25519, NIST category 3), and several ways to unlock the private key: password, 18 recovery words, passkey (PRF), or another of the user's devices;
- a key per group, sealed to each member and signed by whoever sealed it, with fingerprints members compare;
- encrypted rows, padded, bound to their table, id and key version, and a signed list of them so a hidden row shows;
- values the server or another user seals to a user (incoming data, push notifications), optionally signed, that only the user can open;
- moving a user to a new key pair after a password or recovery words leak (`rotateUserKeys`);
- devices: a browser keeps its own key pair and only the group keys the user picked on the phone, listed in a signed device list so a removal can't be hidden, and linked from the phone by QR code without sending `key_A`.

It writes no cryptography of its own: every primitive is libsodium's, and this package only fixes how they are combined. The byte format is in [SPEC.md](SPEC.md).

## Install

```bash
npm install @ezpriv/crypto
```

The package doesn't import libsodium. You pass in the one your runtime has:

| Runtime | libsodium |
|---|---|
| React Native (iOS, Android) | [`react-native-libsodium`](https://github.com/serenity-kit/react-native-libsodium), as `import * as sodium`: its default export leaves out `crypto_box_seal` on native. X-Wing needs a build on libsodium 1.0.22 with `crypto_kem_xwing_*`, which 1.7.0 doesn't have yet; until then, use `createCrypto(sodium, { kem: "X25519" })` |
| React Native Web, browsers, service workers | `libsodium-wrappers-sumo` (or `react-native-libsodium` after `loadSumoVersion()`) |
| Node | `libsodium-wrappers-sumo` |

X-Wing needs libsodium 1.0.22: `libsodium-wrappers-sumo` 0.8.4 or later.

The sumo build is needed for `passwordKeys` (Argon2id). In browsers, WebAssembly needs `'wasm-unsafe-eval'` in the page's `script-src`.

## Use

```ts
import sodium from "libsodium-wrappers-sumo";
import { createCrypto } from "@ezpriv/crypto";

await sodium.ready;
const ez = createCrypto(sodium);

// Sign-up: a key pair, and two ways to unlock it.
const user = ez.createUserKeys();
const salt = ez.newSalt();
const { keyP, authKey } = ez.passwordKeys({ password, salt });
const passwordWrap = ez.wrapKey({ key: user.privateKey, wrappingKey: keyP, userId, kind: "password" });
const words = ez.newRecoveryWords(); // show once
const recoveryWrap = ez.wrapKey({ key: user.privateKey, wrappingKey: ez.keyFromWords(words), userId, kind: "recovery" });
const identity = ez.signIdentity({ userKeys: user, userId }); // signingPublicKey and signature
// Store user.publicKey, identity, salt, passwordWrap and recoveryWrap on the server.
// Send authKey at sign-in, never the password.

// A group and its rows. Members accept a group key only from a signer they checked.
const signer = ez.signingKeys(user);
const groupKey = ez.newGroupKey();
const forMember = ez.sealGroupKey({ groupKey, groupId, keyVersion: 1, publicKey: memberPublicKey, signer });
const encrypted = ez.encryptRow({ value: bytes, groupKey, keyVersion: 1, table: "records", rowId });
const opened = ez.openGroupKey({ sealed: forMember, groupId, keyVersion: 1, keyPair: member, signerPublicKey });

// On the server: seal something only the user can read. Another user can add `signer`.
const sealed = ez.sealForUser({ value: bytes, context: "notification", publicKey: user.publicKey });
```

### Devices

A browser never holds `key_A`. It makes its own key pair (`newDeviceKeys`, or `newLinkRequest` when the phone links it by QR code), and the user's signing key vouches for it in a device entry and a signed device list:

```ts
// Computer: its device key pair (kept) and a one-time secret, both in the QR code.
const request = ez.newLinkRequest();

// Phone, after the user confirms and ticks groups: key_A stays here.
const sent = ez.linkDevice({ userKeys: user, userId, deviceId, groups: ["trip"], createdAt: Date.now(),
  groupKeys: [{ groupId: "trip", keyVersion: 1, groupKey }], channelId,
  linkPublicKey: request.publicKey, linkSecret: request.secret });
const list = { userId, sequence: 1, devices: [sent.device] };
const listSignature = ez.signDeviceList({ ...list, signer });

// Computer: checks the box, the secret, the identity, the entry and every group key, then saves.
const { groupKeys } = ez.openDeviceLink({ ...sent, channelId, userId, linkKeys: request, identity });

// Any member, before sealing a group key to one of the user's devices.
ez.verifyDeviceList({ list: { ...list, signature: listSignature }, identity, lastSequence });
const device = ez.checkDevice({ devices: list.devices, deviceId, groupId: "trip" });
ez.sealGroupKey({ groupKey, groupId: "trip", keyVersion: 1, publicKey: device.devicePublicKey, signer });
```

- **Removing a device** is a new list without it and a higher `sequence`; `verifyDeviceList` refuses a lower one than the reader has seen (`old device list`) and `checkDevice` a device that isn't in the list (`device removed`). Then each group the device had gets a new key version, sealed to the remaining members and devices ([example 11](example/11-qr-sign-in)).
- **Group keys to a device** use `sealGroupKey` and `openGroupKey` unchanged: the signature covers the recipient's public key, and a device's key pair is its own, so no recipient kind is needed.
- **Pushes to a device** use `sealForUser` and `openSealed` unchanged, with the device's public key and key pair. Seal once per push token: to the browser's device key, or to the user's key for the phone app.
- **`sealForLink` and `openLink` are deprecated** and will be removed in the next minor release: they send `key_A` itself to whoever showed the QR code.

### Settings

```ts
createCrypto(sodium);                                            // X-Wing keys; seals to and opens X-Wing only
createCrypto(sodium, { accept: ["X-Wing", "X25519"] });          // also reads and writes version 1 (X25519) data
createCrypto(sodium, { kem: "X25519" });                         // version 1 only, for a runtime without X-Wing
```

`kem` is the kind of key pair `createUserKeys`, `newDeviceKeys` and `newLinkRequest` make. `accept` lists the suites an instance seals to and opens; anything else throws `suite not accepted`, so a server can't push a user back to X25519 by handing out a classical key. Which suite a ciphertext uses follows the recipient's key, and its first byte says which, so opening needs no settings beyond `accept`. To move existing users, give each a new X-Wing key pair, wrap it like the old one, and re-seal their group keys to it.

Every function takes and returns `Uint8Array`. Encoding (base64, JSON) is up to the app.

[`example/`](example) has a runnable example for each use case (sign-up, unlock, recovery, passkeys, groups, invites, push notifications, QR sign-in and more), each with a README on its flow, pros and limits.

## Passwords

**Apps must enforce strong passwords before calling `passwordKeys`.** The server receives `authKey`, which comes from the same Argon2id output that unlocks `key_A`, so it (or anyone who copies its database) can try guesses offline, as fast as its hardware runs Argon2id, with no rate limit. A guessed password gives `key_A` and every group key sealed to it. The server never sees the password, so this check can only run in the app:

- At least 12 characters, longer passphrases encouraged; no maximum below 64.
- Refuse passwords from breach lists, for example through [Have I Been Pwned's range API](https://haveibeenpwned.com/API/v3#PwnedPasswords), which only receives the first 5 hex characters of the password's SHA-1.
- Refuse passwords built from the user's name, email or the app's name, and estimate strength with a checker such as zxcvbn, refusing low scores rather than only warning.
- Offer passkeys (example 04): they can't be guessed and can't be phished.
- If a password may have leaked, `rotateUserKeys` moves the user to a new `key_A` (example 03); changing the password alone doesn't.

The library itself only refuses weak Argon2id parameters, not weak passwords.

## Other languages

The iOS Notification Service Extension and the Android notification service can't run JavaScript, so `ports/` has a small `openSealed` for each:

- [`ports/swift`](ports/swift): a Swift package on [swift-sodium](https://github.com/jedisct1/swift-sodium) 0.12.0 (`swift test`).
- [`ports/kotlin`](ports/kotlin): a Gradle project on [JNA](https://github.com/java-native-access/jna) and libsodium 1.0.22 (`./gradlew test`).

Both open suites `0x01` and `0x02`, unsigned or signed sealed values, and check the padding. They're tested against the X-Wing draft's vectors, `vectors/vectors.json`, and what the other implementations sealed: each seals to the same keys into [`vectors/cross/`](vectors/cross), and every implementation opens every file. See [ports/README.md](ports/README.md).

[`apps/`](apps) runs all of this on phones: a React Native app that runs ezpriv's use cases and vectors on iOS and Android, and two notification apps that open sealed pushes with the Swift and Kotlin ports. Each has a README with its flow and how it's verified.

## Development

```bash
pnpm install
pnpm test          # Vitest: vectors, X-Wing draft vectors, cross files from the ports
pnpm check-types
pnpm build         # dist/
pnpm vectors       # regenerate vectors/vectors.json
```

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability, and the "Limits" section of [SPEC.md](SPEC.md) for what this library does not protect against. It has not been audited.

Limits to know before building on it:

- **Weak passwords give the server `key_A`.** See "Passwords" above.
- **Post-quantum for confidentiality, not authenticity.** X-Wing keeps recorded ciphertexts safe from a future quantum computer. Signatures are Ed25519, classical.
- **Signatures help only once members check each other's keys.** A server can still hand out its own key pair as a member's. Show each user's `fingerprint` and let members compare it, and warn when one changes.
- **Linking a browser trusts whoever shows the QR code.** With `linkDevice`, a phished link gets the groups the user ticked until the device is removed (the deprecated `sealForLink` gave away `key_A`). Show a confirmation on the phone with what the server saw of the browser, tick no group by default, and offer passkeys first. Put both `publicKey` and `secret` from `newLinkRequest` in the QR code, never send the secret to the server, and treat the QR code as secret until it's used: a photo of it is enough to forge a link.

## License

[MIT](LICENSE)
