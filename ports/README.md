# Ports

The iOS Notification Service Extension and the Android `FirebaseMessagingService` can't run JavaScript, so each has a small `openSealed` that opens what `sealForUser` made, suite `0x01` (X25519) or `0x02` (X-Wing), and removes its padding. Pass `signerPublicKey` to require a signed value, from a sender the app trusts; without it, only unsigned values open. See [SPEC.md](../SPEC.md).

| Port | Binding | Test |
|---|---|---|
| [`swift`](swift) | [swift-sodium](https://github.com/jedisct1/swift-sodium) 0.12.0 (`Clibsodium`, libsodium 1.0.22) | `swift test` |
| [`kotlin`](kotlin) | [JNA](https://github.com/java-native-access/jna) 5.19.1 on libsodium 1.0.22 | `./gradlew test` |

On Android, depend on `net.java.dev.jna:jna:5.19.1@aar` and ship `libsodium.so` 1.0.22 for each ABI; the build script of [react-native-libsodium](https://github.com/serenity-kit/react-native-libsodium) makes them.

## What every port's tests check

- [`vectors/xwing.json`](../vectors/xwing.json): the X-Wing draft's vectors, through the port's own binding.
- [`vectors/vectors.json`](../vectors/vectors.json): both suites sealed by libsodium.js, unsigned and signed, and the fixed X-Wing ciphertext.
- [`vectors/cross/`](../vectors/cross): what each binding sealed: the two ports, and react-native-libsodium on iOS and Android ([`apps/react-native`](../apps/react-native)). Every implementation opens every file, so each binding is checked against each other one.
- Refusals: a changed byte, an unknown suite byte, truncated or extended ciphertexts, a key of the wrong length, another user's key, another context, broken padding, a signature from another key, a signed value opened as unsigned and the reverse.

To rewrite a port's own cross file, run its tests with `EZPRIV_WRITE_CROSS=1`, then run the other implementations' tests. [`apps/`](../apps) runs both ports on phones, inside a Notification Service Extension and an Android app.
