# iOS: open a sealed push in a Notification Service Extension

An iOS app whose [Notification Service Extension](NotificationService/NotificationService.swift) replaces a push's fallback text with the text sealed inside it, using the [Swift port](../../ports/swift) (`openSealed` on swift-sodium's `Clibsodium`, libsodium 1.0.22). The extension can't run JavaScript, which is why the port exists. Docs: [ezpriv.xyz](https://ezpriv.xyz).

## Use case

[Example 10 · Push notifications](../../example/10-push-notifications): the sender's app seals the text to the recipient's public key with `sealForUser(…, context: "notification")`. APNs and the app's server only see ciphertext. The recipient's phone opens it before showing it.

## Flow

```
sender (any ezpriv app)             APNs                 this phone
sealForUser(text, "notification") ─▶ { aps: { alert: fallback,     ─▶ NotificationService.didReceive
                                         "mutable-content": 1 },        │ base64url → openSealed(sealed, "notification", key_A)
                                       ezpriv: base64url(sealed) }      ├─ ok:   title and body from the opened JSON
                                                                        └─ fail: the fallback stays ("New activity")
```

The extension never shows ciphertext: a missing, malformed or altered payload, or the wrong key, keeps the fallback.

Here `key_A` is the fixed `userXWing` pair from [`vectors/vectors.json`](../../vectors/vectors.json), bundled in the extension, so a script can seal to it. A real app reads `key_A` from the keychain it shares with its extension ([example 05](../../example/05-device-and-synced-copies)).

## How to run

Needs Xcode 16 or later and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`); the project is generated from [`project.yml`](project.yml) and not committed.

```bash
cd apps/ios-notifications
xcodegen generate
open EzprivNotifications.xcodeproj    # run the EzprivNotifications scheme, allow notifications
```

To send a push (needs `pnpm build` at the repo root): [`../send-push.ts`](../send-push.ts) seals a message to `userXWing` with libsodium.js, as a sender's app would.

```bash
node apps/send-push.ts ios "Team space" "Ben updated Meeting notes" > push.apns
xcrun simctl push booted xyz.ezpriv.notifications push.apns    # simulator
```

`simctl push` adds the notification without starting service extensions, so the simulator shows the fallback. On a device, a real APNs push with `mutable-content` runs the extension.

## How it's verified

[`Tests/NotificationServiceTests.swift`](Tests/NotificationServiceTests.swift) calls the extension's own `didReceive`, as iOS does, with:

- the X-Wing payload libsodium.js sealed (`vectors.json`): shows "Pizza" / "$12.990";
- the X-Wing payload the Kotlin port sealed (`vectors/cross/kotlin-jna.json`): shows "Pizza";
- an altered byte, text that isn't base64, and no payload: each keeps the fallback.

```bash
xcodebuild test -project EzprivNotifications.xcodeproj -scheme EzprivNotifications \
  -destination 'platform=iOS Simulator,name=iPhone 17'
```

Verified on an iPhone 17 simulator (iOS 26.5, Xcode 26.6): 3 tests, 0 failures. The port itself runs every vector and cross file in [`ports/swift`](../../ports/swift) (`swift test`).

## Limits

- The extension gets about 30 seconds and little memory; X-Wing decapsulation and one XChaCha20-Poly1305 open take milliseconds.
- The test key is public. Never ship it: read `key_A` from the shared keychain.
