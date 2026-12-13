# Apps

Small apps that run ezpriv where [`example/`](../example) can't: on phones, with each platform's own libsodium binding. Each shows a use case working end to end on a device, and has tests that prove a ciphertext made by one library opens with another. Docs: [ezpriv.xyz](https://ezpriv.xyz).

| App | Runs on | Library | Use cases | Verified by |
|---|---|---|---|---|
| [`react-native`](react-native) | iOS, Android | `@ezpriv/crypto` on [react-native-libsodium](https://github.com/mvargas33/react-native-libsodium/tree/feat/xwing-kem) (fork with X-Wing) | Account setup, group rows, push, QR sign-in, downgrade refusal | Every check on screen; the same checks in `pnpm test`; its seals in `vectors/cross/` |
| [`ios-notifications`](ios-notifications) | iOS | [Swift port](../ports/swift) on swift-sodium | Opening a sealed push in a Notification Service Extension | XCTest calling the extension's `didReceive` |
| [`android-notifications`](android-notifications) | Android | [Kotlin port](../ports/kotlin) on JNA | Opening a sealed push before showing it | Instrumented test on the device |

[`send-push.ts`](send-push.ts) seals a notification the way a sender's app would, for either notification app.

## Who opens what

Every library seals to the same test keys from [`vectors/vectors.json`](../vectors/vectors.json), and every other one opens it:

| Sealed by ↓ / opened by → | Node (libsodium.js) | Swift port | Kotlin port (JVM) | React Native iOS | React Native Android | iOS extension | Android app |
|---|---|---|---|---|---|---|---|
| libsodium.js (`vectors.json`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Swift (`cross/swift-sodium.json`) | ✅ | ✅ | ✅ | ✅ | ✅ | | ✅ |
| Kotlin (`cross/kotlin-jna.json`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| React Native iOS (`cross/react-native-ios.json`) | ✅ | ✅ | ✅ | | ✅ | | |
| React Native Android (`cross/react-native-android.json`) | ✅ | ✅ | ✅ | ✅ | | | |

Each row is checked for both suites, X25519 (`0x01`) and X-Wing (`0x02`), except the notification apps, which hold only the X-Wing key. All of them also pass the [X-Wing draft's own vectors](../vectors/xwing.json) through their binding.

## Not in CI

CI runs `pnpm test`, which includes the React Native app's checks on Node and opens every cross file, plus the Swift and Kotlin port tests. The apps themselves need a simulator or emulator, so they're run by hand with the commands in each README.
