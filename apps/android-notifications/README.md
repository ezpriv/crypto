# Android: open a sealed push before showing it

An Android app that opens a push's sealed text with the [Kotlin port](../../ports/kotlin) (`openSealed` through JNA on libsodium 1.0.22) and posts a notification with it. A `FirebaseMessagingService` can't run JavaScript, which is why the port exists. The app compiles the port's source as is. Docs: [ezpriv.xyz](https://ezpriv.xyz).

## Use case

[Example 10 · Push notifications](../../example/10-push-notifications): the sender's app seals the text to the recipient's public key with `sealForUser(…, context: "notification")`. FCM and the app's server only see ciphertext. The recipient's phone opens it before showing it.

## Flow

```
sender (any ezpriv app)             FCM data message        this phone
sealForUser(text, "notification") ─▶ { ezpriv: base64url } ─▶ onMessageReceived(data) ─▶ Push.show(context, data)
                                                                │ base64url → openSealed(sealed, "notification", key_A)
                                                                ├─ ok:   title and body from the opened JSON
                                                                └─ fail: "New activity" / "Open the app to see it"
```

To run without a Firebase project, [`PushReceiver`](app/src/main/kotlin/xyz/ezpriv/notifications/PushReceiver.kt) stands in for `FirebaseMessagingService` and takes the same `ezpriv` field from an `adb` broadcast. In a real app, `onMessageReceived(message)` calls `Push.show(this, message.data)` ([`Push.kt`](app/src/main/kotlin/xyz/ezpriv/notifications/Push.kt)).

Here `key_A` is the fixed `userXWing` pair from [`vectors/vectors.json`](../../vectors/vectors.json), read from the app's assets, so a script can seal to it. A real app keeps `key_A` in storage protected by the Android Keystore.

## How to run

Needs the Android SDK (platform 36), JDK 17, and `npm install` in [`../react-native`](../react-native) first: it fetches the react-native-libsodium fork, whose `libsodium.so` (1.0.22, four ABIs) the build copies into the APK. JNA comes from Maven Central as `net.java.dev.jna:jna:5.19.1@aar`.

```bash
cd apps/android-notifications
./gradlew installDebug                 # open the app once and allow notifications
```

To send a push (needs `pnpm build` at the repo root): [`../send-push.ts`](../send-push.ts) seals a message to `userXWing` with libsodium.js, as a sender's app would.

```bash
adb shell am broadcast -n xyz.ezpriv.notifications/.PushReceiver -a xyz.ezpriv.PUSH \
  --es ezpriv "$(node apps/send-push.ts android 'Team space' 'Ben updated Meeting notes')"
```

## How it's verified

[`PushTest.kt`](app/src/androidTest/kotlin/xyz/ezpriv/notifications/PushTest.kt) runs on the device, with Android's libsodium and JNA:

- the X-Wing payloads sealed by libsodium.js (`vectors.json`), Swift (`cross/swift-sodium.json`) and the port on the JVM (`cross/kotlin-jna.json`): each shows "Pizza" / "$12.990";
- an altered byte, text that isn't base64, and no payload: each gives the fallback.

```bash
./gradlew connectedDebugAndroidTest
```

The port itself runs every vector and cross file on the JVM in [`ports/kotlin`](../../ports/kotlin) (`./gradlew test`).

## Limits

- `onMessageReceived` must finish in about 10 seconds; opening takes milliseconds.
- The test key is public. Never ship it.
