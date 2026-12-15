# 10 · Push notifications

**Feature.** When Ben updates a shared record, Ana and Carla get a push that reads "Ben updated Meeting notes", while the server, Apple and Google only ever see "New activity". Behind that, Ben's app seals the text once per recipient with `sealForUser` (context `notification`), signed with Ben's signing key. The push carries a generic fallback text, the sender's id and the sealed bytes. The recipient's phone opens them with `openSealed` and Ben's signing public key before showing the notification, so a push the server wrote itself shows only the fallback.

**Why.** A notification's text is often the most sensitive part: who did what, and in which group. Without sealing, it would pass in the clear through the server, APNs and FCM.

## Flow

```mermaid
sequenceDiagram
    participant Ben as Ben's phone
    participant Server
    participant Push as APNs or FCM
    participant Ana as Ana's phone
    Ben->>Ben: sealForUser per recipient, context notification, signed by Ben
    Ben->>Server: one sealed payload per recipient
    Server->>Push: fallback text plus the sealed bytes, mutable-content 1
    Push->>Ana: the push
    Ana->>Ana: the notification extension reads key_A from the shared keychain
    Ana->>Ana: openSealed, context notification, Ben's signing key
    alt opened
        Ana->>Ana: shows Ben updated Meeting notes
    else cannot open
        Ana->>Ana: shows the fallback, New activity
    end
```

## Code

From [`index.ts`](index.ts):

```ts
// Ben's phone, per recipient
const sealed = ez.sealForUser({ value, context: "notification", publicKey, signer: bensSigner });
const payload = { aps: { alert: fallback, "mutable-content": 1 }, from: "ben", ezpriv: toB64url(sealed) };

// the recipient's phone: Ben's signing key as checked earlier (see 06)
const signerPublicKey = signingKeys.get(String(payload.from));
ez.openSealed({ sealed, context: "notification", keyPair, signerPublicKey });
```

The notification code can't run JavaScript, so it uses the ports, tested against the same vectors:

- **iOS:** a Notification Service Extension calling `openSealed` from [`ports/swift`](../../ports/swift), with `key_A` from a keychain access group shared with the app ([05](../05-device-and-synced-copies)).
- **Android:** a `FirebaseMessagingService` calling `openSealed` from [`ports/kotlin`](../../ports/kotlin), tested on a device in [`apps/android-notifications`](../../apps/android-notifications).

**Browsers** hold their own device key, never `key_A` ([11](../11-qr-sign-in)), so a push to one is sealed to the device's public key instead, with the same `sealForUser`, and its service worker opens it with `openSealed` and the device key pair, unchanged. Seal one copy per push token: to the browser's device key, or to the user's key for the phone app.

Both ports take the same `signerPublicKey`. The extension reads the senders' signing keys the app checked from the same shared storage as `key_A`.

| Function | Spec |
|---|---|
| `sealForUser`, `openSealed` | [Ciphertexts](../../SPEC.md#ciphertexts) |

## Pros

- The text exists in the clear only on the sender's and the recipient's phones.
- Signed by the sender: a push the server or anyone else wrote, unsigned or signed by another key, shows only the fallback.
- The fallback text means a push still makes sense when it can't be opened (signed out, no key on this device yet, unknown sender).
- Sealing to an X-Wing key adds about 1.2 KB (suite byte, 1120-byte X-Wing ciphertext, nonce, tag, context header), the signature 64 bytes, and padding up to 12% of the text. In base64 a short push is about 1.8 KB, under APNs' and FCM's 4 KB.
- The context is bound: sealed inbound data ([09](../09-sealed-ingest)) can't be shown as a notification.

## Cons and limits

- **The sender's signing key must already be on the phone.** The extension can't fetch and check a new one while the phone is locked, so pushes from someone not yet checked show the fallback.
- **The sender seals once per recipient,** using public keys from the server. A server can still hand out its own key pair as a member's until members compare fingerprints ([SPEC.md, Limits](../../SPEC.md#limits)).
- **Metadata is visible:** who notifies whom, when, and the payload's size bucket.
- **iOS needs `mutable-content`** and a Notification Service Extension. Its key must be readable while the phone is locked, which is a trade-off ([05](../05-device-and-synced-copies)).

## Run it

```bash
pnpm build
node example/10-push-notifications/index.ts
```
