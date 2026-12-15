# 11 · Sign in on a computer by QR code

**Feature.** On the web version, the user scans a QR code with the phone, confirms, ticks the groups the computer may open, and the computer is signed in with those groups, without typing a password. Behind that, the computer makes its own device key pair and a one-time secret (`newLinkRequest`) and opens a channel on the server, which returns a `channelId` and a `receiveToken`. The QR code shows the channel, the device's public key and the secret. The phone signs a device entry for the computer, seals each ticked group key to the device key, and binds both to the QR code (`linkDevice`); it also signs the user's device list again with the new entry. The server ties the channel to the user and creates a session. The computer receives with its `receiveToken`, checks everything (`openDeviceLink`) and stores its device key and the group keys. `key_A` never leaves the phone.

**Why.** Typing a long password on a shared or new computer is slow and exposes it to keyloggers. The phone already holds `key_A`, and the QR code is a channel from screen to camera that the server never sees. Sending `key_A` itself (the deprecated `sealForLink`) would hand every group, forever, to whoever showed the code; a device key gets only the groups ticked, until it's removed.

## Flow

```mermaid
sequenceDiagram
    participant Computer
    participant Server
    participant Phone as Ana's phone, signed in
    participant Ben as Ben, a member of "trip"
    Computer->>Computer: newLinkRequest gives its device key pair (kept) and a one-time secret
    Computer->>Server: open a channel
    Server-->>Computer: channelId and receiveToken, keeps a hash of the token
    Computer->>Computer: QR example-link:1:channelId:publicKey:secret
    Phone->>Computer: scans the QR code from the screen
    Phone->>Phone: the user confirms and ticks "trip"
    Phone->>Phone: linkDevice: signed entry, "trip" sealed to the device key, box bound to the secret
    Phone->>Phone: signDeviceList with the laptop, sequence 1
    Phone->>Server: entry, signature, sealed group keys, box, signed list
    Server->>Server: ties the channel to Ana, stores the list, creates a session
    Computer->>Server: receive with receiveToken, once
    Server-->>Computer: userId, what the phone sent, session
    Computer->>Server: Ana's identity, with the session
    Computer->>Computer: openDeviceLink checks box, secret, identity, entry and every group key, then saves
    Ben->>Server: Ana's device list, before sealing a new "trip" key
    Ben->>Ben: verifyDeviceList (not below the sequence he saw), checkDevice for "trip"
    Note over Phone,Ben: Unlinking
    Phone->>Server: signDeviceList without the laptop, sequence 2
    Phone->>Server: a new "trip" key version, sealed to Ana, Ben and their remaining devices for "trip"
```

## Code

From [`index.ts`](index.ts):

```ts
// 1. computer
const laptop = ez.newLinkRequest(); // its device key pair, kept, and a one-time secret
const qr = `example-link:1:${channelId}:${toB64url(laptop.publicKey)}:${toB64url(laptop.secret)}`;

// 2. phone, after the user confirms and ticks "trip"
const { channelId, linkPublicKey, linkSecret } = parseQr(qr);
const sent = ez.linkDevice({
  userKeys: ana, userId: "ana", deviceId: "laptop", groups: ["trip"], createdAt: Date.now(),
  groupKeys: [{ groupId: "trip", keyVersion: 1, groupKey }], channelId, linkPublicKey, linkSecret,
});
const list = { userId: "ana", sequence: 1, devices: [sent.device] };
const signature = ez.signDeviceList({ ...list, signer: ez.signingKeys(ana) });

// 3. computer, after receiving with its receiveToken and fetching Ana's identity
const { groupKeys } = ez.openDeviceLink({ ...sent, channelId, userId, linkKeys: laptop, identity });

// members, before sealing a group key to one of Ana's devices
ez.verifyDeviceList({ list, identity, lastSequence });
const device = ez.checkDevice({ devices: list.devices, deviceId, groupId });

// 4. unlinking: a new list without the device, then a new key version for each of its groups
const next = { userId: "ana", sequence: 2, devices: [] };
ez.signDeviceList({ ...next, signer });
ez.sealGroupKey({ groupId: "trip", keyVersion: 2, groupKey: ez.newGroupKey(), publicKey, signer });
```

The `example-link:` prefix is the app's own, so neither another app nor the system camera acts on the code. `receiveToken` is not in it.

| Function | Spec |
|---|---|
| `newLinkRequest`, `linkDevice`, `openDeviceLink` | [Devices](../../SPEC.md#devices), [Ciphertexts](../../SPEC.md#ciphertexts) (Linked) |
| `signDevice`, `verifyDevice`, `signDeviceList`, `verifyDeviceList`, `checkDevice` | [Devices](../../SPEC.md#devices), [Signatures](../../SPEC.md#signatures) |
| `sealGroupKey`, `openGroupKey` to a device | [Devices](../../SPEC.md#devices) |

Pushes to the computer use `sealForUser` with the device's public key, and `openSealed` with its key pair, unchanged.

## What the example shows failing

| Attacker | Has | Fails because |
|---|---|---|
| Knows only the computer's public key (the server, say) | `channelId`, public key, no secret | Their box doesn't decrypt under the real secret, so they can't plant an entry or group keys: `cannot decrypt` |
| A server that serves its own identity as Ana's | a signing key it holds | The box names the phone's signing key: `device link doesn't match` |
| A photo of the QR code | `channelId`, public key, secret | No `receiveToken`, so the server gives nothing; the group keys open only with the computer's private key |
| A box replayed to another channel or user | a box from another link | `channelId` and `userId` are in the box: `wrong context` |
| A server that serves the old device list after an unlink | Ana's earlier signed list | Ben has seen a higher sequence: `old device list` |
| A server that asks Ben to seal to the removed laptop | the laptop's old signed entry | It isn't in the newest list: `device removed` |
| The removed laptop | the device key | The new key version isn't sealed to it: `cannot open` |

## Pros

- No password typed on the computer, and `key_A` never leaves the phone. The server never sees the secret.
- The computer gets only the groups ticked on the phone (none by default). Phishing the QR code gets those groups while the device stays linked, not the account.
- Only someone who read the QR code can make a link the computer accepts, and every group key is signed by the user, so a server can't push its own keys to the computer.
- Removing a device is a signed list with a higher sequence, so the server can neither hide it nor bring the device back.
- The device key also receives pushes (`sealForUser`), so the browser's service worker can open them.

## Cons and limits

- **Linking trusts whoever shows the QR code.** If an attacker gets the user to scan the attacker's code (a phishing page that shows its own QR), the attacker's computer gets the ticked groups until the user removes it ([SPEC.md, Limits](../../SPEC.md#limits)). The phone must ask the user to confirm, with what the server saw of that browser (type, rough location), and should tick nothing by default.
- **The QR code is secret until it's used.** A photo of it is enough to forge a link to that computer. Keep channels short-lived.
- **The QR code is large.** An X-Wing public key is 1216 bytes, so the code carries about 1.7 KB of text and is dense. Show it big enough for a phone camera to read from the screen.
- **The browser holds the device key and its groups' keys,** with the risks of any web copy ([05](../05-device-and-synced-copies)): scripts on the page can read them. Wrap them with a non-extractable WebCrypto key in IndexedDB, and keep a strict Content-Security-Policy.
- **Removing a device rotates its groups.** Each group it had gets a new key version, sealed to the remaining members and devices ([08](../08-member-removal)); the removed device keeps what it already read.
- **Changes go through a phone.** Another group, or a new key version for a group it has, needs a member to seal it to the device. A new member trusts the first device list they see; after that, they refuse a lower sequence.

## Attacks on device linking

Every app that signs in a second screen by QR code has the same weak point: the phone can't tell whose screen it scanned. WhatsApp Web, Discord and Signal have all been attacked this way:

- **WhatsApp Web** is the attack's original target. OWASP's [QRLJacking](https://owasp.org/www-community/attacks/Qrljacking) project ([tool](https://github.com/OWASP/QRLJacking)) puts WhatsApp's live login code on a phishing page.
- **Discord** users are sent QR codes as "free Nitro" or by fake support agents. Scanning one with Discord's own scanner signs the attacker in without the password or 2FA ([Discord](https://discord.com/safety/securing-your-discord-account), [Malwarebytes](https://www.malwarebytes.com/blog/scams/2022/07/discord-shame-channel-goes-phishing)).
- **Signal** accounts were linked to devices run by Russia-aligned groups through fake group invites and security alerts, so every new message reached the attacker too ([Google Threat Intelligence, Feb 2025](https://cloud.google.com/blog/topics/threat-intelligence/russia-targeting-signal-messenger)).

With the deprecated `sealForLink`, linking sent `key_A` itself, so a phished link cost more than a session: every group key sealed to the user, before and after. With a device key, it costs the groups the user ticked, until they remove the device.

| Attack | How | What stops it here | Gap |
|---|---|---|---|
| **Phishing with a relayed QR code** (QRLJacking) | The attacker opens the real sign-in on their computer and shows its live QR code on a fake page. The victim scans it with the real app and confirms | Only the phone's confirmation, which shows what the server saw of the browser | **Open.** The code is genuine, so the `example-link:` prefix, origin checks and codes shown on screen are all relayed too |
| **2FA as the fix** | A code typed on the computer or on the phone | Nothing: the fake page asks for the code and forwards it in real time | Extra factors prove who the user is. The real user approving the wrong screen is the attack |
| **Photo of the QR code** | Someone photographs the screen before the phone scans it | The photo lacks `receiveToken`, and the group keys open only with the computer's device private key, which never leaves it | A photo can still forge a link *to* that computer, so keep channels short-lived |
| **A QR code from another app or the system camera** | A code from somewhere else asks the app to link | The `example-link:` prefix, and the app's own scanner | — |
| **A server that pushes its own keys** | The server answers the computer with keys or an identity it knows | The secret goes from screen to camera, so the server can't make a box the computer accepts, and the box names the phone's signing key | — |
| **Replay or swap** | An old or changed link is sent again, or to another channel or user | Single-use channel; the box carries `channelId` and `userId`, and binds the entry | — |
| **Unlocked phone in someone else's hands** | They scan their own computer's code with the victim's phone | Ask for Face ID, a fingerprint or the phone's passcode before confirming | App code |
| **Confirming without reading** | Repeated or rushed prompts | A confirmation with the browser, the city, and a warning when the computer's network isn't the phone's | App code |
| **A link nobody notices** | Signal had no alert for new linked devices | A "new browser linked" alert on every device, a list of linked browsers, and "sign out of all browsers" | App code |
| **Scripts on the web page** | Script injection or a bad dependency reads the device's keys in the browser ([05](../05-device-and-synced-copies)) | A strict Content-Security-Policy | Open for the groups the device holds, never `key_A` |
| **A linked browser that keeps its keys** | A removed browser still has the group keys it opened | A new key version for each of its groups, sealed only to the newest device list | It keeps what it already read |

What closes the phishing gap is a check the attacker can't relay, because it's tied to the place rather than the person:

1. **Passkeys first** ([04](../04-passkey-prf)). Browsers only use a passkey on the site it belongs to, and signing in on a computer with a phone's passkey needs Bluetooth between them. Make it the main way to sign in on a computer, and keep the QR code as the fallback.
2. **Per-device keys** (this example). The computer gets its own key pair and only the groups the user picks on the phone, so a phished link exposes those groups while it stays linked, never `key_A`, and can be revoked.

## Run it

```bash
pnpm build
node example/11-qr-sign-in/index.ts
```
