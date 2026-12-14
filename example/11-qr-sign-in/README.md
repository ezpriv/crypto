# 11 · Sign in on a computer by QR code

**Feature.** On the web version, the user scans a QR code with the phone, confirms, and the computer is signed in with all their data, without typing a password. Behind that, the computer makes a one-time key pair and secret (`newLinkRequest`) and opens a channel on the server, which returns a `channelId` and a `receiveToken`. The QR code shows the channel, the one-time public key and the secret. The phone seals the user's key pair for that computer (`sealForLink`), and the server ties the channel to the user and creates a session. The computer receives with its `receiveToken`, opens the keys (`openLink`) and checks the public key is the account's.

**Why.** Typing a long password on a shared or new computer is slow and exposes it to keyloggers. The phone already holds `key_A`, and the QR code is a channel from screen to camera that the server never sees.

## Flow

```mermaid
sequenceDiagram
    participant Computer
    participant Server
    participant Phone as Ana's phone, signed in
    Computer->>Computer: newLinkRequest gives a one-time key pair and secret
    Computer->>Server: open a channel
    Server-->>Computer: channelId and receiveToken, keeps a hash of the token
    Computer->>Computer: QR example-link:1:channelId:publicKey:secret
    Phone->>Computer: scans the QR code from the screen
    Phone->>Phone: the user confirms linking a new browser
    Phone->>Phone: sealForLink with Ana's keys, channelId, userId
    Phone->>Server: the sealed keys for the channel
    Server->>Server: ties the channel to Ana and creates a session
    Computer->>Server: receive with receiveToken, once
    Server-->>Computer: userId, sealed keys, session
    Computer->>Computer: openLink, then compares the public key with the account's
```

## Code

From [`index.ts`](index.ts):

```ts
// computer
const link = ez.newLinkRequest();
const qr = `example-link:1:${channelId}:${toB64url(link.publicKey)}:${toB64url(link.secret)}`;

// phone, after the user confirms
const { channelId, linkPublicKey, linkSecret } = parseQr(qr);
const sealed = ez.sealForLink({ userKeys: ana, channelId, userId: "ana", linkPublicKey, linkSecret });

// computer, after receiving with its receiveToken
const keys = ez.openLink({ sealed, channelId, userId, linkKeys: link });
assert.deepEqual(keys.publicKey, accountPublicKey);
```

The `example-link:` prefix is the app's own, so neither another app nor the system camera acts on the code. `receiveToken` is not in it.

| Function | Spec |
|---|---|
| `newLinkRequest`, `sealForLink`, `openLink` | [Ciphertexts](../../SPEC.md#ciphertexts) (Linked) |

## What the example shows failing

| Attacker | Has | Fails because |
|---|---|---|
| Knows only the computer's public key | `channelId`, public key, no secret | Their sealed keys don't decrypt under the real secret: `cannot decrypt` |
| A photo of the QR code | `channelId`, public key, secret | No `receiveToken`, so the server gives nothing. And the sealed keys open only with the computer's private key, which never left it: `cannot open` |
| A phone sending a private key of another pair | a mismatched key pair | `openLink` checks the pair: `linked keys don't match` |

## Pros

- No password typed on the computer. The server never sees the secret, and never sees `key_A`.
- Only someone who read the QR code can make a link the computer accepts, so a server can't push its own keys to the computer.
- A photo of the code can't receive the session or open the keys.
- The channel works once and the computer checks the public key, so a replayed or swapped link is caught.

## Cons and limits

- **Linking trusts whoever shows the QR code.** If an attacker gets the user to scan the attacker's code (a phishing page that shows its own QR), the attacker's computer gets `key_A` ([SPEC.md, Limits](../../SPEC.md#limits)). The phone must ask the user to confirm, with what the server saw of that browser (type, rough location), and the app's prefix keeps other apps from scanning it for you.
- **The QR code is secret until it's used.** A photo of it is enough to forge a link to that computer. Keep channels short-lived.
- **The QR code is large.** An X-Wing public key is 1216 bytes, so the code carries about 1.7 KB of text and is dense. Show it big enough for a phone camera to read from the screen.
- **The browser then holds `key_A`,** with the risks of any web copy ([05](../05-device-and-synced-copies)): scripts on the page can read it. Offer "sign out of all browsers".
- **The whole key pair moves.** There's no per-device key to revoke. Removing a computer's access means signing it out; it keeps any key it copied. [Improvement 002](../../.agents/improvements/002-device-keys.md) plans a key pair per linked device instead.

## Attacks on device linking

Every app that signs in a second screen by QR code has the same weak point: the phone can't tell whose screen it scanned. WhatsApp Web, Discord and Signal have all been attacked this way:

- **WhatsApp Web** is the attack's original target. OWASP's [QRLJacking](https://owasp.org/www-community/attacks/Qrljacking) project ([tool](https://github.com/OWASP/QRLJacking)) puts WhatsApp's live login code on a phishing page.
- **Discord** users are sent QR codes as "free Nitro" or by fake support agents. Scanning one with Discord's own scanner signs the attacker in without the password or 2FA ([Discord](https://discord.com/safety/securing-your-discord-account), [Malwarebytes](https://www.malwarebytes.com/blog/scams/2022/07/discord-shame-channel-goes-phishing)).
- **Signal** accounts were linked to devices run by Russia-aligned groups through fake group invites and security alerts, so every new message reached the attacker too ([Google Threat Intelligence, Feb 2025](https://cloud.google.com/blog/topics/threat-intelligence/russia-targeting-signal-messenger)).

Here linking sends `key_A` itself, so a phished link costs more than a session: the attacker can open every group key sealed to the user, before and after, until the user moves to new keys.

| Attack | How | What stops it here | Gap |
|---|---|---|---|
| **Phishing with a relayed QR code** (QRLJacking) | The attacker opens the real sign-in on their computer and shows its live QR code on a fake page. The victim scans it with the real app and confirms | Only the phone's confirmation, which shows what the server saw of the browser | **Open.** The code is genuine, so the `example-link:` prefix, origin checks and codes shown on screen are all relayed too |
| **2FA as the fix** | A code typed on the computer or on the phone | Nothing: the fake page asks for the code and forwards it in real time | Extra factors prove who the user is. The real user approving the wrong screen is the attack |
| **Photo of the QR code** | Someone photographs the screen before the phone scans it | The photo lacks `receiveToken`, and the keys open only with the computer's one-time private key | A photo can still forge a link *to* that computer, so keep channels short-lived |
| **A QR code from another app or the system camera** | A code from somewhere else asks the app to link | The `example-link:` prefix, and the app's own scanner | — |
| **A server that pushes its own keys** | The server answers the computer with keys it knows | The secret goes from screen to camera, so the server can't make a link the computer accepts | — |
| **Replay or swap** | An old or changed link is sent again | Single-use channel, and `openLink` checks the key pair and the account's public key | — |
| **Unlocked phone in someone else's hands** | They scan their own computer's code with the victim's phone | Ask for Face ID, a fingerprint or the phone's passcode before confirming | App code |
| **Confirming without reading** | Repeated or rushed prompts | A confirmation with the browser, the city, and a warning when the computer's network isn't the phone's | App code |
| **A link nobody notices** | Signal had no alert for new linked devices | A "new browser linked" alert on every device, a list of linked browsers, and "sign out of all browsers" | App code |
| **Scripts on the web page** | Script injection or a bad dependency reads `key_A` in the browser ([05](../05-device-and-synced-copies)) | A strict Content-Security-Policy | Open while the browser holds `key_A` |
| **A linked browser that keeps the key** | A signed-out browser still has the `key_A` it copied | Nothing | Open, see improvement 002 |

What closes the phishing gap is a check the attacker can't relay, because it's tied to the place rather than the person:

1. **Passkeys first** ([04](../04-passkey-prf)). Browsers only use a passkey on the site it belongs to, and signing in on a computer with a phone's passkey needs Bluetooth between them. Make it the main way to sign in on a computer, and keep the QR code as the fallback.
2. **Per-device keys** ([improvement 002](../../.agents/improvements/002-device-keys.md)). The computer gets its own key pair and only the groups the user picks on the phone, so a phished link exposes those groups while it stays linked, never `key_A`, and can be revoked.

## Run it

```bash
pnpm build
node example/11-qr-sign-in/index.ts
```
