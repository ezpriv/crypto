# 002 — A key pair per linked device, with groups picked on the phone

**Status:** Proposed · **Priority:** P1 · **Depends on:** format 3's signing keys (`signingKeys`), for the signed device list

## Situation
- QR sign-in (`sealForLink`, example 11) sends the user's whole key pair, `key_A`, to the computer.
- Linking trusts whoever shows the QR code. A phishing page can show the live code of the attacker's own computer, and the victim's phone sends it `key_A`. WhatsApp Web (OWASP QRLJacking), Discord and Signal (Google Threat Intelligence, Feb 2025) have all been attacked this way. Example 11's "Attacks on device linking" lists the sources.
- Neither 2FA nor the app's QR prefix helps: the code is genuine, and the real user approves it.
- With `key_A`, the attacker can open every group key sealed to the user, past and future. Signing the browser out doesn't take the key back.

## Task
Make a linked device a member with its own key pair and only the groups the user picks on the phone, so linking never sends `key_A` and a device can be removed.

## Why
Phishing can't be fully stopped for QR linking; passkeys are the way to prevent it. This limits what a phished link gets: the groups the user picked, while the device stays linked, instead of the account key forever.

## Action
- **The computer makes the device key pair.** `newLinkRequest` already makes one for the QR code; keep it as the device's key instead of a one-time one. The phone could make it instead, but then the private key would travel to the computer. Made on the computer, it never leaves the one device that uses it, and the user sees the same flow.
- **The phone asks which groups.** After the scan, the confirmation screen lists the user's groups with a checkbox each (none ticked by default), next to what the server saw of the browser. It seals only the ticked group keys to the device's public key with `sealGroupKey`. The device can't open any other group, whatever the server sends it.
- **The phone signs the device in.** With its signing key (`signingKeys`), the phone signs `{deviceId, devicePublicKey, groups, createdAt}`, and members check the signature before sealing anything to a device, so a server can't add one on its own.
- **Removing a device works like removing a member** (example 08): drop it from the signed list, then make a new key for each group it had and seal it to the remaining members and devices.
- **Later changes go through the phone.** Giving a device another group, or a new key version of one it has, needs a signed-in phone to seal it. Rotation (08) seals new keys to the devices in each group's list.
- **Values sealed to the user** (`sealForUser`: pushes, example 10; sealed ingest, example 09) are sealed to `key_A`, which the device no longer has. Either those stay on the phone, or senders seal to each device in the user's signed list. Decide per use case.
- **Format:** a new label (`ezpriv/device`) for the signed entry, a format version, `SPEC.md`, vectors and new tests for every refusal: an unsigned device, a signature from another user, a group not in the entry, a removed device.
- Keep `sealForLink` for one release, then deprecate it. Example 11 moves to the device flow.

## Result
A phished QR link gets only the groups the user ticked, and only until they remove the device. `key_A` stays on the phone. The phone shows every linked device with its groups, and removing one makes new keys for those groups.
