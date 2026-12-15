# Changelog

Versions follow semver; before 1.0, a breaking change bumps the minor. Every byte is in [SPEC.md](SPEC.md).

## 0.4.0

Devices: a linked browser keeps its own key pair and only the group keys the user picked on the phone, instead of `key_A`. Implements improvement 002.

### Added
- `newDeviceKeys()`: a device's own key pair, of kind `kem`. `newLinkRequest`'s key pair is now kept as the device's key.
- `signDevice` / `verifyDevice`: a device entry `{ userId, deviceId, devicePublicKey, groups, createdAt }` (`groups`: group ids or `"all"`), signed by the user's signing key, label `ezpriv/device`, device version 1. `verifyDevice` checks the identity with `verifyIdentity` and that the entry names that user.
- `signDeviceList` / `verifyDeviceList` / `checkDevice`: the user's whole device list, signed with a rising `sequence`, label `ezpriv/devices`. Readers pass the highest sequence they've seen and refuse a lower one (`old device list`), so a server can't hide a removal or bring a removed device back; `checkDevice` refuses a device not in the list (`device removed`) or a group its entry doesn't name (`group not in device entry`).
- `linkDevice` (phone) / `openDeviceLink` (computer): QR linking without `key_A`. The phone signs the entry, seals the ticked group keys to the device with `sealGroupKey`, and binds them in `box` (label `ezpriv/device-link`) to the QR secret, `channelId` and `userId`. The computer checks the box, the secret, the identity's signing key, the entry and every group key before saving anything.
- Types `DeviceEntry`, `DeviceList`, `Identity`, `GroupKey`, `SealedGroupKey`, and `DEVICE_FORMAT` (1).
- SPEC.md "Devices", vectors `signDevice`, `signDeviceList` and `linkDevice` (both suites), and the same checks in `apps/checks.ts`.
- Tests for every refusal: an unsigned entry, an entry signed by or naming another user, a group not in the entry, a removed device, a lower list sequence, a box replayed to another channel or user, and a wrong QR secret.

### Changed
- Example 11 links a computer with a device key and the ticked groups, then unlinks it and rotates its groups. Example 08 and 10 explain removing a device and pushes to a device.
- `sealGroupKey`/`openGroupKey` and `sealForUser`/`openSealed` work with a device key pair unchanged; documented in README and SPEC.md.

### Deprecated
- `sealForLink` and `openLink`: they send `key_A` itself to whoever showed the QR code. They still work in 0.4 and will be removed in the next minor release.

### Unchanged
- Every byte format 3 already wrote, the defaults (X-Wing only), the derived keys and the cross files in `vectors/cross/`. The Swift and Kotlin ports need no change.

## 0.3.0

Format 3: X-Wing by default, Ed25519 signatures (group keys, sealed values, identities, row lists), padding, key versions and key commitment for rows, 18 recovery words.
