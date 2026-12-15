# 08 · Removing a member

**Feature.** A member leaves the group or is removed, and from then on can't read what the group adds. Behind that, a remaining member's phone makes a new group key (version 2) and seals it only to the members who stay, signed with her signing key. The version is bound into each sealed copy and each row. New rows use version 2. Old rows keep version 1, so nothing is re-encrypted. The removed member keeps version 1, which they already had, but never gets version 2.

**Why.** The server stops sending rows to a removed member, but that's access control on a server the app doesn't fully trust. A new key makes sure that even with the server's help, the removed member can't read new rows.

## Flow

```mermaid
sequenceDiagram
    participant Ana as Ana's phone
    participant Server
    participant Ben as Ben's phone
    participant Carla as Carla's phone, removed
    Note over Ana,Carla: Version 1 is sealed to Ana, Ben and Carla
    Ana->>Server: remove Carla
    Server->>Server: drops Carla and her sealed copy
    Ana->>Ana: newGroupKey, version 2
    Ana->>Server: sealGroupKey version 2 to Ana and Ben only, signed by Ana
    Ana->>Server: new rows with keyVersion 2
    Ben->>Server: sealed keys and rows
    Ben->>Ben: openGroupKey versions 1 and 2, checking Ana's signature
    Ben->>Ben: decryptRow with the key for each row's keyVersion
    Carla->>Carla: still has version 1 from before, no version 2
```

## Code

From [`index.ts`](index.ts):

```ts
const anaSigner = ez.signingKeys(people.ana);
const sealed = ez.sealGroupKey({ groupKey, groupId, keyVersion: version, publicKey, signer: anaSigner });
groupKeys.set(`${groupId}/${version}/${userId}`, sealed); // version 2: Ana and Ben only
const data = ez.encryptRow({ value: text(value), groupKey, keyVersion: version, table: "records", rowId });

// any member: open each version, checking Ana signed it
ez.openGroupKey({ sealed, groupId, keyVersion, keyPair, signerPublicKey: anaSigner.publicKey });
// the key for a row is the one with the row's keyVersion
const groupKey = keys.get(row.keyVersion);
ez.decryptRow({ encrypted: row.data, groupKey, keyVersion: row.keyVersion, table: "records", rowId });
```

| Function | Spec |
|---|---|
| `newGroupKey` | [Primitives](../../SPEC.md#primitives) |
| `signingKeys`, `sealGroupKey`, `openGroupKey` | [Ciphertexts](../../SPEC.md#ciphertexts), [Signatures](../../SPEC.md#signatures) |
| `encryptRow`, `decryptRow` | [Ciphertexts](../../SPEC.md#ciphertexts) |

## Pros

- Removing someone costs one new key and one sealed copy per remaining member. No row is re-encrypted.
- The removed member can't read new rows, even with the server's help, and can't open anyone else's sealed copy of version 2.
- The key version is bound into each sealed copy and each row. If the server relabels Ben's version 2 copy as version 1, `openGroupKey` refuses it with `ezpriv: wrong context`, and a row under the wrong version is `ezpriv: cannot decrypt`.
- Each sealed copy is signed, so the server can't seal a version 2 of its own to the members.
- The same steps work when a key may have leaked, for example through an invite link ([07](../07-invite-link)) or a member's old `key_A` ([03](../03-recover-with-words)).
- **Removing a linked device works the same way** ([11](../11-qr-sign-in)): the user signs their device list again without it, with a higher `sequence` (`signDeviceList`), then each group the device had gets a new key version, sealed to the remaining members and to each of their devices that `checkDevice` allows for that group. Members refuse the old list (`verifyDeviceList`: `old device list`) and the removed device (`checkDevice`: `device removed`).

## Cons and limits

- **No taking back.** The removed member already had version 1 and every row they downloaded. Re-encrypting old rows with version 2 doesn't change that.
- **The app does the bookkeeping:** which version encrypted each row, and which versions each member holds. The library checks the version you pass, but doesn't record it.
- **Someone has to be online** to make version 2. Until then, new rows would go out under version 1. Block writes until the new key exists.
- **A server can still pose as a member.** Signatures stop it from sealing its own group key, but it can hand out its own key pair as a member's, and Ana's phone would then seal version 2 to it. Members catch it only by comparing fingerprints ([06](../06-group-rows), [SPEC.md, Limits](../../SPEC.md#limits)).

## Run it

```bash
pnpm build
node example/08-member-removal/index.ts
```
