# 13 · Migrating existing plain rows

**Feature.** An app that already has groups with plain data ships end-to-end encryption, and existing groups switch over without losing a row. Behind that, the first member to update makes the group key, encrypts every plain row and uploads them all. The server checks that every plain row has an encrypted counterpart (same ids, same count) and only then writes them and clears the plain copies, all at once. Members who update later get their sealed copy of the key from another member's app, signed by that member, since the server can't make one.

**Why.** The server can't encrypt for the group: it must not hold the key. So a client has to do it, and the switch must never leave a group with some rows missing or half encrypted.

## Flow

```mermaid
sequenceDiagram
    participant Ana as Ana's phone, updated
    participant Server
    participant Ben as Ben's phone
    Ana->>Ana: createUserKeys, signingKeys, newGroupKey
    Ana->>Server: get the group's plain rows
    Ana->>Ana: encryptRow for each one, same row ids, keyVersion 1
    Ana->>Server: encrypted rows and the key sealed to Ana, signed by Ana
    alt same ids and same count
        Server->>Server: one transaction: write encrypted, clear plain
    else a row was added meanwhile
        Server-->>Ana: rows changed, encrypt again
    end
    Ben->>Server: updates later and publishes his public key
    Server-->>Ana: Ben has no group key yet
    Ana->>Server: sealGroupKey to Ben, signed by Ana
    Ben->>Ben: openGroupKey, checking Ana's signature
    Ben->>Ben: decryptRow for every row
```

## Code

From [`index.ts`](index.ts):

```ts
// Ana's app
const anaSigner = ez.signingKeys(ana);
const sealedKey = ez.sealGroupKey({ groupKey, groupId, keyVersion: 1, publicKey: ana.publicKey, signer: anaSigner });
rows.set(rowId, ez.encryptRow({ value, groupKey, keyVersion: 1, table: "records", rowId })); // every plain row

// server: refuse unless every plain row has an encrypted counterpart
if (ids.length !== rows.size || ids.some((id) => !rows.has(id))) throw new Error("rows changed, encrypt again");

// later, any member's app with the key
ez.sealGroupKey({ groupKey: anasKey, groupId, keyVersion: 1, publicKey, signer: anaSigner });

// Ben's app
ez.openGroupKey({ sealed, groupId, keyVersion: 1, keyPair, signerPublicKey: anaSigner.publicKey });
```

| Function | Spec |
|---|---|
| `createUserKeys`, `newGroupKey` | [Primitives](../../SPEC.md#primitives) |
| `signingKeys` | [Signatures](../../SPEC.md#signatures) |
| `encryptRow`, `decryptRow` | [Ciphertexts](../../SPEC.md#ciphertexts) |
| `sealGroupKey`, `openGroupKey` | [Ciphertexts](../../SPEC.md#ciphertexts), [Signatures](../../SPEC.md#signatures) |

## Pros

- No group is ever half migrated: either every row is encrypted, or nothing changed.
- A row added during the migration makes the upload fail instead of being lost. The app encrypts again.
- Members migrate at their own pace. Whoever updates later gets the key from any member who has it.
- Row ids stay the same, so links, assignments and references keep working.

## Cons and limits

- **The server can't check the content.** It checks ids and counts, not that each ciphertext holds the right row. A buggy client could upload garbage, and once the plain copies are cleared, nobody can fix it. Have the app decrypt its own upload before sending it.
- **Old backups still hold the plain rows** until they expire. Say so to users, and shorten backup retention for those tables.
- **A member on an old app version** can't read the group after the switch. Ask them to update.
- **Until another member's app is online,** a member who updated later can't read the group.
- **An active server** could claim a fake member needs the key, with a key pair of its own, and receive it. Signatures don't stop that; comparing fingerprints does ([06](../06-group-rows), [SPEC.md, Limits](../../SPEC.md#limits)). Show members who is getting the key.
- **This example migrates plain rows.** Data that format 2 of this library wrote is a different migration: read it with `decryptOldRow`, `openOldGroupKey` and `openOldSealed`, then write it again with `encryptRow`, `sealGroupKey` and `sealForUser` ([SPEC.md](../../SPEC.md)).

## Run it

```bash
pnpm build
node example/13-migration/index.ts
```
