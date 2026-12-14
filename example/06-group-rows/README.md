# 06 · Group rows

**Feature.** Users share a group (a team, a family, a project) and add shared records that every member sees, while the server stores only ciphertexts. Behind that, each member publishes a signed identity (`signIdentity`), and members compare fingerprints once. The creator's phone makes a random group key and seals it to each member's public key, signed with her signing key. Every row is encrypted with `encryptRow`, padded and bound to its table, row id and key version, so the server can't move or alter a row without the change being refused. After each change the creator signs the whole list of rows (`signRows`), so a hidden row shows.

**Why.** Shared data needs one key that several people hold, and the server must be able to store, sync and order rows without reading them. Signatures stop a server that tampers from slipping in a group key it knows or quietly dropping a row.

## Flow

```mermaid
sequenceDiagram
    participant Ana as Ana's phone
    participant Server
    participant Ben as Ben's phone
    Ana->>Server: public key and signed identity (signIdentity)
    Ben->>Server: public key and signed identity
    Ben->>Server: get Ana's identity
    Ben->>Ben: verifyIdentity, then compare fingerprint with Ana in person
    Ana->>Server: get the public keys of Ana and Ben
    Ana->>Ana: newGroupKey
    Ana->>Server: sealGroupKey to each member, keyVersion 1, signed by Ana
    Ana->>Ana: encryptRow per record, table records, its row id and keyVersion 1
    Ana->>Server: rows: id, groupId, keyVersion 1, ciphertext
    Ana->>Server: signRows over every row, sequence 3
    Ben->>Server: get my sealed group key, the rows and the signed list
    Server-->>Ben: sealed key, ciphertexts and signature
    Ben->>Ben: openGroupKey with key_A, refused unless Ana signed it
    Ben->>Ben: verifyRows, refused if a row is hidden, added or changed
    Ben->>Ben: decryptRow per row, refused if moved or changed
```

## Code

From [`index.ts`](index.ts):

```ts
identities.set("ana", ez.signIdentity({ userKeys: ana, userId: "ana" }));
const anaSigner = ez.signingKeys(ana);

// Ben's phone checks Ana's published identity, and they compare fingerprints once, in person.
ez.verifyIdentity({ userId: "ana", publicKey: ana.publicKey, ...anaIdentity });
ez.fingerprint({ publicKey: ana.publicKey, signingPublicKey: anaIdentity.signingPublicKey });

const groupKey = ez.newGroupKey();
ez.sealGroupKey({ groupKey, groupId, keyVersion: 1, publicKey, signer: anaSigner }); // per member
const data = ez.encryptRow({ value, groupKey, keyVersion: 1, table: "records", rowId });
const listSignature = ez.signRows({ groupId, sequence: 3, rows: rowList(), signer: anaSigner });

// on Ben's phone
const bensKey = ez.openGroupKey({
	sealed: groupKeys.get(`${groupId}/ben`) ?? new Uint8Array(),
	groupId,
	keyVersion: 1,
	keyPair: ben,
	signerPublicKey: anaIdentity.signingPublicKey,
});
ez.verifyRows({ groupId, sequence: 3, rows: rowList(), signature: listSignature, signerPublicKey: anaIdentity.signingPublicKey });
ez.decryptRow({ encrypted, groupKey: bensKey, keyVersion: 1, table: "records", rowId });
```

| Function | Spec |
|---|---|
| `newGroupKey` | [Primitives](../../SPEC.md#primitives) |
| `signingKeys`, `signIdentity`, `verifyIdentity`, `fingerprint` | [Signatures](../../SPEC.md#signatures) |
| `sealGroupKey`, `openGroupKey` | [Ciphertexts](../../SPEC.md#ciphertexts), [Signatures](../../SPEC.md#signatures) |
| `encryptRow`, `decryptRow` | [Ciphertexts](../../SPEC.md#ciphertexts), [Padding](../../SPEC.md#padding) |
| `signRows`, `verifyRows` | [Signatures](../../SPEC.md#signatures) |

## Pros

- The server stores and syncs rows it can't read. A leaked database shows ciphertexts.
- A row is bound to its table, id and key version: the server can't swap two rows, or pass a record off as another table's row. A changed byte is refused too.
- A row carries a key commitment, so it opens under one group key only.
- Rows are padded (at least 32 bytes, then Padmé), so their sizes show only a size bucket.
- A sealed group key is bound to its group id and key version, and signed. A key the server seals itself, signed with its own key, is refused with `ezpriv: bad signature`.
- The signed row list catches a hidden, added or changed row (`ezpriv: bad signature` from `verifyRows`).
- Signing keys are derived from `key_A`, so there is nothing new to store or back up.
- Adding a member is one more sealed copy of the key. Nothing is re-encrypted.

## Cons and limits

- **Signatures prove a key, not a person.** A server can still hand out its own key pair as a member's, with a valid identity signature of its own. Members catch it only by comparing fingerprints, or by noticing one changed ([SPEC.md, Limits](../../SPEC.md#limits)). Show fingerprints in the app and warn when one changes.
- **The app decides whose signature counts.** `openGroupKey` and `verifyRows` check against the `signerPublicKey` the app passes. Pass a key a member checked, never one the server says is right.
- **Rollback is the app's to catch.** An old row list with a valid signature still verifies. The app keeps the highest `sequence` it has seen and refuses a lower one; the library can't.
- **Metadata stays visible:** who is in which group, how many rows, their size buckets and when they were written.
- **The app records which key version encrypted each row** (`keyVersion` here) and passes it back to `decryptRow` ([08](../08-member-removal)).
- **Server-side features that read values stop working:** search, totals, sorting by a field. They move to the phone.

## Run it

```bash
pnpm build
node example/06-group-rows/index.ts
```
