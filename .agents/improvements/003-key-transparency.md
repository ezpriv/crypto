# 003 — Key transparency: a public log of every user's keys

**Status:** Proposed · **Priority:** P1 · **Depends on:** format 3's signed identities (`signIdentity`, `verifyIdentity`)

## Situation
- Format 3 signs group keys and identities, so a server can't seal its own group key. It can still hand out its own key pair as a member's: `verifyIdentity` passes on any identity the server made itself.
- `fingerprint` catches that only when two people compare 30 digits in person or on a call. Almost nobody does.
- A server that swaps one user's key for a while, then swaps it back, leaves no evidence. The 2026 study of cloud password managers (ePrint 2026/058) breaks products exactly this way.
- WhatsApp (since 2023, audited by Cloudflare), Messenger (Nov 2025), iMessage (Contact Key Verification) and Proton Mail (beta) answer this with key transparency. Signal relies on safety numbers.

## Task
Give apps what they need to run a public, append-only log of every user's published identity, so that a swapped key is either refused or recorded where the victim's own app will find it.

## Why
It turns fingerprints from a manual check few people make into an automatic one for every user. A server can still try a swap, but it can no longer hide one: the fake key must go into a log that the victim's app reads and auditors copy.

## Action
- **Log entries are signed identities:** `{userId, publicKey, signingPublicKey, signature}` from `signIdentity`, plus a counter that the user raises on every change (new key, rotation, new device from 002). Entries are only appended, never changed or removed.
- **Merkle tree** as in RFC 9162 (Certificate Transparency 2.0), with BLAKE2b (`crypto_generichash`) and its own labels: `leaf = H("ezpriv/kt-leaf" ‖ entry)`, `node = H("ezpriv/kt-node" ‖ left ‖ right)`. Hashing only, no new primitive ([decision 001](../decisions/001-libsodium-only.md)).
- **Signed tree heads:** the server signs `{size, root, time}` with an Ed25519 log key whose public key ships inside the app. Auditors countersign the heads they checked.
- **In the library** (pure functions, Node and phones alike):
  - `logEntry(identity)` and `leafHash(entry)`
  - `treeHead({leaves})`, `inclusionProof({leaves, index})` and `consistencyProof({leaves, oldSize})` for the server
  - `verifyInclusion({entry, index, proof, head})` and `verifyConsistency({oldHead, newHead, proof})` for apps and auditors
  - `signTreeHead` and `verifyTreeHead`
- **In the app:**
  - Accept a user's key only with an inclusion proof against a signed head, and only if that head is consistent with the last head the app kept. Otherwise refuse, as with a bad signature.
  - The user's own app checks, in the background, every entry appended for its `userId` since its last check, and warns when it sees a key that none of the user's devices made ("A new key was added to your account").
  - Keep the newest head and send it with every request, so the server can't show one user a different history than everyone else (split view).
- **Auditors:** a small script in `example/` (or a separate repo) that follows the heads, checks each `verifyConsistency` and publishes what it saw. Anyone can run one.
- **Format:** new labels, a format version, `SPEC.md`, vectors (fixed trees with known roots and proofs), and a test for every refusal: an entry not in the tree, a broken proof, a head signed by another key, a head that rewrites history, an older head than the one the app kept. The Swift and Kotlin ports don't need it: they only open what was sealed.
- **Example:** extend 06, or add a new one, where the server swaps Ben's key. Ana's app refuses it without a proof; with the fake key appended to the log, Ben's app warns him.

## Open questions
- **Privacy.** In this design the log lists every `userId`. Real systems hide them behind a VRF, which libsodium doesn't have, and decision 001 forbids writing one. Options: let apps put an opaque id in the log instead of the account id; or wait for a VRF in libsodium.
- **Scale.** Each user's app reads every new entry since its last check. Fine up to roughly millions of entries a day. Past that, move to a prefix tree per epoch (SEEMless, Parakeet, as WhatsApp does), so each user checks only their own branch.
- **Offline users.** A swap goes unnoticed until the victim's app runs. Apps should check at least daily and on every start.

## Result
A server that hands out a fake key must either refuse to prove it, so apps reject the key, or log it publicly, so the victim's app warns and auditors keep the proof. Fingerprint comparison stays available, but users no longer need it to be protected.
