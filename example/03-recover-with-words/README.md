# 03 · Recover with the 18 words

**Feature.** A user who forgot their password types the 18 recovery words, chooses a new password and is back in, with all their data. Behind that, the phone derives `key_R` from the words, unwraps the `recovery` wrap to get `key_A`, proves to the server that it holds `key_A`, and uploads a new `password` wrap with a new salt and `authKey`. No group key and no row is re-encrypted.

If the old password or the words may have leaked, a new password isn't enough: a wrap someone copied still opens the same `key_A`. The example then calls `rotateUserKeys`, which makes a new key pair, new wraps for each way to unlock and new sealed copies of every group key the user holds.

**Why.** Passwords get forgotten. Without a second way in, a forgotten password would lose every group and row for good, since the server can't decrypt anything.

## Flow

```mermaid
sequenceDiagram
    participant Phone
    participant Server
    Note over Phone: The user types the 18 words, in any case and spacing
    Phone->>Phone: keyFromWords gives key_R, after checking the checksum
    Phone->>Server: ask for the recovery wrap by email
    Server-->>Phone: userId and recovery wrap
    Phone->>Phone: unwrapKey with key_R gives key_A
    Server->>Phone: a random challenge sealed to the public key
    Phone->>Server: the opened challenge, proving it holds key_A
    Phone->>Phone: newSalt, passwordKeys with the new password
    Phone->>Phone: wrapKey(key_A) under the new keyP
    Phone->>Server: new salt, new password wrap, new authKey
    Server->>Server: replaces them. Recovery wrap, group keys and rows stay as they are
    Note over Phone: Only if the password or the words may have leaked
    Phone->>Phone: newRecoveryWords, then rotateUserKeys gives a new key_A,<br/>new wraps and group keys sealed again, signed by the new key
    Phone->>Server: new wraps, new sealed group keys, new identity
    Server->>Server: replaces the old wraps and sealed copies, publishes the new identity
```

## Code

From [`index.ts`](index.ts):

```ts
const keyR = ez.keyFromWords("  ABANDON   ability ... \n"); // trimmed, lowercased, single spaces
const privateKey = ez.unwrapKey({ wrapped: recoveryWrap, wrappingKey: keyR, userId, kind: "recovery" });

const salt = ez.newSalt();
const { keyP, authKey } = ez.passwordKeys({ password: newPassword, salt });
const passwordWrap = ez.wrapKey({ key: privateKey, wrappingKey: keyP, userId, kind: "password" });

// Only if the old password or the words may have leaked:
const newWords = ez.newRecoveryWords();
const rotated = ez.rotateUserKeys({
	userId,
	wrappingKeys: [
		{ kind: "password", wrappingKey: keyP },
		{ kind: "recovery", wrappingKey: ez.keyFromWords(newWords) },
	],
	groupKeys: [{ groupId, keyVersion: 1, groupKey: opened }],
});
for (const { kind, wrapped } of rotated.wraps) wraps.set(`${userId}/${kind}`, wrapped);
ez.verifyIdentity({ userId, ...rotated.identity });
```

| Function | Spec |
|---|---|
| `keyFromWords`, `newSalt`, `passwordKeys` | [Derived keys](../../SPEC.md#derived-keys) |
| `unwrapKey`, `wrapKey` | [Ciphertexts](../../SPEC.md#ciphertexts) |
| `sealForUser`, `openSealed` (for the challenge) | [Ciphertexts](../../SPEC.md#ciphertexts) |
| `rotateUserKeys`, `verifyIdentity`, `openGroupKey` | [Signatures](../../SPEC.md#signatures), [Limits](../../SPEC.md#limits) |

## Pros

- Changing the password re-wraps one 32-byte key. Groups, rows and sealed values stay untouched, however much data the user has.
- The words carry 192 random bits, so the recovery wrap is safe to hand out by email: nobody can guess the words, even with a quantum computer.
- The 12 words that version 1 made still work and give the same key, so older recovery wraps keep opening.
- Case and extra spaces don't matter, and the BIP-39 checksum catches most mistyped words before any decryption.
- The sealed challenge lets the server check the phone holds `key_A` without ever seeing it.
- After a leak, `rotateUserKeys` does the whole move in one call: a wrap copied before it opens only the old `key_A`, which can't open the group keys sealed again to the new one.

## Cons and limits

- **The words are as good as the password.** Whoever finds the paper gets `key_A`. Say so when showing them.
- **Lost words and a lost password lose the data**, unless another device or a passkey still unlocks it ([04](../04-passkey-prf), [05](../05-device-and-synced-copies)).
- **The challenge proves key possession, not identity.** Anyone holding the words can reset the password. In a real app, also require a code sent to the account's email, and notify the user.
- **Bad words only tell you the phrase is wrong,** not which word. Show your own message ("check each word and their order"), and keep what the user typed out of logs and crash reports.
- **A new password keeps `key_A`.** A wrap copied under the old password, or the old words, still opens it. If either may have leaked, rotate with `rotateUserKeys` and new words, as the end of the example does. Changing the password alone doesn't help.
- **Rotation doesn't take back what the old key already opened.** Whoever had the old `key_A` may have opened every group key sealed to it. When the leak is real, not just possible, each of those groups also needs a new key version, as when removing a member ([08](../08-member-removal)).
- **Rotation changes the user's identity.** The new key pair has a new signing key and fingerprint. Other members see the fingerprint change and should check it again, as after a new phone. The server must delete the old wraps and sealed copies, or a stolen old wrap still gets the old `key_A`.

## Run it

```bash
pnpm build
node example/03-recover-with-words/index.ts
```
