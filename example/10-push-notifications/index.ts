// Push notifications whose text only the recipient's phone can read.
import assert from "node:assert/strict";
import {
	createServer,
	ez,
	fromB64url,
	read,
	show,
	text,
	toB64url,
} from "../_shared/setup.ts";

const server = createServer();
const publicKeys = server.table<Uint8Array>("public_keys"); // userId → public key
// userId → signing public key, as each phone keeps it after checking the identity (see 06).
const signingKeys = new Map<string, Uint8Array>();
const delivered: { to: string; payload: Record<string, unknown> }[] = []; // APNs, FCM

const people = {
	ana: ez.createUserKeys(),
	ben: ez.createUserKeys(),
	carla: ez.createUserKeys(),
};
for (const [userId, keys] of Object.entries(people)) {
	publicKeys.set(userId, keys.publicKey);
	signingKeys.set(userId, ez.signingKeys(keys).publicKey);
}

// The fallback text shows if the phone can't open the payload (no key yet, signed out).
const fallback = { title: "New activity", body: "Open the app to see it" };

// Ben's app updates a shared record, then seals the notification text once per recipient, signed
// by Ben. The server only forwards the bytes, so it never sees the text, and can't write its own.
const message = { title: "Team space", body: "Ben updated Meeting notes" };
const bensSigner = ez.signingKeys(people.ben);
for (const userId of ["ana", "carla"]) {
	const publicKey = publicKeys.get(userId);
	assert.ok(publicKey);
	const value = text(JSON.stringify(message));
	const sealed = ez.sealForUser({
		value,
		context: "notification",
		publicKey,
		signer: bensSigner,
	});
	// In a real app: an APNs payload. FCM's is a data message with the same fields.
	const payload = {
		aps: { alert: fallback, "mutable-content": 1 },
		from: "ben",
		ezpriv: toB64url(sealed),
	};
	delivered.push({ to: userId, payload });
}
show("Push payload for Ana", delivered[0]?.payload);

// APNs and FCM accept 4 KB. Keep sealed payloads under it: sealing to an X-Wing key adds about 1.2 KB
// (suite byte, X-Wing ciphertext, nonce, tag, context header), the signature 64 bytes, padding up to
// 12% of the value, and base64 a third of everything.
for (const { payload } of delivered) {
	assert.ok(Buffer.byteLength(JSON.stringify(payload)) < 2048);
}

// The recipient's phone, before showing it. In a real app this runs in the iOS Notification
// Service Extension (ports/swift) or the Android FirebaseMessagingService (ports/kotlin), with
// key_A read from the keychain shared with the app (see 05).
function display(
	userId: keyof typeof people,
	payload: Record<string, unknown>,
) {
	try {
		const sealed = fromB64url(String(payload.ezpriv));
		const keyPair = people[userId];
		// `from` is only a hint for which key to check: a wrong one fails the signature.
		const signerPublicKey = signingKeys.get(String(payload.from));
		if (!signerPublicKey) return fallback;
		return JSON.parse(
			read(
				ez.openSealed({
					sealed,
					context: "notification",
					keyPair,
					signerPublicKey,
				}),
			),
		);
	} catch {
		return fallback;
	}
}
const [toAna, toCarla] = delivered.map((push) => push.payload);
assert.ok(toAna && toCarla);
assert.deepEqual(display("ana", toAna), message);
assert.deepEqual(display("carla", toCarla), message);
// Someone else's notification shows only the fallback.
assert.deepEqual(display("ben", toAna), fallback);

// The server writes its own "Ben" push to Ana: unsigned, or signed by a key of its own. Both show
// only the fallback.
const fake = text(
	JSON.stringify({ title: "Team space", body: "Ben: tap to log in again" }),
);
for (const signer of [undefined, ez.signingKeys(ez.createUserKeys())]) {
	const sealed = ez.sealForUser({
		value: fake,
		context: "notification",
		publicKey: people.ana.publicKey,
		signer,
	});
	const payload = { from: "ben", ezpriv: toB64url(sealed) };
	assert.deepEqual(display("ana", payload), fallback);
}

// The context is bound: a sealed inbound email (see 09) can't be shown as a notification.
const inbound = ez.sealForUser({
	value: text(JSON.stringify(message)),
	context: "inbound",
	publicKey: people.ana.publicKey,
});
assert.throws(
	() =>
		ez.openSealed({
			sealed: inbound,
			context: "notification",
			keyPair: people.ana,
		}),
	/ezpriv: wrong context/,
);
console.log("\n✓ 10 push notifications");
