// A group: one key for its rows, sealed to each member and signed by whoever sealed it. Rows are
// padded and bound to their key version; a signed list of them shows when the server hides one.
// The server stores only ciphertexts and signatures.
import assert from "node:assert/strict";
import { createServer, ez, read, show, text } from "../_shared/setup.ts";

interface SharedRecord {
	title: string;
	body: string;
	author: string;
}
interface Row {
	groupId: string;
	keyVersion: number;
	data: Uint8Array;
}

const server = createServer();
const publicKeys = server.table<Uint8Array>("public_keys"); // userId → public key
const identities =
	server.table<ReturnType<typeof ez.signIdentity>>("identities"); // userId → signed
const groupKeys = server.table<Uint8Array>("group_keys"); // `${groupId}/${userId}` → sealed
const records = server.table<Row>("records"); // rowId → row

// Each member signed up earlier (see 01) and published a public key.
const ana = ez.createUserKeys();
const ben = ez.createUserKeys();
publicKeys.set("ana", ana.publicKey);
publicKeys.set("ben", ben.publicKey);
identities.set("ana", ez.signIdentity({ userKeys: ana, userId: "ana" }));
identities.set("ben", ez.signIdentity({ userKeys: ben, userId: "ben" }));
const anaSigner = ez.signingKeys(ana);

// Ben's phone checks Ana's published identity, and they compare fingerprints once, in person.
const anaIdentity = identities.get("ana");
assert.ok(anaIdentity);
ez.verifyIdentity({ userId: "ana", publicKey: ana.publicKey, ...anaIdentity });
show("Ana's fingerprint, as both phones show it", {
	fingerprint: ez.fingerprint({
		publicKey: ana.publicKey,
		signingPublicKey: anaIdentity.signingPublicKey,
	}),
});

// Ana's phone creates the group: a new key, sealed to every member's public key.
const groupId = "grp_team";
const groupKey = ez.newGroupKey();
for (const userId of ["ana", "ben"]) {
	const publicKey = publicKeys.get(userId);
	assert.ok(publicKey);
	groupKeys.set(
		`${groupId}/${userId}`,
		ez.sealGroupKey({
			groupKey,
			groupId,
			keyVersion: 1,
			publicKey,
			signer: anaSigner,
		}),
	);
}

// Ana adds shared records. Each row is bound to its table and id.
const added: Record<string, SharedRecord> = {
	rec_1: { title: "Meeting notes", body: "Ship on Friday.", author: "ana" },
	rec_2: {
		title: "Launch checklist",
		body: "Docs, tests, release.",
		author: "ana",
	},
	rec_3: { title: "Travel plan", body: "Flight at 9:40.", author: "ben" },
};
for (const [rowId, record] of Object.entries(added)) {
	const value = text(JSON.stringify(record));
	const data = ez.encryptRow({
		value,
		groupKey,
		keyVersion: 1,
		table: "records",
		rowId,
	});
	records.set(rowId, { groupId, keyVersion: 1, data });
}
// After each change, Ana's phone signs the whole list, with a sequence that only goes up.
const rowList = () =>
	[...records].map(([rowId, row]) => ({
		table: "records",
		rowId,
		encrypted: row.data,
	}));
const listSignature = ez.signRows({
	groupId,
	sequence: 3,
	rows: rowList(),
	signer: anaSigner,
});

// Ben's phone opens his copy of the group key with key_A, then reads every row.
// He accepts it only because Ana's signing key, which he checked, signed it.
const bensKey = ez.openGroupKey({
	sealed: groupKeys.get(`${groupId}/ben`) ?? new Uint8Array(),
	groupId,
	keyVersion: 1,
	keyPair: ben,
	signerPublicKey: anaIdentity.signingPublicKey,
});
ez.verifyRows({
	groupId,
	sequence: 3,
	rows: rowList(),
	signature: listSignature,
	signerPublicKey: anaIdentity.signingPublicKey,
});
const decrypt = (rowId: string, encrypted: Uint8Array) =>
	JSON.parse(
		read(
			ez.decryptRow({
				encrypted,
				groupKey: bensKey,
				keyVersion: 1,
				table: "records",
				rowId,
			}),
		),
	) as SharedRecord;
const seen = Object.fromEntries(
	[...records].map(([rowId, row]) => [rowId, decrypt(rowId, row.data)]),
);
assert.deepEqual(seen, added);
show("Ben's phone shows", seen);
server.show();
assert.ok(!server.dump().includes("Meeting notes"));

// The server moves a ciphertext to another row id: refused, because the id is bound to it.
const notes = records.get("rec_1")?.data ?? new Uint8Array();
assert.throws(() => decrypt("rec_2", notes), /ezpriv: cannot decrypt/);

// The server flips one byte: refused by the authentication tag.
const flipped = notes.slice();
flipped[30] = (flipped[30] ?? 0) ^ 1;
assert.throws(() => decrypt("rec_1", flipped), /ezpriv: cannot decrypt/);

// A sealed group key is bound to its group: it can't be passed off as another group's.
const openBens = (over: Partial<Parameters<typeof ez.openGroupKey>[0]>) =>
	ez.openGroupKey({
		sealed: groupKeys.get(`${groupId}/ben`) ?? new Uint8Array(),
		groupId,
		keyVersion: 1,
		keyPair: ben,
		signerPublicKey: anaIdentity.signingPublicKey,
		...over,
	});
assert.throws(
	() => openBens({ groupId: "grp_other" }),
	/ezpriv: wrong context/,
);

// The server seals a key it knows to Ben, signed with a key of its own: refused.
const fake = ez.createUserKeys();
const forged = ez.sealGroupKey({
	groupKey: ez.newGroupKey(),
	groupId,
	keyVersion: 1,
	publicKey: ben.publicKey,
	signer: ez.signingKeys(fake),
});
assert.throws(() => openBens({ sealed: forged }), /ezpriv: bad signature/);

// The server hides a row: the signed list no longer matches.
records.delete("rec_3");
assert.throws(
	() =>
		ez.verifyRows({
			groupId,
			sequence: 3,
			rows: rowList(),
			signature: listSignature,
			signerPublicKey: anaIdentity.signingPublicKey,
		}),
	/ezpriv: bad signature/,
);
console.log("\n✓ 06 group rows");
