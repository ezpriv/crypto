// Signing a computer in by scanning a QR code with the phone. The computer keeps its own device
// key pair and gets only the groups ticked on the phone; key_A never leaves the phone.
import assert from "node:assert/strict";
import { createHash, timingSafeEqual } from "node:crypto";
import type {
	DeviceEntry,
	DeviceList,
	Identity,
	SealedGroupKey,
} from "@ezpriv/crypto";
import {
	brief,
	createServer,
	ez,
	fromB64url,
	random,
	show,
	text,
	toB64url,
} from "../_shared/setup.ts";

interface Channel {
	receiveHash: Uint8Array;
	userId?: string;
	sent?: Sent;
	session?: string;
}
/** What the phone sends for the computer. */
interface Sent {
	device: DeviceEntry;
	signature: Uint8Array;
	groupKeys: SealedGroupKey[];
	box: Uint8Array;
}

const server = createServer();
const channels = server.table<Channel>("link_channels");
const identities = server.table<Identity>("identities"); // userId → published identity
const deviceLists = server.table<DeviceList>("device_lists"); // userId → signed list
const groupKeys = server.table<SealedGroupKey[]>("group_keys"); // recipient → sealed keys
const sha256 = (value: string) => createHash("sha256").update(value).digest();

// Ana is signed in on her phone; Ben shares the "trip" group with her. Each has published an identity.
const user = (userId: string) => {
	const keys = ez.createUserKeys();
	const identity = {
		userId,
		publicKey: keys.publicKey,
		...ez.signIdentity({ userKeys: keys, userId }),
	};
	identities.set(userId, identity);
	return { userId, keys, signer: ez.signingKeys(keys) };
};
const ana = user("ana");
const ben = user("ben");
const groups = {
	trip: { keyVersion: 1, groupKey: ez.newGroupKey(), members: [ana, ben] },
	home: { keyVersion: 1, groupKey: ez.newGroupKey(), members: [ana] },
};
const tripRow = ez.encryptRow({
	value: text('{"name":"Pizza","amountClp":12990}'),
	groupKey: groups.trip.groupKey,
	keyVersion: 1,
	table: "expense",
	rowId: "r1",
});
// What each reader remembers: the highest device-list sequence it verified per user.
const seenByBen = new Map<string, number>();
const seenByAna = new Map<string, number>();

// Server: POST /link. Anyone may open a channel; the server keeps a hash of receiveToken.
function openChannel() {
	const channelId = toB64url(random(16));
	const receiveToken = toB64url(random(32));
	channels.set(channelId, { receiveHash: sha256(receiveToken) });
	return { channelId, receiveToken };
}
// Server: POST /link/<channelId> from a signed-in phone. Ties the channel to that user, stores
// the signed device list and the group keys sealed to the device.
function approve(
	channelId: string,
	userId: string,
	sent: Sent,
	list: DeviceList,
) {
	const channel = channels.get(channelId);
	assert.ok(channel && !channel.userId, "unknown or used channel");
	Object.assign(channel, { userId, sent, session: toB64url(random(32)) });
	deviceLists.set(userId, list);
	groupKeys.set(sent.device.deviceId, sent.groupKeys);
}
// Server: GET /link/<channelId> with the receiveToken. Works once.
function receive(channelId: string, receiveToken: string) {
	const channel = channels.get(channelId);
	if (!channel?.userId || !channel.sent) return;
	if (!timingSafeEqual(sha256(receiveToken), channel.receiveHash)) return;
	channels.delete(channelId);
	const { userId, sent, session } = channel;
	return { userId, sent, session };
}

// 1. Computer: its device key pair (kept) and a one-time secret, and a channel. The QR code
// carries the channel, the public key and the secret, but not receiveToken.
const laptop = ez.newLinkRequest();
const { channelId, receiveToken } = openChannel();
const qr = `example-link:1:${channelId}:${toB64url(laptop.publicKey)}:${toB64url(laptop.secret)}`;
console.log(
	`QR: ${qr.slice(0, qr.lastIndexOf(":"))}:<secret, ${brief(laptop.secret)}>`,
);

// 2. Phone: read the code, confirm, tick groups, then sign the entry and seal the ticked keys.
function parseQr(value: string) {
	const match = /^example-link:1:([\w-]+):([\w-]+):([\w-]+)$/.exec(value);
	if (!match) throw new Error("not a link code");
	const [, id = "", publicKey = "", secret = ""] = match;
	return {
		channelId: id,
		linkPublicKey: fromB64url(publicKey),
		linkSecret: fromB64url(secret),
	};
}
const scanned = parseQr(qr);
// In a real app: "Link Chrome on macOS in Santiago?", a fresh Face ID, then a checkbox per group,
// none ticked by default. Ana ticks only "trip".
const ticked = ["trip"] as const;
const sent = ez.linkDevice({
	userKeys: ana.keys,
	userId: "ana",
	deviceId: "laptop",
	groups: [...ticked],
	createdAt: Date.now(),
	groupKeys: ticked.map((groupId) => ({ groupId, ...groups[groupId] })),
	...scanned,
});
// The phone also signs the device list again, with the new entry and a higher sequence.
const list1 = { userId: "ana", sequence: 1, devices: [sent.device] };
const signedList1 = {
	...list1,
	signature: ez.signDeviceList({ ...list1, signer: ana.signer }),
};
approve(scanned.channelId, "ana", sent, signedList1);

// Attacker with a photo of the QR code: no receiveToken, so the server gives nothing…
assert.equal(receive(channelId, toB64url(random(32))), undefined);

// 3. Computer: receive, fetch Ana's identity with the new session, check everything, then save.
const received = receive(channelId, receiveToken);
assert.ok(received?.userId && received.sent);
const openHere = (changes: Partial<Parameters<typeof ez.openDeviceLink>[0]>) =>
	ez.openDeviceLink({
		...(received.sent as Sent),
		channelId,
		userId: received.userId as string,
		linkKeys: laptop,
		identity: identities.get(received.userId as string) as Identity,
		...changes,
	});
const linked = openHere({});
const trip = linked.groupKeys.find((g) => g.groupId === "trip");
assert.ok(trip);
const expense = ez.decryptRow({
	encrypted: tripRow,
	...trip,
	table: "expense",
	rowId: "r1",
});
show("Computer holds", {
	session: `${received.session?.slice(0, 6)}…`, // a credential: don't log it
	devicePrivateKey: brief(laptop.privateKey),
	groups: linked.groupKeys.map((g) => g.groupId),
	expense: new TextDecoder().decode(expense),
});
assert.equal(linked.groupKeys.length, 1); // "home" was never sent: no key, no rows
assert.equal(receive(channelId, receiveToken), undefined); // the channel is gone

// Pushes are sealed to the device key, as to a user's.
const push = ez.sealForUser({
	value: text('{"title":"Trip","body":"Ben added Pizza"}'),
	context: "notification",
	publicKey: sent.device.devicePublicKey,
});
assert.ok(
	ez.openSealed({ sealed: push, context: "notification", keyPair: laptop }),
);

// Someone who knows only the device's public key (the server, say) can't plant keys: without
// the QR secret the box doesn't decrypt. With Mallory's own identity under Ana's name:
const mallory = ez.createUserKeys();
const forged = ez.linkDevice({
	...scanned,
	userKeys: mallory,
	userId: "ana",
	deviceId: "laptop",
	groups: "all",
	createdAt: 0,
	groupKeys: [{ groupId: "home", keyVersion: 1, groupKey: ez.newGroupKey() }],
	linkSecret: ez.newGroupKey(),
});
const fakeAna = {
	userId: "ana",
	publicKey: mallory.publicKey,
	...ez.signIdentity({ userKeys: mallory, userId: "ana" }),
};
assert.throws(
	() => openHere({ ...forged, identity: fakeAna }),
	/ezpriv: cannot decrypt/,
);
// A server that swaps in its own identity for Ana's: the box names the phone's signing key.
assert.throws(
	() => openHere({ identity: fakeAna }),
	/ezpriv: device link doesn't match/,
);
// A box replayed to another channel or user.
assert.throws(
	() => openHere({ channelId: "another" }),
	/ezpriv: wrong context/,
);
assert.throws(
	() =>
		openHere({ userId: "ben", identity: identities.get("ben") as Identity }),
	/ezpriv: wrong context/,
);

// Members seal later key versions to devices in a user's newest signed list, for their groups only.
function devicesFor(
	userId: string,
	groupId: string,
	seen: Map<string, number>,
) {
	const list = deviceLists.get(userId);
	if (!list) return []; // this user has no devices
	const identity = identities.get(userId) as Identity;
	ez.verifyDeviceList({ list, identity, lastSequence: seen.get(userId) ?? 0 });
	seen.set(userId, list.sequence);
	return list.devices
		.filter((d) => d.groups === "all" || d.groups.includes(groupId))
		.map((d) =>
			ez.checkDevice({ devices: list.devices, deviceId: d.deviceId, groupId }),
		);
}
assert.deepEqual(
	devicesFor("ana", "trip", seenByBen).map((d) => d.deviceId),
	["laptop"],
);
assert.deepEqual(devicesFor("ana", "home", seenByBen), []);

// 4. Unlinking, on the phone: a new list without the laptop, then a new key for each group it had,
// sealed to the remaining members and their devices for that group.
const list2 = { userId: "ana", sequence: 2, devices: [] };
deviceLists.set("ana", {
	...list2,
	signature: ez.signDeviceList({ ...list2, signer: ana.signer }),
});
const removed = sent.device;
for (const groupId of removed.groups === "all"
	? Object.keys(groups)
	: removed.groups) {
	const group = groups[groupId as keyof typeof groups];
	group.keyVersion += 1;
	group.groupKey = ez.newGroupKey();
	for (const member of group.members) {
		const recipients = [
			{ id: member.userId, publicKey: member.keys.publicKey },
			...devicesFor(member.userId, groupId, seenByAna).map((d) => ({
				id: d.deviceId,
				publicKey: d.devicePublicKey,
			})),
		];
		for (const { id, publicKey } of recipients) {
			const sealed = ez.sealGroupKey({
				groupId,
				keyVersion: group.keyVersion,
				groupKey: group.groupKey,
				publicKey,
				signer: ana.signer,
			});
			groupKeys.set(id, [
				...(groupKeys.get(id) ?? []),
				{ groupId, keyVersion: group.keyVersion, sealed },
			]);
		}
	}
}
// Ben reads the new list: no laptop. If the server later serves the old list again, Ben
// refuses it, since he has seen sequence 2.
const current = deviceLists.get("ana") as DeviceList;
assert.deepEqual(devicesFor("ana", "trip", seenByBen), []);
assert.throws(
	() => ez.checkDevice({ devices: current.devices, deviceId: "laptop" }),
	/ezpriv: device removed/,
);
deviceLists.set("ana", signedList1);
assert.throws(
	() => devicesFor("ana", "trip", seenByBen),
	/ezpriv: old device list/,
);
deviceLists.set("ana", current);
// The laptop can't open trip's new key version; it keeps only what it already read.
const v2 = groupKeys.get("ben")?.find((g) => g.keyVersion === 2);
assert.ok(v2);
assert.throws(
	() =>
		ez.openGroupKey({
			...v2,
			keyPair: laptop,
			signerPublicKey: ana.signer.publicKey,
		}),
	/ezpriv: cannot open/,
);
assert.equal(groups.home.keyVersion, 1); // home was never on the laptop: no rotation
console.log("\n✓ 11 QR sign-in");
