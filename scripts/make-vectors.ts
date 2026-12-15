// Writes vectors/vectors.json. Keys are kept from the file, so vectors/cross/ stays valid; derived
// keys, signatures (device entries and lists included) and `sealForUserFixed` are fixed; other
// ciphertexts change on every run.
// `old` keeps what format 2 wrote, for `decryptOldRow`, `openOldGroupKey` and `openOldSealed`.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import {
	createCrypto,
	type DeviceEntry,
	frame,
	type Kem,
	type KeyPair,
	paddedLength,
} from "../src/index.ts";

await sodium.ready;
const both: Kem[] = ["X-Wing", "X25519"];
const c = createCrypto(sodium, { kem: "X-Wing", accept: both });
const classic = createCrypto(sodium, { kem: "X25519", accept: both });
const hex = (bytes: Uint8Array) => sodium.to_hex(bytes);
const text = (value: string) => new TextEncoder().encode(value);
const pair = (keys: KeyPair & { secret?: Uint8Array }) => ({
	publicKey: hex(keys.publicKey),
	privateKey: hex(keys.privateKey),
	...(keys.secret && { secret: hex(keys.secret) }),
});

const file = new URL("../vectors/vectors.json", import.meta.url);
const previous = existsSync(file)
	? JSON.parse(readFileSync(file, "utf8"))
	: undefined;
const kept = (name: string) => {
	const k = previous?.keys?.[name];
	return (
		k && {
			publicKey: sodium.from_hex(k.publicKey),
			privateKey: sodium.from_hex(k.privateKey),
			...(k.secret && { secret: sodium.from_hex(k.secret) }),
		}
	);
};
const keys = {
	user: kept("user") ?? classic.createUserKeys(),
	member: kept("member") ?? classic.createUserKeys(),
	link: kept("link") ?? classic.newLinkRequest(),
	userXWing: kept("userXWing") ?? c.createUserKeys(),
	memberXWing: kept("memberXWing") ?? c.createUserKeys(),
	linkXWing: kept("linkXWing") ?? c.newLinkRequest(),
};
const old =
	previous?.old ??
	(previous && {
		encryptRow: previous.encryptRow,
		sealGroupKey: previous.sealGroupKey,
		sealForUser: previous.sealForUser,
	});
const suites = [
	{ kem: "X25519", user: "user", member: "member", link: "link" },
	{
		kem: "X-Wing",
		user: "userXWing",
		member: "memberXWing",
		link: "linkXWing",
	},
] as const;
const salt = sodium.from_hex("000102030405060708090a0b0c0d0e0f");
const params = { opsLimit: 2, memLimit: 19 * 1024 * 1024 };
const passwords = ["correct horse battery staple", "contraseña segura"];
const passwordKeys = passwords.map((password) => {
	const { keyP, authKey } = c.passwordKeys({ password, salt, params });
	return {
		password,
		salt: hex(salt),
		params,
		keyP: hex(keyP),
		authKey: hex(authKey),
	};
});
// BIP-39's own test vectors for 16 and 24 bytes of 0x7f.
const words = [
	"legal winner thank year wave sausage worth useful legal winner thank yellow",
	"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
];
// ezpriv's Sealed format around draft-connolly-cfrg-xwing-kem-11's first vector, with a fixed
// nonce: the one ciphertext here that never changes.
const [official] = JSON.parse(
	readFileSync(new URL("../vectors/xwing.json", import.meta.url), "utf8"),
).vectors;
const fixedNonce = sodium.from_hex(
	"000102030405060708090a0b0c0d0e0f1011121314151617",
);
const fixedValue = text("ezpriv X-Wing vector");
const fixedPadded = new Uint8Array(32);
fixedPadded.set(fixedValue);
fixedPadded[fixedValue.length] = 0x80;
const fixedSealed = new Uint8Array([
	2,
	...sodium.from_hex(official.ct),
	...fixedNonce,
	...sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
		new Uint8Array([
			...text(frame(["2", "ezpriv/value", "notification"])),
			...fixedPadded,
		]),
		"",
		null,
		fixedNonce,
		sodium.from_hex(official.ss),
	),
]);
const prf = sodium.from_hex(
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
);
const groupKey = sodium.from_hex(
	"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
);
const keyP = c.passwordKeys({
	password: passwords[0] ?? "",
	salt,
	params,
}).keyP;
const row = text('{"name":"Pizza","amountClp":12990}');
const notification = text('{"title":"Pizza","body":"$12.990"}');
const ids = {
	userId: "user-1",
	groupId: "9b2f4c1e-0d3a-4e5f-8a6b-7c8d9e0f1a2b",
	rowId: "3f6c2a10-8b7d-4c9e-a1f2-0e3d4c5b6a79",
	channelId: "c7e1d2f3-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
};

const signer = (name: "user" | "userXWing") => c.signingKeys(keys[name]);
const rows = [
	{ table: "expense", rowId: ids.rowId },
	{ table: "expense", rowId: "a" },
	{ table: "settlement", rowId: "a" },
].map((r) => ({
	...r,
	encrypted: c.encryptRow({ value: row, groupKey, keyVersion: 1, ...r }),
}));

const devices: DeviceEntry[] = [
	{
		userId: ids.userId,
		deviceId: "laptop",
		devicePublicKey: keys.linkXWing.publicKey,
		groups: [ids.groupId, "home"],
		createdAt: 1765800000000,
	},
	{
		userId: ids.userId,
		deviceId: "phone-web",
		devicePublicKey: keys.link.publicKey,
		groups: "all",
		createdAt: 1765800000001,
	},
];
const deviceJson = (d: DeviceEntry) => ({
	...d,
	devicePublicKey: hex(d.devicePublicKey),
});
const identityOf = (name: "user" | "userXWing") => ({
	userId: ids.userId,
	publicKey: hex(keys[name].publicKey),
	...Object.fromEntries(
		Object.entries(
			c.signIdentity({ userKeys: keys[name], userId: ids.userId }),
		).map(([k, v]) => [k, hex(v)]),
	),
});

const vectors = {
	version: 3,
	deviceVersion: 1,
	keys: Object.fromEntries(
		Object.entries(keys).map(([name, value]) => [name, pair(value)]),
	),
	frame: [
		{
			fields: ["1", "ezpriv/row", "expense", "42"],
			frame: frame(["1", "ezpriv/row", "expense", "42"]),
		},
		{
			fields: ["1", "ezpriv/user", "señal"],
			frame: frame(["1", "ezpriv/user", "señal"]),
		},
	],
	passwordKeys,
	keyFromWords: words.map((w) => ({ words: w, key: hex(c.keyFromWords(w)) })),
	keyFromPrf: [{ prf: hex(prf), key: hex(c.keyFromPrf(prf)) }],
	wrapKey: [
		{
			key: hex(keys.user.privateKey),
			wrappingKey: hex(keyP),
			userId: ids.userId,
			kind: "password",
			wrapped: hex(
				c.wrapKey({
					key: keys.user.privateKey,
					wrappingKey: keyP,
					userId: ids.userId,
					kind: "password",
				}),
			),
		},
	],
	paddedLength: [0, 1, 32, 33, 64, 65, 100, 1000, 5000, 1048577].map((n) => ({
		n,
		padded: paddedLength(n),
	})),
	identity: (["user", "userXWing"] as const).map((name) => {
		const { signingPublicKey, signature } = c.signIdentity({
			userKeys: keys[name],
			userId: ids.userId,
		});
		return {
			user: name,
			userId: ids.userId,
			signingPublicKey: hex(signingPublicKey),
			signingPrivateKey: hex(signer(name).privateKey),
			signature: hex(signature),
			fingerprint: c.fingerprint({
				publicKey: keys[name].publicKey,
				signingPublicKey,
			}),
		};
	}),
	encryptRow: [
		{
			value: hex(row),
			groupKey: hex(groupKey),
			keyVersion: 1,
			table: "expense",
			rowId: ids.rowId,
			encrypted: hex(rows[0]?.encrypted ?? new Uint8Array()),
		},
	],
	signRows: [
		{
			groupId: ids.groupId,
			sequence: 7,
			signer: "user",
			rows: rows.map((r) => ({ ...r, encrypted: hex(r.encrypted) })),
			signature: hex(
				c.signRows({
					groupId: ids.groupId,
					sequence: 7,
					rows,
					signer: signer("user"),
				}),
			),
		},
	],
	sealGroupKey: suites.map((s) => ({
		kem: s.kem,
		groupKey: hex(groupKey),
		groupId: ids.groupId,
		keyVersion: 1,
		recipient: s.member,
		signer: s.user,
		sealed: hex(
			c.sealGroupKey({
				groupKey,
				groupId: ids.groupId,
				keyVersion: 1,
				publicKey: keys[s.member].publicKey,
				signer: signer(s.user),
			}),
		),
	})),
	sealForUser: suites.flatMap((s) =>
		[undefined, s.user === "user" ? "userXWing" : "user"].map((by) => ({
			kem: s.kem,
			value: hex(notification),
			context: "notification",
			recipient: s.user,
			...(by && { signer: by }),
			sealed: hex(
				c.sealForUser({
					value: notification,
					context: "notification",
					publicKey: keys[s.user].publicKey,
					...(by && { signer: signer(by as "user" | "userXWing") }),
				}),
			),
		})),
	),
	sealForUserFixed: [
		{
			kem: "X-Wing",
			source: "vectors/xwing.json, first vector",
			publicKey: official.pk,
			privateKey: official.seed,
			nonce: hex(fixedNonce),
			value: hex(fixedValue),
			context: "notification",
			sealed: hex(fixedSealed),
		},
	],
	sealForLink: suites.map((s) => ({
		kem: s.kem,
		channelId: ids.channelId,
		userId: ids.userId,
		recipient: s.link,
		user: s.user,
		sealed: hex(
			c.sealForLink({
				userKeys: keys[s.user],
				channelId: ids.channelId,
				userId: ids.userId,
				linkPublicKey: keys[s.link].publicKey,
				linkSecret: keys[s.link].secret,
			}),
		),
	})),
	signDevice: devices.map((device) => ({
		signer: "userXWing",
		device: deviceJson(device),
		signature: hex(c.signDevice({ device, signer: signer("userXWing") })),
	})),
	signDeviceList: [
		{
			signer: "userXWing",
			userId: ids.userId,
			sequence: 2,
			devices: devices.map(deviceJson),
			signature: hex(
				c.signDeviceList({
					userId: ids.userId,
					sequence: 2,
					devices,
					signer: signer("userXWing"),
				}),
			),
		},
	],
	linkDevice: suites.map((s) => {
		const sent = c.linkDevice({
			userKeys: keys[s.user],
			userId: ids.userId,
			deviceId: "laptop",
			groups: [ids.groupId],
			createdAt: 1765800000000,
			groupKeys: [{ groupId: ids.groupId, keyVersion: 1, groupKey }],
			channelId: ids.channelId,
			linkPublicKey: keys[s.link].publicKey,
			linkSecret: keys[s.link].secret,
		});
		return {
			kem: s.kem,
			channelId: ids.channelId,
			userId: ids.userId,
			recipient: s.link,
			user: s.user,
			identity: identityOf(s.user),
			device: deviceJson(sent.device),
			signature: hex(sent.signature),
			groupKeys: sent.groupKeys.map((g) => ({
				...g,
				groupKey: hex(groupKey),
				sealed: hex(g.sealed),
			})),
			box: hex(sent.box),
		};
	}),
	old,
};

writeFileSync(file, `${JSON.stringify(vectors, null, "\t")}\n`);
