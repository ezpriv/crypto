import { readdirSync, readFileSync } from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import { beforeAll, describe, expect, test } from "vitest";
import {
	createCrypto,
	type DeviceEntry,
	frame,
	type GroupKey,
	type Identity,
	type Kem,
	type KeyPair,
	type LinkRequest,
	paddedLength,
	type Sodium,
} from "../src/index.ts";

const read = (path: string) =>
	JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const vectors = read("../vectors/vectors.json");
const xwing = read("../vectors/xwing.json");
const crossDir = new URL("../vectors/cross/", import.meta.url);
const cross = readdirSync(crossDir)
	.filter((name) => name.endsWith(".json"))
	.map((name) => ({ name, ...read(`../vectors/cross/${name}`) }));
const bytes = (hex: string) => sodium.from_hex(hex);
const hex = (value: Uint8Array) => sodium.to_hex(value);
const text = (value: string) => new TextEncoder().encode(value);
const pair = (keys: { publicKey: string; privateKey: string }): KeyPair => ({
	publicKey: bytes(keys.publicKey),
	privateKey: bytes(keys.privateKey),
});
type XWingVector = Record<"seed" | "pk" | "eseed" | "ct" | "ss", string>;
const FAST = { opsLimit: 2, memLimit: 19 * 1024 * 1024 };
const BOTH: Kem[] = ["X-Wing", "X25519"];

type DeviceJson = Omit<DeviceEntry, "devicePublicKey"> & {
	devicePublicKey: string;
};
const device = (v: DeviceJson): DeviceEntry => ({
	...v,
	devicePublicKey: bytes(v.devicePublicKey),
});
const utf8 = (fields: string[]) => text(frame(fields));
const blake = (message: Uint8Array, key: string) =>
	sodium.crypto_generichash(32, message, text(key));
/** SPEC.md, "Devices": what a device entry's signature covers, written out without the library. */
const deviceMessage = (d: DeviceJson) =>
	new Uint8Array([
		...utf8([
			"ezpriv/sig",
			"ezpriv/device",
			"1",
			d.userId,
			d.deviceId,
			String(d.createdAt),
			...(d.groups === "all"
				? ["all", ""]
				: ["list", frame([...d.groups].sort())]),
		]),
		...bytes(d.devicePublicKey),
	]);

/** Copies `value` with one bit of byte `index` flipped; negative indexes count from the end. */
const flip = (value: Uint8Array, index: number) => {
	const copy = value.slice();
	const i = index < 0 ? copy.length + index : index;
	copy[i] = (copy[i] ?? 0) ^ 1;
	return copy;
};

let c: ReturnType<typeof createCrypto>;
let keys: Record<string, KeyPair>;
let links: Record<string, LinkRequest>;

beforeAll(async () => {
	await sodium.ready;
	c = createCrypto(sodium satisfies Sodium, { accept: BOTH });
	keys = Object.fromEntries(
		Object.entries(vectors.keys).map(([name, value]) => [
			name,
			pair(value as { publicKey: string; privateKey: string }),
		]),
	);
	links = {
		link: {
			...pair(vectors.keys.link),
			secret: bytes(vectors.keys.link.secret),
		},
		linkXWing: {
			...pair(vectors.keys.linkXWing),
			secret: bytes(vectors.keys.linkXWing.secret),
		},
	};
});

/** One instance per suite, each making and accepting only its own kind of key. */
const suites = () =>
	({
		"X-Wing": { kem: "X-Wing" as const, byte: 2, c: createCrypto(sodium) },
		X25519: {
			kem: "X25519" as const,
			byte: 1,
			c: createCrypto(sodium, { kem: "X25519" }),
		},
	}) as const;

describe("X-Wing draft vectors (libsodium-wrappers-sumo)", () => {
	test.each(
		(xwing.vectors as XWingVector[]).map(
			(v, i) => [i, v] as [number, XWingVector],
		),
	)("vector %i: key pair, encapsulation and decapsulation", (_i, v) => {
		const keyPair = sodium.crypto_kem_xwing_seed_keypair(bytes(v.seed));
		const enc = sodium.crypto_kem_xwing_enc_deterministic(
			keyPair.publicKey,
			bytes(v.eseed),
		);

		expect(hex(keyPair.publicKey)).toBe(v.pk);
		expect(hex(keyPair.privateKey)).toBe(v.seed);
		expect(hex(enc.ciphertext)).toBe(v.ct);
		expect(hex(enc.sharedSecret)).toBe(v.ss);
		expect(hex(sodium.crypto_kem_xwing_dec(bytes(v.ct), bytes(v.seed)))).toBe(
			v.ss,
		);
	});

	test("sizes match SPEC.md", () => {
		expect(sodium.crypto_kem_xwing_PUBLICKEYBYTES).toBe(1216);
		expect(sodium.crypto_kem_xwing_SECRETKEYBYTES).toBe(32);
		expect(sodium.crypto_kem_xwing_CIPHERTEXTBYTES).toBe(1120);
		expect(sodium.crypto_kem_xwing_SHAREDSECRETBYTES).toBe(32);
	});
});

describe("vectors", () => {
	test("frames", () => {
		for (const v of vectors.frame) expect(frame(v.fields)).toBe(v.frame);
	});

	test("derived keys follow SPEC.md", () => {
		for (const v of vectors.passwordKeys) {
			const master = sodium.crypto_pwhash(
				32,
				text(v.password.normalize("NFC")),
				bytes(v.salt),
				v.params.opsLimit,
				v.params.memLimit,
				sodium.crypto_pwhash_ALG_ARGON2ID13,
			);
			const derived = c.passwordKeys({
				password: v.password,
				salt: bytes(v.salt),
				params: v.params,
			});

			expect(hex(derived.keyP)).toBe(v.keyP);
			expect(hex(derived.authKey)).toBe(v.authKey);
			expect(v.keyP).toBe(
				hex(sodium.crypto_kdf_derive_from_key(32, 1, "ezprivpw", master)),
			);
			expect(v.authKey).toBe(
				hex(sodium.crypto_kdf_derive_from_key(32, 2, "ezprivpw", master)),
			);
		}
		for (const v of vectors.keyFromPrf) {
			expect(hex(c.keyFromPrf(bytes(v.prf)))).toBe(v.key);
			expect(v.key).toBe(
				hex(sodium.crypto_kdf_derive_from_key(32, 1, "ezprivpk", bytes(v.prf))),
			);
		}
	});

	test("12 and 18 recovery words derive key_R with their own label", () => {
		const [twelve, eighteen] = vectors.keyFromWords;

		expect(twelve.words.split(" ")).toHaveLength(12);
		expect(eighteen.words.split(" ")).toHaveLength(18);
		expect(hex(c.keyFromWords(twelve.words))).toBe(twelve.key);
		expect(hex(c.keyFromWords(eighteen.words))).toBe(eighteen.key);
		expect(twelve.key).toBe(
			hex(
				sodium.crypto_generichash(
					32,
					new Uint8Array(16).fill(0x7f),
					text("ezpriv recovery v1"),
				),
			),
		);
		expect(eighteen.key).toBe(
			hex(
				sodium.crypto_generichash(
					32,
					new Uint8Array(24).fill(0x7f),
					text("ezpriv recovery v2"),
				),
			),
		);
	});

	test("Encrypted ciphertexts open", () => {
		const [wrap] = vectors.wrapKey;
		const [row] = vectors.encryptRow;

		expect(
			hex(
				c.unwrapKey({
					wrapped: bytes(wrap.wrapped),
					wrappingKey: bytes(wrap.wrappingKey),
					userId: wrap.userId,
					kind: wrap.kind,
				}),
			),
		).toBe(wrap.key);
		expect(
			hex(
				c.decryptRow({
					encrypted: bytes(row.encrypted),
					groupKey: bytes(row.groupKey),
					keyVersion: row.keyVersion,
					table: row.table,
					rowId: row.rowId,
				}),
			),
		).toBe(row.value);
	});

	test("what format 2 wrote opens with the old functions", () => {
		const [row] = vectors.old.encryptRow;

		expect(
			hex(
				c.decryptOldRow({
					encrypted: bytes(row.encrypted),
					groupKey: bytes(row.groupKey),
					table: row.table,
					rowId: row.rowId,
				}),
			),
		).toBe(row.value);
		for (const v of vectors.old.sealGroupKey) {
			expect(
				hex(
					c.openOldGroupKey({
						sealed: bytes(v.sealed),
						groupId: v.groupId,
						keyPair: keys[v.recipient] as KeyPair,
					}),
				),
			).toBe(v.groupKey);
		}
		for (const v of vectors.old.sealForUser) {
			const keyPair = keys[v.recipient] as KeyPair;
			expect(
				hex(
					c.openOldSealed({
						sealed: bytes(v.sealed),
						context: v.context,
						keyPair,
					}),
				),
			).toBe(v.value);
			expect(() =>
				c.openSealed({ sealed: bytes(v.sealed), context: v.context, keyPair }),
			).toThrow(/^ezpriv: wrong context$/);
		}
	});

	test("padded lengths follow SPEC.md", () => {
		for (const { n, padded } of vectors.paddedLength) {
			expect(paddedLength(n)).toBe(padded);
		}
	});

	test("signing keys, identities and fingerprints follow SPEC.md", () => {
		for (const v of vectors.identity) {
			const userKeys = keys[v.user] as KeyPair;
			const signer = c.signingKeys(userKeys);

			expect(hex(signer.publicKey)).toBe(v.signingPublicKey);
			expect(hex(signer.privateKey)).toBe(v.signingPrivateKey);
			expect(
				hex(c.signIdentity({ userKeys, userId: v.userId }).signature),
			).toBe(v.signature);
			c.verifyIdentity({
				userId: v.userId,
				publicKey: userKeys.publicKey,
				signingPublicKey: bytes(v.signingPublicKey),
				signature: bytes(v.signature),
			});
			expect(
				c.fingerprint({
					publicKey: userKeys.publicKey,
					signingPublicKey: signer.publicKey,
				}),
			).toBe(v.fingerprint);
		}
	});

	test("the signed row list verifies", () => {
		const [v] = vectors.signRows;
		const rows = v.rows.map(
			(r: { table: string; rowId: string; encrypted: string }) => ({
				...r,
				encrypted: bytes(r.encrypted),
			}),
		);

		c.verifyRows({
			groupId: v.groupId,
			sequence: v.sequence,
			rows,
			signature: bytes(v.signature),
			signerPublicKey: c.signingKeys(keys[v.signer] as KeyPair).publicKey,
		});
		expect(
			hex(
				c.signRows({
					groupId: v.groupId,
					sequence: v.sequence,
					rows,
					signer: c.signingKeys(keys[v.signer] as KeyPair),
				}),
			),
		).toBe(v.signature);
	});

	test("device entries and lists are signed over SPEC.md's bytes", () => {
		expect(vectors.deviceVersion).toBe(1);

		for (const v of vectors.signDevice) {
			const signer = c.signingKeys(keys[v.signer] as KeyPair);

			expect(
				sodium.crypto_sign_verify_detached(
					bytes(v.signature),
					deviceMessage(v.device),
					signer.publicKey,
				),
			).toBe(true);
			expect(hex(c.signDevice({ device: device(v.device), signer }))).toBe(
				v.signature,
			);
		}
		const [l] = vectors.signDeviceList;
		const sorted = [...l.devices].sort((a: DeviceJson, b: DeviceJson) =>
			a.deviceId < b.deviceId ? -1 : 1,
		);
		const digest = blake(
			new Uint8Array(
				sorted.flatMap((d: DeviceJson) => [
					...utf8([d.deviceId]),
					...blake(deviceMessage(d), "ezpriv/device-hash"),
				]),
			),
			"ezpriv/devices",
		);
		const signer = c.signingKeys(keys[l.signer] as KeyPair);
		expect(
			sodium.crypto_sign_verify_detached(
				bytes(l.signature),
				new Uint8Array([
					...utf8(["ezpriv/sig", "ezpriv/devices", "1", l.userId, "2"]),
					...digest,
				]),
				signer.publicKey,
			),
		).toBe(true);
		expect(
			hex(
				c.signDeviceList({
					userId: l.userId,
					sequence: l.sequence,
					devices: l.devices.map(device),
					signer,
				}),
			),
		).toBe(l.signature);
	});

	test("device links of both suites open, and bind SPEC.md's 64 bytes", () => {
		expect(
			vectors.linkDevice.map((v: { kem: string }) => v.kem).sort(),
		).toEqual(["X-Wing", "X25519"]);
		for (const v of vectors.linkDevice) {
			const linkKeys = links[v.recipient] as LinkRequest;
			const identity = {
				userId: v.identity.userId,
				publicKey: bytes(v.identity.publicKey),
				signingPublicKey: bytes(v.identity.signingPublicKey),
				signature: bytes(v.identity.signature),
			};
			const fields = ["ezpriv/device-link", v.channelId, v.userId];

			const opened = c.openDeviceLink({
				box: bytes(v.box),
				channelId: v.channelId,
				userId: v.userId,
				linkKeys,
				identity,
				device: device(v.device),
				signature: bytes(v.signature),
				groupKeys: v.groupKeys.map((g: { sealed: string }) => ({
					...g,
					sealed: bytes(g.sealed),
				})),
			});
			const box = bytes(v.box);
			const suite = String(box[0]);
			const sealed =
				suite === "1"
					? sodium.crypto_box_seal_open(
							box.subarray(1),
							linkKeys.publicKey,
							linkKeys.privateKey,
						)
					: sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
							null,
							box.subarray(1 + 1120 + 24),
							"",
							box.subarray(1 + 1120, 1 + 1120 + 24),
							sodium.crypto_kem_xwing_dec(
								box.subarray(1, 1 + 1120),
								linkKeys.privateKey,
							),
						);
			const header = utf8([suite, ...fields]);
			const encrypted = sealed.subarray(header.length);
			const bound = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
				null,
				encrypted.subarray(1 + 24),
				frame(["1", ...fields]),
				encrypted.subarray(1, 1 + 24),
				linkKeys.secret,
			);

			expect(opened.groupKeys.map((g) => hex(g.groupKey))).toEqual(
				v.groupKeys.map((g: { groupKey: string }) => g.groupKey),
			);
			expect(suite).toBe(v.kem === "X-Wing" ? "2" : "1");
			expect(sealed.subarray(0, header.length)).toEqual(header);
			expect(encrypted[0]).toBe(1);
			expect(hex(bound)).toBe(
				v.identity.signingPublicKey +
					hex(blake(deviceMessage(v.device), "ezpriv/device-hash")),
			);
		}
	});

	test("both suites appear in every Sealed vector list", () => {
		for (const list of [
			vectors.sealGroupKey,
			vectors.sealForUser,
			vectors.sealForLink,
		]) {
			expect(
				[...new Set(list.map((v: { kem: string }) => v.kem))].sort(),
			).toEqual(["X-Wing", "X25519"]);
		}
	});

	test.each(["X25519", "X-Wing"])("%s Sealed vectors open", (kem) => {
		const groupKey = vectors.sealGroupKey.find(
			(v: { kem: string }) => v.kem === kem,
		);
		const sealedList = vectors.sealForUser.filter(
			(v: { kem: string }) => v.kem === kem,
		);
		const sealed = sealedList.find((v: { signer?: string }) => !v.signer);
		const linked = vectors.sealForLink.find(
			(v: { kem: string }) => v.kem === kem,
		);
		const byte = kem === "X-Wing" ? 2 : 1;

		expect(bytes(sealed.sealed)[0]).toBe(byte);
		expect(
			hex(
				c.openGroupKey({
					sealed: bytes(groupKey.sealed),
					groupId: groupKey.groupId,
					keyVersion: groupKey.keyVersion,
					keyPair: keys[groupKey.recipient] as KeyPair,
					signerPublicKey: c.signingKeys(keys[groupKey.signer] as KeyPair)
						.publicKey,
				}),
			),
		).toBe(groupKey.groupKey);
		expect(
			sealedList.map((v: { signer?: string }) => Boolean(v.signer)),
		).toEqual([false, true]);
		for (const v of sealedList) {
			expect(
				hex(
					c.openSealed({
						sealed: bytes(v.sealed),
						context: v.context,
						keyPair: keys[v.recipient] as KeyPair,
						...(v.signer && {
							signerPublicKey: c.signingKeys(keys[v.signer] as KeyPair)
								.publicKey,
						}),
					}),
				),
			).toBe(v.value);
		}
		expect(
			c.openLink({
				sealed: bytes(linked.sealed),
				channelId: linked.channelId,
				userId: linked.userId,
				linkKeys: links[linked.recipient] as LinkRequest,
			}),
		).toEqual(keys[linked.user]);
	});

	test("the fixed X-Wing Sealed vector is exactly SPEC.md's bytes", () => {
		const [v] = vectors.sealForUserFixed;
		const sealed = bytes(v.sealed);
		const header = text(frame(["2", "ezpriv/value", v.context]));

		expect(v.publicKey).toBe(xwing.vectors[0].pk);
		expect(hex(sealed.subarray(1, 1121))).toBe(xwing.vectors[0].ct);
		expect(hex(sealed.subarray(1121, 1145))).toBe(v.nonce);
		expect(sealed.length).toBe(1 + 1120 + 24 + header.length + 32 + 16);
		expect(
			hex(
				c.openSealed({
					sealed,
					context: v.context,
					keyPair: {
						publicKey: bytes(v.publicKey),
						privateKey: bytes(v.privateKey),
					},
				}),
			),
		).toBe(v.value);
	});
});

describe("cross-library: what other libsodium bindings sealed opens here", () => {
	test("there is a cross file for every port and phone binding", () => {
		expect(cross.map((f) => f.name).sort()).toEqual([
			"kotlin-jna.json",
			"react-native-android.json",
			"react-native-ios.json",
			"swift-sodium.json",
		]);
	});

	test.each(
		cross.flatMap((f) =>
			f.sealForUser.map((v: { kem: string }) => [f.library, v.kem, v] as const),
		),
	)("%s → libsodium-wrappers-sumo, %s", (_library, _kem, v) => {
		const entry = v as {
			recipient: string;
			context: string;
			value: string;
			sealed: string;
		};

		expect(
			hex(
				c.openSealed({
					sealed: bytes(entry.sealed),
					context: entry.context,
					keyPair: keys[entry.recipient] as KeyPair,
				}),
			),
		).toBe(entry.value);
		expect(() =>
			c.openSealed({
				sealed: bytes(entry.sealed),
				context: "movement",
				keyPair: keys[entry.recipient] as KeyPair,
			}),
		).toThrow(/^ezpriv: wrong context$/);
	});
});

describe("settings", () => {
	test("the default makes X-Wing keys and accepts only X-Wing", () => {
		const d = createCrypto(sodium);
		const user = d.createUserKeys();
		const link = d.newLinkRequest();

		expect(d.settings).toEqual({ kem: "X-Wing", accept: ["X-Wing"] });
		expect(user.publicKey).toHaveLength(1216);
		expect(user.privateKey).toHaveLength(32);
		expect(link.publicKey).toHaveLength(1216);
		expect(link.secret).toHaveLength(32);
	});

	test("kem X25519 makes version 1 keys and accepts only X25519", () => {
		const d = createCrypto(sodium, { kem: "X25519" });

		expect(d.settings).toEqual({ kem: "X25519", accept: ["X25519"] });
		expect(d.createUserKeys().publicKey).toHaveLength(32);
		expect(d.newLinkRequest().publicKey).toHaveLength(32);
	});

	test("settings can't be changed afterwards", () => {
		const accept: Kem[] = ["X-Wing"];
		const d = createCrypto(sodium, { accept });
		accept.push("X25519");

		expect(d.settings.accept).toEqual(["X-Wing"]);
		expect(Object.isFrozen(d.settings)).toBe(true);
		expect(Object.isFrozen(d.settings.accept)).toBe(true);
		expect(() =>
			d.sealForUser({
				value: text("x"),
				context: "notification",
				publicKey: keys.user?.publicKey as Uint8Array,
			}),
		).toThrow(/^ezpriv: suite not accepted$/);
	});

	test.each([
		["an unknown kem", { kem: "ML-KEM-1024" }, "unknown kem"],
		["an unknown accepted kem", { accept: ["X-Wing", "RSA"] }, "unknown kem"],
		[
			"accept without kem",
			{ kem: "X25519", accept: ["X-Wing"] },
			"accept must include kem",
		],
		["an empty accept", { accept: [] }, "accept must include kem"],
	])("%s is refused", (_label, settings, message) => {
		expect(() => createCrypto(sodium, settings as never)).toThrow(
			`ezpriv: ${message}`,
		);
	});

	test("the suite follows the recipient's key, not the instance's kem", () => {
		const legacy = createCrypto(sodium, { kem: "X25519", accept: BOTH });
		const modern = createCrypto(sodium, { accept: BOTH });
		const xUser = modern.createUserKeys();
		const cUser = legacy.createUserKeys();

		for (const instance of [legacy, modern]) {
			const toX = instance.sealForUser({
				value: text("x"),
				context: "n",
				publicKey: xUser.publicKey,
			});
			const toC = instance.sealForUser({
				value: text("c"),
				context: "n",
				publicKey: cUser.publicKey,
			});

			expect(toX[0]).toBe(2);
			expect(toC[0]).toBe(1);
			expect(
				modern.openSealed({ sealed: toX, context: "n", keyPair: xUser }),
			).toEqual(text("x"));
			expect(
				legacy.openSealed({ sealed: toC, context: "n", keyPair: cUser }),
			).toEqual(text("c"));
		}
	});

	test("a downgrade is refused both ways: no sealing to, or opening from, a suite not accepted", () => {
		const { "X-Wing": x, X25519: classic } = suites();
		const xUser = x.c.createUserKeys();
		const cUser = classic.c.createUserKeys();
		const fromX = x.c.sealForUser({
			value: text("x"),
			context: "n",
			publicKey: xUser.publicKey,
		});
		const fromC = classic.c.sealForUser({
			value: text("c"),
			context: "n",
			publicKey: cUser.publicKey,
		});

		expect(() =>
			x.c.sealForUser({
				value: text("x"),
				context: "n",
				publicKey: cUser.publicKey,
			}),
		).toThrow(/^ezpriv: suite not accepted$/);
		expect(() =>
			x.c.sealGroupKey({
				groupKey: x.c.newGroupKey(),
				groupId: "g",
				keyVersion: 1,
				publicKey: cUser.publicKey,
				signer: x.c.signingKeys(xUser),
			}),
		).toThrow(/^ezpriv: suite not accepted$/);
		expect(() =>
			x.c.openSealed({ sealed: fromC, context: "n", keyPair: cUser }),
		).toThrow(/^ezpriv: suite not accepted$/);
		expect(() =>
			classic.c.sealForUser({
				value: text("c"),
				context: "n",
				publicKey: xUser.publicKey,
			}),
		).toThrow(/^ezpriv: suite not accepted$/);
		expect(() =>
			classic.c.openSealed({ sealed: fromX, context: "n", keyPair: xUser }),
		).toThrow(/^ezpriv: suite not accepted$/);
	});
});

describe.each(["X-Wing", "X25519"] as const)("Sealed with %s", (kem) => {
	let s: ReturnType<typeof suites>[typeof kem];
	let user: KeyPair;
	let member: KeyPair;
	let link: LinkRequest;
	let sealed: Uint8Array;
	const minLength = kem === "X-Wing" ? 1 + 1120 + 24 + 16 : 1 + 48;

	beforeAll(() => {
		s = suites()[kem];
		user = s.c.createUserKeys();
		member = s.c.createUserKeys();
		link = s.c.newLinkRequest();
		sealed = s.c.sealForUser({
			value: text("hello"),
			context: "notification",
			publicKey: user.publicKey,
		});
	});

	const openUser = (
		bytesIn: Uint8Array,
		context = "notification",
		keyPair = user,
	) => s.c.openSealed({ sealed: bytesIn, context, keyPair });

	test("starts with its suite byte and has the documented overhead", () => {
		const header = text(
			frame([String(s.byte), "ezpriv/value", "notification"]),
		);

		expect(sealed[0]).toBe(s.byte);
		expect(sealed.length).toBe(minLength + header.length + 32);
		expect(openUser(sealed)).toEqual(text("hello"));
	});

	test("round-trips an empty value, a large value and non-ASCII contexts", () => {
		const large = sodium.randombytes_buf(1024 * 1024);
		for (const [value, context] of [
			[new Uint8Array(0), "notification"],
			[large, "movement"],
			[text("ñandú 🦤"), "señal 🔔"],
			[text("x"), ""],
		] as const) {
			const out = s.c.sealForUser({
				value,
				context,
				publicKey: user.publicKey,
			});
			expect(openUser(out, context)).toEqual(value);
		}
	});

	test("two seals of the same value differ and both open", () => {
		const again = s.c.sealForUser({
			value: text("hello"),
			context: "notification",
			publicKey: user.publicKey,
		});

		expect(hex(again)).not.toBe(hex(sealed));
		expect(openUser(again)).toEqual(text("hello"));
	});

	test("refuses another context, group, channel or recipient", () => {
		const groupKey = s.c.newGroupKey();
		const signer = s.c.signingKeys(user);
		const sealedKey = s.c.sealGroupKey({
			groupKey,
			groupId: "g1",
			keyVersion: 1,
			publicKey: member.publicKey,
			signer,
		});
		const openKey = (over: Partial<Parameters<typeof s.c.openGroupKey>[0]>) =>
			s.c.openGroupKey({
				sealed: sealedKey,
				groupId: "g1",
				keyVersion: 1,
				keyPair: member,
				signerPublicKey: signer.publicKey,
				...over,
			});
		const linked = s.c.sealForLink({
			userKeys: user,
			channelId: "ch1",
			userId: "u1",
			linkPublicKey: link.publicKey,
			linkSecret: link.secret,
		});

		expect(openKey({})).toEqual(groupKey);
		expect(() => openKey({ groupId: "g2" })).toThrow("wrong context");
		expect(() => openKey({ keyVersion: 2 })).toThrow("wrong context");
		expect(() => openKey({ keyPair: user })).toThrow("cannot open");
		expect(() => openUser(sealed, "movement")).toThrow(
			/^ezpriv: wrong context$/,
		);
		expect(() => openUser(sealed, "notificatio")).toThrow(
			/^ezpriv: wrong context$/,
		);
		expect(() =>
			s.c.openSealed({ sealed: sealedKey, context: "g1", keyPair: member }),
		).toThrow("wrong context");
		expect(
			s.c.openLink({
				sealed: linked,
				channelId: "ch1",
				userId: "u1",
				linkKeys: link,
			}),
		).toEqual(user);
		expect(() =>
			s.c.openLink({
				sealed: linked,
				channelId: "ch2",
				userId: "u1",
				linkKeys: link,
			}),
		).toThrow("wrong context");
		expect(() =>
			s.c.openLink({
				sealed: linked,
				channelId: "ch1",
				userId: "u2",
				linkKeys: link,
			}),
		).toThrow("wrong context");
	});

	test("a changed byte anywhere after the suite byte is refused", () => {
		const regions =
			kem === "X-Wing"
				? {
						"ML-KEM ciphertext": [1, 500, 1088],
						"X25519 ephemeral key": [1089, 1120],
						nonce: [1121, 1144],
						"AEAD body": [1145, -17],
						tag: [-16, -1],
					}
				: { "ephemeral key": [1, 32], "box body": [33, -17], tag: [-16, -1] };

		for (const indexes of Object.values(regions)) {
			for (const index of indexes) {
				expect(() => openUser(flip(sealed, index))).toThrow(
					/^ezpriv: cannot open$/,
				);
			}
		}
	});

	test("an unknown, swapped or missing suite byte is refused", () => {
		const other = sealed.slice();
		other[0] = kem === "X-Wing" ? 1 : 2;

		for (const byte of [0, 3, 0x7f, 0xff]) {
			const changed = sealed.slice();
			changed[0] = byte;
			expect(() => openUser(changed)).toThrow(/^ezpriv: unsupported version$/);
		}
		expect(() => openUser(new Uint8Array(0))).toThrow(
			/^ezpriv: unsupported version$/,
		);
		expect(() =>
			createCrypto(sodium, { accept: BOTH }).openSealed({
				sealed: other,
				context: "notification",
				keyPair: user,
			}),
		).toThrow(
			kem === "X-Wing"
				? /^ezpriv: cannot open$/
				: /^ezpriv: ciphertext too short$/,
		);
	});

	test("truncated or extended ciphertexts are refused", () => {
		expect(() => openUser(sealed.subarray(0, minLength - 1))).toThrow(
			/^ezpriv: ciphertext too short$/,
		);
		expect(() => openUser(sealed.subarray(0, 1))).toThrow(
			/^ezpriv: ciphertext too short$/,
		);
		expect(() => openUser(sealed.subarray(0, minLength))).toThrow(
			/^ezpriv: cannot open$/,
		);
		expect(() => openUser(sealed.subarray(0, -1))).toThrow(
			/^ezpriv: cannot open$/,
		);
		expect(() => openUser(new Uint8Array([...sealed, 0]))).toThrow(
			/^ezpriv: cannot open$/,
		);
	});

	test("a key of the wrong length or the other suite is refused", () => {
		const other =
			suites()[kem === "X-Wing" ? "X25519" : "X-Wing"].c.createUserKeys();
		const both = createCrypto(sodium, { accept: BOTH });

		expect(() =>
			openUser(sealed, "notification", {
				...user,
				privateKey: user.privateKey.subarray(0, 31),
			}),
		).toThrow(/^ezpriv: privateKey must be 32 bytes$/);
		expect(() =>
			openUser(sealed, "notification", {
				...user,
				privateKey: new Uint8Array(33),
			}),
		).toThrow(/^ezpriv: privateKey must be 32 bytes$/);
		expect(() =>
			both.openSealed({ sealed, context: "notification", keyPair: other }),
		).toThrow(/^ezpriv: cannot open$/);
		expect(() =>
			openUser(sealed, "notification", {
				...user,
				privateKey: other.privateKey,
			}),
		).toThrow(/^ezpriv: cannot open$/);
		for (const length of [0, 31, 33, 1184, 1215, 1217]) {
			expect(() =>
				s.c.sealForUser({
					value: text("x"),
					context: "n",
					publicKey: new Uint8Array(length),
				}),
			).toThrow(/^ezpriv: publicKey must be 32 or 1216 bytes$/);
		}
	});

	test("links refuse keys from someone who only has the public key, or a pair that doesn't match", () => {
		const attacker = s.c.createUserKeys();
		const ids = { channelId: "ch1", userId: "u1" };
		const blind = s.c.sealForLink({
			...ids,
			userKeys: attacker,
			linkPublicKey: link.publicKey,
			linkSecret: s.c.newGroupKey(),
		});
		const mixed = s.c.sealForLink({
			...ids,
			userKeys: { privateKey: attacker.privateKey, publicKey: user.publicKey },
			linkPublicKey: link.publicKey,
			linkSecret: link.secret,
		});

		expect(() =>
			s.c.openLink({ ...ids, sealed: blind, linkKeys: link }),
		).toThrow("cannot decrypt");
		expect(() =>
			s.c.openLink({ ...ids, sealed: mixed, linkKeys: link }),
		).toThrow("don't match");
		expect(() =>
			s.c.sealForLink({
				...ids,
				userKeys: {
					privateKey: user.privateKey,
					publicKey: new Uint8Array(33),
				},
				linkPublicKey: link.publicKey,
				linkSecret: link.secret,
			}),
		).toThrow(/^ezpriv: publicKey must be 32 or 1216 bytes$/);
		expect(() =>
			s.c.sealForLink({
				...ids,
				userKeys: { privateKey: new Uint8Array(31), publicKey: user.publicKey },
				linkPublicKey: link.publicKey,
				linkSecret: link.secret,
			}),
		).toThrow(/^ezpriv: privateKey must be 32 bytes$/);
	});
});

describe("links between suites", () => {
	test("an X-Wing link request carries X25519 user keys only when X25519 is accepted", () => {
		const legacy = createCrypto(sodium, { kem: "X25519", accept: BOTH });
		const both = createCrypto(sodium, { accept: BOTH });
		const strict = createCrypto(sodium);
		const user = legacy.createUserKeys();
		const link = strict.newLinkRequest();
		const ids = { channelId: "ch1", userId: "u1" };
		const linked = legacy.sealForLink({
			...ids,
			userKeys: user,
			linkPublicKey: link.publicKey,
			linkSecret: link.secret,
		});

		expect(both.openLink({ ...ids, sealed: linked, linkKeys: link })).toEqual(
			user,
		);
		expect(() =>
			strict.openLink({ ...ids, sealed: linked, linkKeys: link }),
		).toThrow(/^ezpriv: suite not accepted$/);
	});
});

describe("invalid public keys", () => {
	const valid = () => createCrypto(sodium).createUserKeys().publicKey;
	test.each([
		["32 zero bytes (X25519)", () => new Uint8Array(32)],
		["1216 zero bytes", () => new Uint8Array(1216)],
		[
			"1216 0xff bytes (ML-KEM out of range)",
			() => new Uint8Array(1216).fill(0xff),
		],
		[
			"an X-Wing key with a zero X25519 half",
			() => {
				const key = valid();
				key.fill(0, 1184);
				return key;
			},
		],
		[
			"an X-Wing key with an out-of-range ML-KEM half",
			() => {
				const key = valid();
				key.fill(0xff, 0, 384);
				return key;
			},
		],
	])("%s is refused by every sealing function", (_label, makeKey) => {
		const c2 = createCrypto(sodium, { accept: BOTH });
		const publicKey = makeKey();
		const link = c2.newLinkRequest();

		expect(() =>
			c2.sealGroupKey({
				groupKey: c2.newGroupKey(),
				groupId: "g1",
				keyVersion: 1,
				publicKey,
				signer: c2.signingKeys(c2.createUserKeys()),
			}),
		).toThrow(/^ezpriv: invalid public key$/);
		expect(() =>
			c2.sealForUser({ value: text("x"), context: "n", publicKey }),
		).toThrow(/^ezpriv: invalid public key$/);
		expect(() =>
			c2.sealForLink({
				userKeys: c2.createUserKeys(),
				channelId: "ch1",
				userId: "u1",
				linkPublicKey: publicKey,
				linkSecret: link.secret,
			}),
		).toThrow(/^ezpriv: invalid public key$/);
	});
});

describe("libsodium errors never leak", () => {
	test("a failing X-Wing call is replaced by an ezpriv error", () => {
		const user = createCrypto(sodium).createUserKeys();
		const sealed = createCrypto(sodium).sealForUser({
			value: text("x"),
			context: "n",
			publicKey: user.publicKey,
		});
		const failing = createCrypto({
			...sodium,
			crypto_kem_xwing_enc: () => {
				throw new Error("libsodium internal");
			},
			crypto_kem_xwing_dec: () => {
				throw new Error("libsodium internal");
			},
		});

		expect(() =>
			failing.sealForUser({
				value: text("x"),
				context: "n",
				publicKey: user.publicKey,
			}),
		).toThrow(/^ezpriv: invalid public key$/);
		expect(() =>
			failing.openSealed({ sealed, context: "n", keyPair: user }),
		).toThrow(/^ezpriv: cannot open$/);
	});
});

describe("Encrypted", () => {
	test("rows refuse another table, row, key version, key or a changed byte", () => {
		const groupKey = c.newGroupKey();
		const encrypted = c.encryptRow({
			value: text("hi"),
			groupKey,
			keyVersion: 1,
			table: "expense",
			rowId: "1",
		});
		const row = { groupKey, keyVersion: 1, table: "expense", rowId: "1" };

		expect(c.decryptRow({ ...row, encrypted })).toEqual(text("hi"));
		expect(encrypted.length).toBe(1 + 24 + 32 + 32 + 16);
		for (const over of [
			{ table: "settlement" },
			{ rowId: "2" },
			{ keyVersion: 2 },
			{ groupKey: c.newGroupKey() },
		]) {
			expect(() => c.decryptRow({ ...row, encrypted, ...over })).toThrow(
				/^ezpriv: cannot decrypt$/,
			);
		}
		// nonce, commitment, ciphertext, tag
		for (const index of [1, 24, 25, 56, 57, -17, -1]) {
			expect(() =>
				c.decryptRow({ ...row, encrypted: flip(encrypted, index) }),
			).toThrow(/^ezpriv: cannot decrypt$/);
		}
		for (const byte of [0, 1, 3, 0xff]) {
			const changed = encrypted.slice();
			changed[0] = byte;
			expect(() => c.decryptRow({ ...row, encrypted: changed })).toThrow(
				/^ezpriv: unsupported version$/,
			);
		}
		expect(() =>
			c.decryptRow({ ...row, encrypted: encrypted.slice(0, -1) }),
		).toThrow(/^ezpriv: ciphertext too short$/);
		expect(() =>
			c.decryptRow({ ...row, encrypted: new Uint8Array(0) }),
		).toThrow(/^ezpriv: unsupported version$/);
		expect(() =>
			c.decryptRow({ ...row, encrypted, groupKey: groupKey.subarray(1) }),
		).toThrow(/^ezpriv: key must be 32 bytes$/);
		for (const keyVersion of [-1, 1.5, Number.NaN]) {
			expect(() => c.decryptRow({ ...row, encrypted, keyVersion })).toThrow(
				/^ezpriv: keyVersion must be a non-negative integer$/,
			);
		}
		expect(() => c.decryptOldRow({ ...row, encrypted })).toThrow(
			/^ezpriv: unsupported version$/,
		);
	});

	test("a row opens under the key it was committed to, even if its tag would verify under another", () => {
		const groupKey = c.newGroupKey();
		const other = c.newGroupKey();
		const fields = { keyVersion: 1, table: "t", rowId: "r" };
		const encrypted = c.encryptRow({ value: text("x"), groupKey, ...fields });
		// Swapping the commitment for the other key's is all an attacker could do; the tag then fails.
		const forged = encrypted.slice();
		const nonce = forged.subarray(1, 25);
		forged.set(
			sodium.crypto_generichash(
				32,
				new Uint8Array([
					...nonce,
					...text(frame(["2", "ezpriv/row", "t", "r", "1"])),
				]),
				other,
			),
			25,
		);

		expect(() =>
			c.decryptRow({ encrypted: forged, groupKey: other, ...fields }),
		).toThrow(/^ezpriv: cannot decrypt$/);
		expect(() =>
			c.decryptRow({ encrypted: forged, groupKey, ...fields }),
		).toThrow(/^ezpriv: cannot decrypt$/);
	});

	test("rows are padded: lengths leak only their bucket", () => {
		const groupKey = c.newGroupKey();
		const length = (n: number) =>
			c.encryptRow({
				value: new Uint8Array(n),
				groupKey,
				keyVersion: 0,
				table: "t",
				rowId: "r",
			}).length;

		expect(new Set([0, 1, 15, 31].map(length)).size).toBe(1);
		expect(length(32)).toBeGreaterThan(length(31));
		expect(length(1000)).toBe(length(1020));
		for (const n of [0, 31, 32, 100, 5000]) {
			const value = sodium.randombytes_buf(n);
			const encrypted = c.encryptRow({
				value,
				groupKey,
				keyVersion: 0,
				table: "t",
				rowId: "r",
			});
			expect(
				c.decryptRow({
					encrypted,
					groupKey,
					keyVersion: 0,
					table: "t",
					rowId: "r",
				}),
			).toEqual(value);
		}
	});

	test("wraps refuse another user or kind", () => {
		const wrappingKey = c.newGroupKey();
		const key = sodium.randombytes_buf(32);
		const wrapped = c.wrapKey({
			key,
			wrappingKey,
			userId: "u1",
			kind: "password",
		});

		expect(
			c.unwrapKey({ wrapped, wrappingKey, userId: "u1", kind: "password" }),
		).toEqual(key);
		expect(() =>
			c.unwrapKey({ wrapped, wrappingKey, userId: "u2", kind: "password" }),
		).toThrow("cannot decrypt");
		expect(() =>
			c.unwrapKey({ wrapped, wrappingKey, userId: "u1", kind: "recovery" }),
		).toThrow("cannot decrypt");
		expect(() =>
			c.unwrapKey({ wrapped, wrappingKey, userId: "u1password", kind: "" }),
		).toThrow("cannot decrypt");
	});
});

describe("unlock keys", () => {
	test("passwords are normalized and weak params are refused", () => {
		const salt = c.newSalt();
		const composed = c.passwordKeys({
			password: "contraseña",
			salt,
			params: FAST,
		});
		const decomposed = c.passwordKeys({
			password: "contraseña",
			salt,
			params: FAST,
		});

		expect(decomposed).toEqual(composed);
		expect(composed.keyP).not.toEqual(composed.authKey);
		expect(() =>
			c.passwordKeys({
				password: "x",
				salt,
				params: { opsLimit: 1, memLimit: FAST.memLimit },
			}),
		).toThrow("below the minimum");
		expect(() =>
			c.passwordKeys({
				password: "x",
				salt,
				params: { opsLimit: 2, memLimit: 1024 * 1024 },
			}),
		).toThrow("below the minimum");
		expect(() =>
			c.passwordKeys({ password: "x", salt: salt.slice(0, 8), params: FAST }),
		).toThrow("salt must be 16 bytes");
	});

	test.each([
		["NaN", { opsLimit: Number.NaN, memLimit: Number.NaN }, "must be integers"],
		[
			"a fraction",
			{ opsLimit: 2.5, memLimit: FAST.memLimit },
			"must be integers",
		],
		[
			"too many passes",
			{ opsLimit: 17, memLimit: FAST.memLimit },
			"above the maximum",
		],
		[
			"too much memory",
			{ opsLimit: 2, memLimit: 256 * 1024 ** 2 + 1 },
			"above the maximum",
		],
		["above a C int", { opsLimit: 2, memLimit: 2 ** 31 }, "above the maximum"],
	])("password params with %s are refused", (_label, params, message) => {
		expect(() =>
			c.passwordKeys({ password: "x", salt: c.newSalt(), params }),
		).toThrow(message);
	});

	test("new recovery words are 18, round-trip and tolerate spacing and case", () => {
		const words = c.newRecoveryWords();
		const messy = `  ${words.toUpperCase().split(" ").join("   ")} \n`;

		expect(words.split(" ")).toHaveLength(18);
		expect(c.keyFromWords(messy)).toEqual(c.keyFromWords(words));
		expect(c.newRecoveryWords()).not.toBe(words);
	});

	test.each([
		[
			"an unknown word",
			"legal winner thank year wave sausage worth useful legal winner thank notaword",
		],
		[
			"a bad checksum",
			"legal winner thank year wave sausage worth useful legal winner thank zoo",
		],
		[
			"11 words",
			"legal winner thank year wave sausage worth useful legal winner thank",
		],
		[
			"17 words",
			"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal",
		],
		[
			"15 valid BIP-39 words",
			"legal winner thank year wave sausage worth useful legal winner thank year wave sausage wise",
		],
		[
			"24 valid BIP-39 words",
			"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
		],
		["no words", "   "],
	])("recovery words with %s are refused", (_label, words) => {
		expect(() => c.keyFromWords(words)).toThrow(
			/^ezpriv: invalid recovery words$/,
		);
	});

	test("PRF output must be 32 bytes", () => {
		expect(() => c.keyFromPrf(new Uint8Array(16))).toThrow(
			"prf must be 32 bytes",
		);
	});

	test("a failed Argon2id run throws an ezpriv error", () => {
		const failing = createCrypto({
			...sodium,
			crypto_pwhash: () => {
				throw new Error("out of memory");
			},
		});

		expect(() =>
			failing.passwordKeys({ password: "x", salt: c.newSalt(), params: FAST }),
		).toThrow(/^ezpriv: cannot hash password$/);
	});

	test("libsodium's Argon2id id matches the hard-coded one", () => {
		expect(sodium.crypto_pwhash_ALG_ARGON2ID13).toBe(2);
	});
});

describe("signatures", () => {
	let ana: KeyPair;
	let ben: KeyPair;
	let anaSigner: KeyPair;
	let benSigner: KeyPair;

	beforeAll(() => {
		ana = c.createUserKeys();
		ben = c.createUserKeys();
		anaSigner = c.signingKeys(ana);
		benSigner = c.signingKeys(ben);
	});

	test("signing keys come from key_A: the same every time, different per user", () => {
		expect(c.signingKeys(ana)).toEqual(anaSigner);
		expect(anaSigner.publicKey.length).toBe(32);
		expect(anaSigner.privateKey.length).toBe(64);
		expect(hex(benSigner.publicKey)).not.toBe(hex(anaSigner.publicKey));
		expect(() =>
			c.signingKeys({ ...ana, privateKey: new Uint8Array(31) }),
		).toThrow(/^ezpriv: privateKey must be 32 bytes$/);
	});

	test("an identity refuses another user, key, signing key or a changed signature", () => {
		const { signingPublicKey, signature } = c.signIdentity({
			userKeys: ana,
			userId: "ana",
		});
		const identity = {
			userId: "ana",
			publicKey: ana.publicKey,
			signingPublicKey,
			signature,
		};

		c.verifyIdentity(identity);
		for (const over of [
			{ userId: "ben" },
			{ publicKey: ben.publicKey },
			{ signingPublicKey: benSigner.publicKey },
			{ signature: flip(signature, 0) },
			{ signature: flip(signature, -1) },
			{ signature: signature.subarray(1) },
		]) {
			expect(() => c.verifyIdentity({ ...identity, ...over })).toThrow(
				/^ezpriv: bad signature$/,
			);
		}
		expect(() =>
			c.verifyIdentity({
				...identity,
				signingPublicKey: signingPublicKey.subarray(1),
			}),
		).toThrow(/^ezpriv: signerPublicKey must be 32 bytes$/);
	});

	test("a fingerprint is 30 digits and changes with either key", () => {
		const of = (publicKey: Uint8Array, signingPublicKey: Uint8Array) =>
			c.fingerprint({ publicKey, signingPublicKey });
		const mine = of(ana.publicKey, anaSigner.publicKey);

		expect(mine).toMatch(/^\d{5}( \d{5}){5}$/);
		expect(of(ana.publicKey, anaSigner.publicKey)).toBe(mine);
		expect(of(ben.publicKey, anaSigner.publicKey)).not.toBe(mine);
		expect(of(ana.publicKey, benSigner.publicKey)).not.toBe(mine);
	});

	test("a group key opens only when the expected member signed it", () => {
		const groupKey = c.newGroupKey();
		const sealed = c.sealGroupKey({
			groupKey,
			groupId: "g",
			keyVersion: 3,
			publicKey: ben.publicKey,
			signer: anaSigner,
		});
		const open = (signerPublicKey: Uint8Array) =>
			c.openGroupKey({
				sealed,
				groupId: "g",
				keyVersion: 3,
				keyPair: ben,
				signerPublicKey,
			});

		expect(open(anaSigner.publicKey)).toEqual(groupKey);
		expect(() => open(benSigner.publicKey)).toThrow(/^ezpriv: bad signature$/);
		expect(() =>
			c.openOldGroupKey({ sealed, groupId: "g", keyPair: ben }),
		).toThrow(/^ezpriv: wrong context$/);
		expect(() =>
			c.sealGroupKey({
				groupKey,
				groupId: "g",
				keyVersion: 3,
				publicKey: ben.publicKey,
				signer: ana,
			}),
		).toThrow(/^ezpriv: signer privateKey must be 64 bytes$/);
	});

	test("a group key a server sealed is refused: unsigned, or signed by a non-member", () => {
		const groupKey = c.newGroupKey();
		const server = c.createUserKeys();
		const unsigned = createCrypto(sodium, { kem: "X25519" });
		const classicBen = unsigned.createUserKeys();
		// What format 2's sealGroupKey wrote: anyone with Ben's public key can make it.
		const old = new Uint8Array([
			1,
			...sodium.crypto_box_seal(
				new Uint8Array([
					...text(frame(["1", "ezpriv/group-key", "g"])),
					...groupKey,
				]),
				classicBen.publicKey,
			),
		]);
		const byServer = c.sealGroupKey({
			groupKey,
			groupId: "g",
			keyVersion: 1,
			publicKey: ben.publicKey,
			signer: c.signingKeys(server),
		});

		expect(() =>
			unsigned.openGroupKey({
				sealed: old,
				groupId: "g",
				keyVersion: 1,
				keyPair: classicBen,
				signerPublicKey: anaSigner.publicKey,
			}),
		).toThrow(/^ezpriv: wrong context$/);
		expect(() =>
			c.openGroupKey({
				sealed: byServer,
				groupId: "g",
				keyVersion: 1,
				keyPair: ben,
				signerPublicKey: anaSigner.publicKey,
			}),
		).toThrow(/^ezpriv: bad signature$/);
	});

	test("a signed value opens with its signer, and signed and unsigned can't pass for each other", () => {
		const value = text("Ana paid you $12.990");
		const signedValue = c.sealForUser({
			value,
			context: "movement",
			publicKey: ben.publicKey,
			signer: anaSigner,
		});
		const unsigned = c.sealForUser({
			value,
			context: "movement",
			publicKey: ben.publicKey,
		});
		const open = (sealed: Uint8Array, signerPublicKey?: Uint8Array) =>
			c.openSealed({
				sealed,
				context: "movement",
				keyPair: ben,
				...(signerPublicKey && { signerPublicKey }),
			});

		expect(open(signedValue, anaSigner.publicKey)).toEqual(value);
		expect(open(unsigned)).toEqual(value);
		expect(() => open(signedValue, benSigner.publicKey)).toThrow(
			/^ezpriv: bad signature$/,
		);
		expect(() => open(unsigned, anaSigner.publicKey)).toThrow(
			/^ezpriv: not signed$/,
		);
		expect(() => open(signedValue)).toThrow(
			/^ezpriv: signed, pass signerPublicKey$/,
		);
		expect(() =>
			c.openSealed({
				sealed: signedValue,
				context: "notification",
				keyPair: ben,
				signerPublicKey: anaSigner.publicKey,
			}),
		).toThrow(/^ezpriv: wrong context$/);
	});

	test("a value with broken padding is refused", () => {
		const user = createCrypto(sodium, { kem: "X25519" }).createUserKeys();
		const classic = createCrypto(sodium, { kem: "X25519" });
		const header = text(frame(["1", "ezpriv/value", "n"]));
		for (const padded of [
			new Uint8Array(32),
			new Uint8Array([1, 2, 3, 0x81, 0]),
		]) {
			const sealed = new Uint8Array([
				1,
				...sodium.crypto_box_seal(
					new Uint8Array([...header, ...padded]),
					user.publicKey,
				),
			]);
			expect(() =>
				classic.openSealed({ sealed, context: "n", keyPair: user }),
			).toThrow(/^ezpriv: bad padding$/);
		}
	});

	test("a signed row list catches a hidden, added, swapped or reordered-in-time row", () => {
		const groupKey = c.newGroupKey();
		const make = (rowId: string, value = "x") => ({
			table: "expense",
			rowId,
			encrypted: c.encryptRow({
				value: text(value),
				groupKey,
				keyVersion: 1,
				table: "expense",
				rowId,
			}),
		});
		const rows = [make("1"), make("2"), make("3")];
		const signature = c.signRows({
			groupId: "g",
			sequence: 5,
			rows,
			signer: anaSigner,
		});
		const check = (over: Partial<Parameters<typeof c.verifyRows>[0]>) =>
			c.verifyRows({
				groupId: "g",
				sequence: 5,
				rows,
				signature,
				signerPublicKey: anaSigner.publicKey,
				...over,
			});

		check({});
		check({ rows: [...rows].reverse() });
		for (const over of [
			{ rows: rows.slice(1) },
			{ rows: [...rows, make("4")] },
			{ rows: [rows[0], rows[1], make("3", "changed")] as typeof rows },
			{ sequence: 4 },
			{ groupId: "h" },
			{ signerPublicKey: benSigner.publicKey },
		]) {
			expect(() => check(over)).toThrow(/^ezpriv: bad signature$/);
		}
		expect(() =>
			c.signRows({
				groupId: "g",
				sequence: 6,
				rows: [...rows, make("1")],
				signer: anaSigner,
			}),
		).toThrow(/^ezpriv: duplicate row$/);
		expect(() => check({ sequence: -1 })).toThrow(
			/^ezpriv: sequence must be a non-negative integer$/,
		);
	});

	test("a failing or throwing verify call is a bad signature", () => {
		const throwing = createCrypto({
			...sodium,
			crypto_sign_verify_detached: () => {
				throw new Error("libsodium internal");
			},
		});
		const { signingPublicKey, signature } = c.signIdentity({
			userKeys: ana,
			userId: "ana",
		});

		expect(() =>
			throwing.verifyIdentity({
				userId: "ana",
				publicKey: ana.publicKey,
				signingPublicKey,
				signature,
			}),
		).toThrow(/^ezpriv: bad signature$/);
	});
});

describe("rotateUserKeys", () => {
	test("makes new keys, wraps them for each way to unlock and re-seals every group key", () => {
		const old = c.createUserKeys();
		const keyP = c.newGroupKey();
		const keyR = c.newGroupKey();
		const groups = [
			{ groupId: "g1", keyVersion: 1, groupKey: c.newGroupKey() },
			{ groupId: "g2", keyVersion: 4, groupKey: c.newGroupKey() },
		];
		const r = c.rotateUserKeys({
			userId: "ana",
			wrappingKeys: [
				{ kind: "password", wrappingKey: keyP },
				{ kind: "recovery", wrappingKey: keyR },
			],
			groupKeys: groups,
		});

		expect(hex(r.userKeys.privateKey)).not.toBe(hex(old.privateKey));
		expect(r.identity.publicKey).toEqual(r.userKeys.publicKey);
		c.verifyIdentity({ userId: "ana", ...r.identity });
		for (const [w, wrappingKey] of [
			[r.wraps[0], keyP],
			[r.wraps[1], keyR],
		] as const) {
			expect(
				c.unwrapKey({
					wrapped: w?.wrapped ?? new Uint8Array(),
					wrappingKey,
					userId: "ana",
					kind: w?.kind ?? "",
				}),
			).toEqual(r.userKeys.privateKey);
		}
		for (const [i, g] of r.groupKeys.entries()) {
			expect(
				c.openGroupKey({
					sealed: g.sealed,
					groupId: g.groupId,
					keyVersion: g.keyVersion,
					keyPair: r.userKeys,
					signerPublicKey: r.identity.signingPublicKey,
				}),
			).toEqual(groups[i]?.groupKey);
			expect(() =>
				c.openGroupKey({
					sealed: g.sealed,
					groupId: g.groupId,
					keyVersion: g.keyVersion,
					keyPair: old,
					signerPublicKey: r.identity.signingPublicKey,
				}),
			).toThrow(/^ezpriv: cannot open$/);
		}
	});
});

describe("devices", () => {
	const d = createCrypto(sodium);
	type Phone = { keys: KeyPair; userId: string; identity: Identity };
	const user = (userId: string): Phone => {
		const keys = d.createUserKeys();
		return {
			keys,
			userId,
			identity: {
				userId,
				publicKey: keys.publicKey,
				...d.signIdentity({ userKeys: keys, userId }),
			},
		};
	};
	let groupKeys: GroupKey[];
	/** Steps 1 to 2 of the QR flow: the computer's request, and what the phone sends back. */
	const link = (ana: Phone, groups: string[] | "all" = ["trip", "home"]) => {
		const request = d.newLinkRequest();
		const sent = d.linkDevice({
			userKeys: ana.keys,
			userId: ana.userId,
			deviceId: "laptop",
			groups,
			createdAt: 1765800000000,
			groupKeys: groupKeys.filter(
				(g) => groups === "all" || groups.includes(g.groupId),
			),
			channelId: "ch-1",
			linkPublicKey: request.publicKey,
			linkSecret: request.secret,
		});
		const open = (changes: Partial<Parameters<typeof d.openDeviceLink>[0]>) =>
			d.openDeviceLink({
				box: sent.box,
				channelId: "ch-1",
				userId: ana.userId,
				linkKeys: request,
				identity: ana.identity,
				device: sent.device,
				signature: sent.signature,
				groupKeys: sent.groupKeys,
				...changes,
			});
		return { request, sent, open };
	};
	let ana: Phone;
	let mallory: Phone;

	beforeAll(() => {
		groupKeys = [
			{ groupId: "trip", keyVersion: 3, groupKey: d.newGroupKey() },
			{ groupId: "home", keyVersion: 1, groupKey: d.newGroupKey() },
		];
		ana = user("ana");
		mallory = user("mallory");
	});

	test("the computer gets the ticked group keys and a device entry signed by the user", () => {
		const { request, sent, open } = link(ana);

		const opened = open({});

		expect(opened.groupKeys).toEqual(groupKeys);
		expect(opened.device.devicePublicKey).toEqual(request.publicKey);
		expect(request.publicKey.length).toBe(1216);
		expect(sent.box[0]).toBe(2);
		d.verifyDevice({
			device: sent.device,
			signature: sent.signature,
			identity: ana.identity,
		});
		expect(d.newDeviceKeys().publicKey.length).toBe(1216);
	});

	test("the entry's group order doesn't matter, but duplicates are refused", () => {
		const { sent } = link(ana);
		const reordered = { ...sent.device, groups: ["home", "trip"] };

		d.verifyDevice({
			device: reordered,
			signature: sent.signature,
			identity: ana.identity,
		});
		expect(() =>
			d.signDevice({
				device: { ...sent.device, groups: ["trip", "trip"] },
				signer: d.signingKeys(ana.keys),
			}),
		).toThrow(/^ezpriv: duplicate group$/);
	});

	test("an unsigned entry is refused", () => {
		const { sent, open } = link(ana);

		for (const signature of [new Uint8Array(0), new Uint8Array(64)]) {
			expect(() =>
				d.verifyDevice({
					device: sent.device,
					signature,
					identity: ana.identity,
				}),
			).toThrow(/^ezpriv: bad signature$/);
			expect(() => open({ signature })).toThrow(/^ezpriv: bad signature$/);
		}
	});

	test("an entry signed by another user, or naming another user, is refused", () => {
		const { sent, open } = link(ana);
		const byMallory = d.signDevice({
			device: sent.device,
			signer: d.signingKeys(mallory.keys),
		});
		const forMallory = { ...sent.device, userId: "mallory" };

		expect(() =>
			d.verifyDevice({
				device: sent.device,
				signature: byMallory,
				identity: ana.identity,
			}),
		).toThrow(/^ezpriv: bad signature$/);
		expect(() => open({ signature: byMallory })).toThrow(
			/^ezpriv: bad signature$/,
		);
		expect(() =>
			d.verifyDevice({
				device: forMallory,
				signature: sent.signature,
				identity: ana.identity,
			}),
		).toThrow(/^ezpriv: wrong user$/);
		expect(() => open({ device: forMallory })).toThrow(/^ezpriv: wrong user$/);
	});

	test("a changed entry is refused: groups, device id, date or key", () => {
		const { sent, open } = link(ana);

		for (const device of [
			{ ...sent.device, groups: ["trip"] },
			{ ...sent.device, groups: "all" as const },
			{ ...sent.device, deviceId: "desktop" },
			{ ...sent.device, createdAt: sent.device.createdAt + 1 },
		]) {
			expect(() =>
				d.verifyDevice({
					device,
					signature: sent.signature,
					identity: ana.identity,
				}),
			).toThrow(/^ezpriv: bad signature$/);
			expect(() => open({ device })).toThrow(/^ezpriv: bad signature$/);
		}
		const other = d.newDeviceKeys().publicKey;
		const otherDevice = { ...sent.device, devicePublicKey: other };
		const signature = d.signDevice({
			device: otherDevice,
			signer: d.signingKeys(ana.keys),
		});
		expect(() => open({ device: otherDevice, signature })).toThrow(
			/^ezpriv: wrong device$/,
		);
	});

	test("a group not in the entry is refused, on the phone, on the computer and by members", () => {
		const { request, sent, open } = link(ana, ["trip"]);
		const signer = d.signingKeys(ana.keys);
		const home = groupKeys[1] as GroupKey;
		const extra = {
			groupId: "home",
			keyVersion: 1,
			sealed: d.sealGroupKey({
				...home,
				publicKey: request.publicKey,
				signer,
			}),
		};

		expect(sent.groupKeys.map((g) => g.groupId)).toEqual(["trip"]);
		expect(open({ groupKeys: sent.groupKeys }).groupKeys).toHaveLength(1);
		expect(() => open({ groupKeys: [...sent.groupKeys, extra] })).toThrow(
			/^ezpriv: group not in device entry$/,
		);
		expect(() =>
			d.checkDevice({
				devices: [sent.device],
				deviceId: "laptop",
				groupId: "home",
			}),
		).toThrow(/^ezpriv: group not in device entry$/);
		expect(() =>
			d.linkDevice({
				userKeys: ana.keys,
				userId: "ana",
				deviceId: "laptop",
				groups: [],
				createdAt: 1,
				groupKeys,
				channelId: "ch-1",
				linkPublicKey: request.publicKey,
				linkSecret: request.secret,
			}),
		).toThrow(/^ezpriv: group not in device entry$/);
		const all = link(ana, "all").sent.device;
		expect(
			d.checkDevice({ devices: [all], deviceId: "laptop", groupId: "new" }),
		).toBe(all);
	});

	test("a box made for another entry, even of the same device, is refused", () => {
		const { request, sent } = link(ana, "all");
		const again = d.linkDevice({
			userKeys: ana.keys,
			userId: "ana",
			deviceId: "laptop",
			groups: ["trip"],
			createdAt: sent.device.createdAt,
			groupKeys: [groupKeys[0] as GroupKey],
			channelId: "ch-1",
			linkPublicKey: request.publicKey,
			linkSecret: request.secret,
		});

		expect(() =>
			d.openDeviceLink({
				...sent,
				box: again.box,
				channelId: "ch-1",
				userId: "ana",
				linkKeys: request,
				identity: ana.identity,
			}),
		).toThrow(/^ezpriv: device link doesn't match$/);
	});

	test("a negative createdAt or lastSequence is refused", () => {
		const { sent } = link(ana);
		const list = { userId: "ana", sequence: 1, devices: [sent.device] };
		const signature = d.signDeviceList({
			...list,
			signer: d.signingKeys(ana.keys),
		});

		expect(() =>
			d.signDevice({
				device: { ...sent.device, createdAt: -1 },
				signer: d.signingKeys(ana.keys),
			}),
		).toThrow(/^ezpriv: createdAt must be a non-negative integer$/);
		expect(() =>
			d.verifyDeviceList({
				list: { ...list, signature },
				identity: ana.identity,
				lastSequence: -1,
			}),
		).toThrow(/^ezpriv: lastSequence must be a non-negative integer$/);
	});

	test("a box replayed to another channel or user is refused", () => {
		const { open } = link(ana);
		const malloryLink = link(mallory);

		expect(() => open({ channelId: "ch-2" })).toThrow(
			/^ezpriv: wrong context$/,
		);
		expect(() =>
			open({
				userId: "mallory",
				identity: mallory.identity,
				device: malloryLink.sent.device,
				signature: malloryLink.sent.signature,
			}),
		).toThrow(/^ezpriv: wrong context$/);
		expect(() => malloryLink.open({ box: link(ana).sent.box })).toThrow(
			/^ezpriv: cannot open$/,
		);
	});

	test("a wrong QR secret is refused: whoever knows only the device's public key can't plant keys", () => {
		const { request, open } = link(ana);
		const planted = d.linkDevice({
			userKeys: mallory.keys,
			userId: "ana",
			deviceId: "laptop",
			groups: "all",
			createdAt: 1,
			groupKeys,
			channelId: "ch-1",
			linkPublicKey: request.publicKey,
			linkSecret: d.newGroupKey(),
		});
		const forged = {
			userId: "ana",
			publicKey: mallory.keys.publicKey,
			...d.signIdentity({ userKeys: mallory.keys, userId: "ana" }),
		};

		expect(() =>
			open({
				box: planted.box,
				identity: forged,
				device: planted.device,
				signature: planted.signature,
				groupKeys: planted.groupKeys,
			}),
		).toThrow(/^ezpriv: cannot decrypt$/);
		expect(() =>
			open({ linkKeys: { ...request, secret: d.newGroupKey() } }),
		).toThrow(/^ezpriv: cannot decrypt$/);
		expect(() => open({ identity: forged })).toThrow(
			/^ezpriv: device link doesn't match$/,
		);
		expect(() => open({ identity: mallory.identity })).toThrow(
			/^ezpriv: wrong user$/,
		);
	});

	test("a group key the server sealed, or a changed box, is refused", () => {
		const { request, sent, open } = link(ana);
		const [trip] = groupKeys as [GroupKey];
		const bySomeoneElse = {
			groupId: "trip",
			keyVersion: 3,
			sealed: d.sealGroupKey({
				...trip,
				publicKey: request.publicKey,
				signer: d.signingKeys(mallory.keys),
			}),
		};

		expect(() => open({ groupKeys: [bySomeoneElse] })).toThrow(
			/^ezpriv: bad signature$/,
		);
		expect(() => open({ box: flip(sent.box, -1) })).toThrow(
			/^ezpriv: cannot open$/,
		);
	});

	test("a removed device is refused: it isn't in the newest signed list", () => {
		const { sent } = link(ana);
		const phone = {
			...sent.device,
			deviceId: "phone-web",
			groups: "all" as const,
		};
		const signer = d.signingKeys(ana.keys);
		const v1 = {
			userId: "ana",
			sequence: 1,
			devices: [sent.device, phone],
		};
		const v2 = { userId: "ana", sequence: 2, devices: [phone] };
		const list1 = { ...v1, signature: d.signDeviceList({ ...v1, signer }) };
		const list2 = { ...v2, signature: d.signDeviceList({ ...v2, signer }) };

		d.verifyDeviceList({
			list: list1,
			identity: ana.identity,
			lastSequence: 0,
		});
		expect(d.checkDevice({ devices: list1.devices, deviceId: "laptop" })).toBe(
			sent.device,
		);
		d.verifyDeviceList({
			list: list2,
			identity: ana.identity,
			lastSequence: 1,
		});
		expect(() =>
			d.checkDevice({ devices: list2.devices, deviceId: "laptop" }),
		).toThrow(/^ezpriv: device removed$/);
		expect(() =>
			d.verifyDeviceList({
				list: { ...list2, devices: [phone, sent.device] },
				identity: ana.identity,
				lastSequence: 1,
			}),
		).toThrow(/^ezpriv: bad signature$/);
	});

	test("a lower list sequence is refused, so a server can't bring back an older list", () => {
		const signer = d.signingKeys(ana.keys);
		const v1 = { userId: "ana", sequence: 1, devices: [link(ana).sent.device] };
		const list1 = { ...v1, signature: d.signDeviceList({ ...v1, signer }) };

		expect(() =>
			d.verifyDeviceList({
				list: list1,
				identity: ana.identity,
				lastSequence: 2,
			}),
		).toThrow(/^ezpriv: old device list$/);
		d.verifyDeviceList({
			list: list1,
			identity: ana.identity,
			lastSequence: 1,
		});
		expect(() =>
			d.verifyDeviceList({
				list: { ...list1, sequence: 2 },
				identity: ana.identity,
				lastSequence: 1,
			}),
		).toThrow(/^ezpriv: bad signature$/);
	});

	test("a list signed by another user, naming another user or with a duplicate device is refused", () => {
		const device = link(ana).sent.device;
		const v1 = { userId: "ana", sequence: 1, devices: [device] };
		const byMallory = {
			...v1,
			signature: d.signDeviceList({
				...v1,
				signer: d.signingKeys(mallory.keys),
			}),
		};

		expect(() =>
			d.verifyDeviceList({
				list: byMallory,
				identity: ana.identity,
				lastSequence: 0,
			}),
		).toThrow(/^ezpriv: bad signature$/);
		expect(() =>
			d.verifyDeviceList({
				list: byMallory,
				identity: mallory.identity,
				lastSequence: 0,
			}),
		).toThrow(/^ezpriv: wrong user$/);
		expect(() =>
			d.signDeviceList({
				userId: "mallory",
				sequence: 1,
				devices: [device],
				signer: d.signingKeys(mallory.keys),
			}),
		).toThrow(/^ezpriv: wrong user$/);
		expect(() =>
			d.signDeviceList({
				...v1,
				devices: [device, device],
				signer: d.signingKeys(ana.keys),
			}),
		).toThrow(/^ezpriv: duplicate device$/);
		expect(() =>
			d.signDeviceList({
				...v1,
				sequence: -1,
				signer: d.signingKeys(ana.keys),
			}),
		).toThrow(/^ezpriv: sequence must be a non-negative integer$/);
	});

	test("an X25519 device key is refused by an X-Wing-only instance", () => {
		const classical = createCrypto(sodium, { kem: "X25519" }).newDeviceKeys();

		expect(() =>
			d.signDevice({
				device: {
					userId: "ana",
					deviceId: "old",
					devicePublicKey: classical.publicKey,
					groups: "all",
					createdAt: 0,
				},
				signer: d.signingKeys(ana.keys),
			}),
		).toThrow(/^ezpriv: suite not accepted$/);
	});

	test("sealForUser and openSealed work unchanged with a device key pair", () => {
		const { request } = link(ana);
		const value = text('{"title":"Pizza"}');
		const sender = d.signingKeys(mallory.keys);

		const plain = d.sealForUser({
			value,
			context: "notification",
			publicKey: request.publicKey,
		});
		const signedPush = d.sealForUser({
			value,
			context: "notification",
			publicKey: request.publicKey,
			signer: sender,
		});

		expect(
			d.openSealed({
				sealed: plain,
				context: "notification",
				keyPair: request,
			}),
		).toEqual(value);
		expect(
			d.openSealed({
				sealed: signedPush,
				context: "notification",
				keyPair: request,
				signerPublicKey: sender.publicKey,
			}),
		).toEqual(value);
		expect(() =>
			d.openSealed({
				sealed: plain,
				context: "notification",
				keyPair: ana.keys,
			}),
		).toThrow(/^ezpriv: cannot open$/);
	});
});
