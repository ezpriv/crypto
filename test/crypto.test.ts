import { readdirSync, readFileSync } from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import { beforeAll, describe, expect, test } from "vitest";
import {
	createCrypto,
	frame,
	type Kem,
	type KeyPair,
	type LinkRequest,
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
					table: row.table,
					rowId: row.rowId,
				}),
			),
		).toBe(row.value);
	});

	test("both suites appear in every Sealed vector list", () => {
		for (const list of [
			vectors.sealGroupKey,
			vectors.sealForUser,
			vectors.sealForLink,
		]) {
			expect(list.map((v: { kem: string }) => v.kem).sort()).toEqual([
				"X-Wing",
				"X25519",
			]);
		}
	});

	test.each(["X25519", "X-Wing"])("%s Sealed vectors open", (kem) => {
		const groupKey = vectors.sealGroupKey.find(
			(v: { kem: string }) => v.kem === kem,
		);
		const sealed = vectors.sealForUser.find(
			(v: { kem: string }) => v.kem === kem,
		);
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
					keyPair: keys[groupKey.recipient] as KeyPair,
				}),
			),
		).toBe(groupKey.groupKey);
		expect(
			hex(
				c.openSealed({
					sealed: bytes(sealed.sealed),
					context: sealed.context,
					keyPair: keys[sealed.recipient] as KeyPair,
				}),
			),
		).toBe(sealed.value);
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
		const header = text(frame(["2", "ezpriv/user", v.context]));

		expect(v.publicKey).toBe(xwing.vectors[0].pk);
		expect(hex(sealed.subarray(1, 1121))).toBe(xwing.vectors[0].ct);
		expect(hex(sealed.subarray(1121, 1145))).toBe(v.nonce);
		expect(sealed.length).toBe(1 + 1120 + 24 + header.length + 20 + 16);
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
				publicKey: cUser.publicKey,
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
		const header = text(frame([String(s.byte), "ezpriv/user", "notification"]));

		expect(sealed[0]).toBe(s.byte);
		expect(sealed.length).toBe(minLength + header.length + 5);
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
		const sealedKey = s.c.sealGroupKey({
			groupKey,
			groupId: "g1",
			publicKey: member.publicKey,
		});
		const linked = s.c.sealForLink({
			userKeys: user,
			channelId: "ch1",
			userId: "u1",
			linkPublicKey: link.publicKey,
			linkSecret: link.secret,
		});

		expect(
			s.c.openGroupKey({ sealed: sealedKey, groupId: "g1", keyPair: member }),
		).toEqual(groupKey);
		expect(() =>
			s.c.openGroupKey({ sealed: sealedKey, groupId: "g2", keyPair: member }),
		).toThrow("wrong context");
		expect(() =>
			s.c.openGroupKey({ sealed: sealedKey, groupId: "g1", keyPair: user }),
		).toThrow("cannot open");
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
			c2.sealGroupKey({ groupKey: c2.newGroupKey(), groupId: "g1", publicKey }),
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
	test("rows refuse another table, row, version or a changed byte", () => {
		const groupKey = c.newGroupKey();
		const encrypted = c.encryptRow({
			value: text("hi"),
			groupKey,
			table: "expense",
			rowId: "1",
		});
		const row = { groupKey, table: "expense", rowId: "1" };

		expect(c.decryptRow({ ...row, encrypted })).toEqual(text("hi"));
		expect(() =>
			c.decryptRow({ ...row, encrypted, table: "settlement" }),
		).toThrow("cannot decrypt");
		expect(() => c.decryptRow({ ...row, encrypted, rowId: "2" })).toThrow(
			"cannot decrypt",
		);
		for (const index of [1, 24, 25, -1]) {
			expect(() =>
				c.decryptRow({ ...row, encrypted: flip(encrypted, index) }),
			).toThrow("cannot decrypt");
		}
		for (const byte of [0, 2, 0xff]) {
			const changed = encrypted.slice();
			changed[0] = byte;
			expect(() => c.decryptRow({ ...row, encrypted: changed })).toThrow(
				"unsupported version",
			);
		}
		expect(() =>
			c.decryptRow({ ...row, encrypted: encrypted.slice(0, 40) }),
		).toThrow("too short");
		expect(() =>
			c.decryptRow({ ...row, encrypted: new Uint8Array(0) }),
		).toThrow("unsupported version");
		expect(() =>
			c.decryptRow({ ...row, encrypted, groupKey: groupKey.subarray(1) }),
		).toThrow("key must be 32 bytes");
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
