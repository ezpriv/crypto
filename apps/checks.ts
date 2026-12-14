// Every check the app runs on a phone. Pure: libsodium, ezpriv and the vector files are passed in,
// so test/apps.test.ts runs the same list in Node before it ever reaches a device.
import type {
	createCrypto as CreateCrypto,
	frame as Frame,
} from "../src/index.ts";

type Crypto = ReturnType<typeof CreateCrypto>;
type Keys = { publicKey: string; privateKey: string };
// biome-ignore lint/suspicious/noExplicitAny: vector files are plain JSON
type Json = any;

export interface Inputs {
	/** The runtime's libsodium: react-native-libsodium on a phone, libsodium-wrappers-sumo in Node. */
	sodium: Json;
	ezpriv: { createCrypto: typeof CreateCrypto; frame: typeof Frame };
	vectors: Json;
	xwing: Json;
	/** Files from vectors/cross/, sealed by other libsodium bindings. */
	cross: { name: string; data: Json }[];
	/** Names this binding in the cross file it produces, e.g. "react-native-libsodium (ios)". */
	library: string;
}

export interface Check {
	group: string;
	name: string;
	ok: boolean;
	detail?: string;
}

export const hex = (value: Uint8Array) =>
	Array.from(value, (b) => b.toString(16).padStart(2, "0")).join("");
export const bytes = (value: string) =>
	new Uint8Array((value.match(/../g) ?? []).map((h) => Number.parseInt(h, 16)));
const text = (value: string) => new TextEncoder().encode(value);

function eq(actual: unknown, expected: unknown, what: string) {
	if (actual !== expected)
		throw new Error(`${what}: got ${actual}, want ${expected}`);
}
function refuses(run: () => unknown, message: string) {
	try {
		run();
	} catch (error) {
		eq((error as Error).message, message, "error");
		return;
	}
	throw new Error(`expected "${message}"`);
}

export function runChecks(i: Inputs): { checks: Check[]; crossFile: Json } {
	const { sodium, vectors, xwing } = i;
	const both: Crypto = i.ezpriv.createCrypto(sodium, {
		accept: ["X-Wing", "X25519"],
	});
	const xwingOnly: Crypto = i.ezpriv.createCrypto(sodium);
	const pair = (k: Keys) => ({
		publicKey: bytes(k.publicKey),
		privateKey: bytes(k.privateKey),
	});
	const keys: Record<string, ReturnType<typeof pair>> = Object.fromEntries(
		Object.entries(vectors.keys as Record<string, Keys>).map(([n, k]) => [
			n,
			pair(k),
		]),
	);
	const linkKeys = (name: string) => ({
		...pair(vectors.keys[name]),
		secret: bytes(vectors.keys[name].secret),
	});
	const of = (list: Json[], kem: string) => list.find((v) => v.kem === kem);

	const checks: Check[] = [];
	const check = (group: string, name: string, run: () => void) => {
		try {
			run();
			checks.push({ group, name, ok: true });
		} catch (error) {
			checks.push({ group, name, ok: false, detail: (error as Error).message });
		}
	};

	// 1. The binding itself, against the X-Wing draft's own vectors.
	check(
		"X-Wing draft-11 vectors",
		"libsodium exposes crypto_kem_xwing_*",
		() => {
			for (const f of ["keypair", "seed_keypair", "enc", "dec"])
				eq(typeof sodium[`crypto_kem_xwing_${f}`], "function", f);
		},
	);
	xwing.vectors.forEach((v: Json, n: number) => {
		check(
			"X-Wing draft-11 vectors",
			`vector ${n + 1}: seed → public key, decapsulation`,
			() => {
				const kp = sodium.crypto_kem_xwing_seed_keypair(bytes(v.seed));
				eq(hex(kp.publicKey), v.pk, "public key");
				eq(
					hex(sodium.crypto_kem_xwing_dec(bytes(v.ct), bytes(v.seed))),
					v.ss,
					"shared secret",
				);
			},
		);
	});

	// 2. ezpriv's own vectors: every byte SPEC.md fixes.
	const spec = "SPEC.md vectors";
	check(spec, "frames", () => {
		for (const v of vectors.frame)
			eq(i.ezpriv.frame(v.fields), v.frame, "frame");
	});
	check(spec, "password → keyP, authKey (Argon2id)", () => {
		for (const v of vectors.passwordKeys) {
			const k = both.passwordKeys({
				password: v.password,
				salt: bytes(v.salt),
				params: v.params,
			});
			eq(hex(k.keyP), v.keyP, "keyP");
			eq(hex(k.authKey), v.authKey, "authKey");
		}
	});
	check(spec, "12 and 18 recovery words → key_R", () => {
		for (const v of vectors.keyFromWords)
			eq(hex(both.keyFromWords(v.words)), v.key, "key_R");
	});
	check(spec, "passkey PRF → key", () => {
		for (const v of vectors.keyFromPrf)
			eq(hex(both.keyFromPrf(bytes(v.prf))), v.key, "key");
	});
	check(spec, "Encrypted: key wrap and row open", () => {
		const [w] = vectors.wrapKey;
		const [r] = vectors.encryptRow;
		const unwrapped = both.unwrapKey({
			wrapped: bytes(w.wrapped),
			wrappingKey: bytes(w.wrappingKey),
			userId: w.userId,
			kind: w.kind,
		});
		eq(hex(unwrapped), w.key, "wrap");
		const row = both.decryptRow({
			encrypted: bytes(r.encrypted),
			groupKey: bytes(r.groupKey),
			table: r.table,
			rowId: r.rowId,
		});
		eq(hex(row), r.value, "row");
	});
	for (const kem of ["X25519", "X-Wing"]) {
		check(spec, `Sealed ${kem}: group key, user value, link`, () => {
			const g = of(vectors.sealGroupKey, kem);
			const s = of(vectors.sealForUser, kem);
			const l = of(vectors.sealForLink, kem);
			const groupKey = both.openGroupKey({
				sealed: bytes(g.sealed),
				groupId: g.groupId,
				keyPair: keys[g.recipient]!,
			});
			eq(hex(groupKey), g.groupKey, "group key");
			const value = both.openSealed({
				sealed: bytes(s.sealed),
				context: s.context,
				keyPair: keys[s.recipient]!,
			});
			eq(hex(value), s.value, "value");
			const linked = both.openLink({
				sealed: bytes(l.sealed),
				channelId: l.channelId,
				userId: l.userId,
				linkKeys: linkKeys(l.recipient),
			});
			eq(hex(linked.privateKey), vectors.keys[l.user].privateKey, "linked key");
		});
	}
	check(spec, "fixed X-Wing Sealed vector (every byte known)", () => {
		const [v] = vectors.sealForUserFixed;
		const value = both.openSealed({
			sealed: bytes(v.sealed),
			context: v.context,
			keyPair: {
				publicKey: bytes(v.publicKey),
				privateKey: bytes(v.privateKey),
			},
		});
		eq(hex(value), v.value, "value");
	});

	// 3. What other bindings sealed opens here.
	for (const { name, data } of i.cross) {
		for (const v of data.sealForUser) {
			check("Sealed by other libraries", `${data.library}, ${v.kem}`, () => {
				const open = (context: string) =>
					both.openSealed({
						sealed: bytes(v.sealed),
						context,
						keyPair: keys[v.recipient]!,
					});
				eq(hex(open(v.context)), v.value, `${name} value`);
				refuses(() => open("movement"), "ezpriv: wrong context");
			});
		}
	}

	// 4. The use cases, made and opened on this device.
	const uses = "Use cases on this device";
	check(
		uses,
		"01 account setup: X-Wing keys, password and 18-word wraps",
		() => {
			const user = xwingOnly.createUserKeys();
			eq(user.publicKey.length, 1216, "X-Wing public key");
			const salt = xwingOnly.newSalt();
			const { keyP } = xwingOnly.passwordKeys({
				password: "correct horse battery staple",
				salt,
				params: { opsLimit: 2, memLimit: 19 * 1024 * 1024 },
			});
			const words = xwingOnly.newRecoveryWords();
			eq(words.split(" ").length, 18, "recovery words");
			for (const [kind, wrappingKey] of [
				["password", keyP],
				["recovery", xwingOnly.keyFromWords(words)],
			] as const) {
				const wrapped = xwingOnly.wrapKey({
					key: user.privateKey,
					wrappingKey,
					userId: "u1",
					kind,
				});
				const back = xwingOnly.unwrapKey({
					wrapped,
					wrappingKey,
					userId: "u1",
					kind,
				});
				eq(hex(back), hex(user.privateKey), kind);
				refuses(
					() =>
						xwingOnly.unwrapKey({ wrapped, wrappingKey, userId: "u2", kind }),
					"ezpriv: cannot decrypt",
				);
			}
		},
	);
	check(
		uses,
		"06 group rows: seal the group key to a member, encrypt a row",
		() => {
			const member = xwingOnly.createUserKeys();
			const groupKey = xwingOnly.newGroupKey();
			const sealed = xwingOnly.sealGroupKey({
				groupKey,
				groupId: "g1",
				publicKey: member.publicKey,
			});
			const opened = xwingOnly.openGroupKey({
				sealed,
				groupId: "g1",
				keyPair: member,
			});
			const value = text('{"name":"Pizza"}');
			const encrypted = xwingOnly.encryptRow({
				value,
				groupKey: opened,
				table: "expense",
				rowId: "r1",
			});
			const row = xwingOnly.decryptRow({
				encrypted,
				groupKey,
				table: "expense",
				rowId: "r1",
			});
			eq(hex(row), hex(value), "row");
			refuses(
				() =>
					xwingOnly.decryptRow({
						encrypted,
						groupKey,
						table: "expense",
						rowId: "r2",
					}),
				"ezpriv: cannot decrypt",
			);
		},
	);
	check(
		uses,
		"10 push notification: seal, open, refuse another context",
		() => {
			const user = xwingOnly.createUserKeys();
			const value = text(
				'{"title":"Team space","body":"Ben updated Meeting notes"}',
			);
			const sealed = xwingOnly.sealForUser({
				value,
				context: "notification",
				publicKey: user.publicKey,
			});
			eq(sealed[0], 2, "suite byte");
			eq(
				hex(
					xwingOnly.openSealed({
						sealed,
						context: "notification",
						keyPair: user,
					}),
				),
				hex(value),
				"value",
			);
			refuses(
				() =>
					xwingOnly.openSealed({ sealed, context: "movement", keyPair: user }),
				"ezpriv: wrong context",
			);
		},
	);
	check(uses, "11 QR sign-in: link a browser to this phone's keys", () => {
		const user = xwingOnly.createUserKeys();
		const request = xwingOnly.newLinkRequest();
		const sealed = xwingOnly.sealForLink({
			userKeys: user,
			channelId: "c1",
			userId: "u1",
			linkPublicKey: request.publicKey,
			linkSecret: request.secret,
		});
		const linked = xwingOnly.openLink({
			sealed,
			channelId: "c1",
			userId: "u1",
			linkKeys: request,
		});
		eq(hex(linked.publicKey), hex(user.publicKey), "linked keys");
	});
	check(uses, "downgrade: an X-Wing-only app refuses X25519", () => {
		const s = of(vectors.sealForUser, "X25519");
		refuses(
			() =>
				xwingOnly.openSealed({
					sealed: bytes(s.sealed),
					context: s.context,
					keyPair: keys.user!,
				}),
			"ezpriv: suite not accepted",
		);
		refuses(
			() =>
				xwingOnly.sealForUser({
					value: text("x"),
					context: "notification",
					publicKey: keys.user!.publicKey,
				}),
			"ezpriv: suite not accepted",
		);
	});

	// 5. What this binding seals, for the other libraries to open (vectors/cross/).
	const value = text('{"title":"Pizza","body":"$12.990"}');
	const crossFile = {
		library: i.library,
		sealForUser: ["user", "userXWing"].map((recipient) => ({
			kem: keys[recipient]!.publicKey.length === 32 ? "X25519" : "X-Wing",
			recipient,
			context: "notification",
			value: hex(value),
			sealed: hex(
				both.sealForUser({
					value,
					context: "notification",
					publicKey: keys[recipient]!.publicKey,
				}),
			),
		})),
	};
	return { checks, crossFile };
}
