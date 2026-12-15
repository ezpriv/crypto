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
	const linkKeysOf = (name: string) => ({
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
			keyVersion: r.keyVersion,
			table: r.table,
			rowId: r.rowId,
		});
		eq(hex(row), r.value, "row");
	});
	check(
		spec,
		"Ed25519: signing keys, identities, fingerprints, row list",
		() => {
			for (const v of vectors.identity) {
				const userKeys = keys[v.user]!;
				const signed = both.signIdentity({ userKeys, userId: v.userId });
				eq(hex(signed.signingPublicKey), v.signingPublicKey, "signing key");
				eq(hex(signed.signature), v.signature, "identity signature");
				eq(
					both.fingerprint({
						publicKey: userKeys.publicKey,
						signingPublicKey: signed.signingPublicKey,
					}),
					v.fingerprint,
					"fingerprint",
				);
			}
			const [r] = vectors.signRows;
			const rows = r.rows.map(
				(x: { table: string; rowId: string; encrypted: string }) => ({
					...x,
					encrypted: bytes(x.encrypted),
				}),
			);
			const signer = both.signingKeys(keys[r.signer]!);
			eq(
				hex(
					both.signRows({
						groupId: r.groupId,
						sequence: r.sequence,
						rows,
						signer,
					}),
				),
				r.signature,
				"row list signature",
			);
			refuses(
				() =>
					both.verifyRows({
						groupId: r.groupId,
						sequence: r.sequence,
						rows: rows.slice(1),
						signature: bytes(r.signature),
						signerPublicKey: signer.publicKey,
					}),
				"ezpriv: bad signature",
			);
		},
	);
	for (const kem of ["X25519", "X-Wing"]) {
		check(spec, `Sealed ${kem}: group key, user value, link`, () => {
			const g = of(vectors.sealGroupKey, kem);
			const s = of(vectors.sealForUser, kem);
			const l = of(vectors.sealForLink, kem);
			const groupKey = both.openGroupKey({
				sealed: bytes(g.sealed),
				groupId: g.groupId,
				keyVersion: g.keyVersion,
				keyPair: keys[g.recipient]!,
				signerPublicKey: both.signingKeys(keys[g.signer]!).publicKey,
			});
			eq(hex(groupKey), g.groupKey, "group key");
			for (const v of vectors.sealForUser.filter(
				(x: { kem: string }) => x.kem === kem,
			)) {
				const value = both.openSealed({
					sealed: bytes(v.sealed),
					context: v.context,
					keyPair: keys[v.recipient]!,
					...(v.signer && {
						signerPublicKey: both.signingKeys(keys[v.signer]!).publicKey,
					}),
				});
				eq(hex(value), v.value, v.signer ? "signed value" : "value");
			}
			eq(s.signer, undefined, "first value unsigned");
			const linked = both.openLink({
				sealed: bytes(l.sealed),
				channelId: l.channelId,
				userId: l.userId,
				linkKeys: linkKeysOf(l.recipient),
			});
			eq(hex(linked.privateKey), vectors.keys[l.user].privateKey, "linked key");
		});
	}
	const key = (name: string) => {
		const k = keys[name];
		if (!k) throw new Error(`no key ${name}`);
		return k;
	};
	const deviceOf = (d: Json) => ({
		...d,
		devicePublicKey: bytes(d.devicePublicKey),
	});
	check(spec, "Ed25519: device entries and the device list", () => {
		for (const v of vectors.signDevice) {
			const signer = both.signingKeys(key(v.signer));
			eq(
				hex(both.signDevice({ device: deviceOf(v.device), signer })),
				v.signature,
				"device entry signature",
			);
		}
		const [l] = vectors.signDeviceList;
		const signer = both.signingKeys(key(l.signer));
		const list = {
			userId: l.userId,
			sequence: l.sequence,
			devices: l.devices.map(deviceOf),
		};
		eq(
			hex(both.signDeviceList({ ...list, signer })),
			l.signature,
			"device list signature",
		);
		const identity = {
			userId: l.userId,
			publicKey: key(l.signer).publicKey,
			...both.signIdentity({ userKeys: key(l.signer), userId: l.userId }),
		};
		refuses(
			() =>
				both.verifyDeviceList({
					list: { ...list, signature: bytes(l.signature) },
					identity,
					lastSequence: l.sequence + 1,
				}),
			"ezpriv: old device list",
		);
	});
	for (const v of vectors.linkDevice) {
		check(spec, `Device link ${v.kem}: entry, box and group keys`, () => {
			const linkKeys = linkKeysOf(v.recipient);
			const input = {
				box: bytes(v.box),
				channelId: v.channelId,
				userId: v.userId,
				linkKeys,
				identity: {
					userId: v.identity.userId,
					publicKey: bytes(v.identity.publicKey),
					signingPublicKey: bytes(v.identity.signingPublicKey),
					signature: bytes(v.identity.signature),
				},
				device: deviceOf(v.device),
				signature: bytes(v.signature),
				groupKeys: v.groupKeys.map((g: Json) => ({
					groupId: g.groupId,
					keyVersion: g.keyVersion,
					sealed: bytes(g.sealed),
				})),
			};
			const opened = both.openDeviceLink(input);
			eq(
				hex(opened.groupKeys[0]?.groupKey ?? new Uint8Array()),
				v.groupKeys[0].groupKey,
				"group key",
			);
			refuses(
				() => both.openDeviceLink({ ...input, channelId: "another" }),
				"ezpriv: wrong context",
			);
			refuses(
				() =>
					both.openDeviceLink({
						...input,
						linkKeys: { ...linkKeys, secret: new Uint8Array(32) },
					}),
				"ezpriv: cannot decrypt",
			);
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
		"06 group rows: seal a signed group key to a member, encrypt a row",
		() => {
			const owner = xwingOnly.createUserKeys();
			const signer = xwingOnly.signingKeys(owner);
			const member = xwingOnly.createUserKeys();
			const groupKey = xwingOnly.newGroupKey();
			const sealed = xwingOnly.sealGroupKey({
				groupKey,
				groupId: "g1",
				keyVersion: 1,
				publicKey: member.publicKey,
				signer,
			});
			const opened = xwingOnly.openGroupKey({
				sealed,
				groupId: "g1",
				keyVersion: 1,
				keyPair: member,
				signerPublicKey: signer.publicKey,
			});
			refuses(
				() =>
					xwingOnly.openGroupKey({
						sealed,
						groupId: "g1",
						keyVersion: 1,
						keyPair: member,
						signerPublicKey: xwingOnly.signingKeys(member).publicKey,
					}),
				"ezpriv: bad signature",
			);
			const value = text('{"name":"Pizza"}');
			const row = { groupKey: opened, keyVersion: 1, table: "expense" };
			const encrypted = xwingOnly.encryptRow({ value, ...row, rowId: "r1" });
			eq(
				hex(xwingOnly.decryptRow({ encrypted, ...row, rowId: "r1" })),
				hex(value),
				"row",
			);
			refuses(
				() => xwingOnly.decryptRow({ encrypted, ...row, rowId: "r2" }),
				"ezpriv: cannot decrypt",
			);
			refuses(
				() =>
					xwingOnly.decryptRow({
						encrypted,
						...row,
						rowId: "r1",
						keyVersion: 2,
					}),
				"ezpriv: cannot decrypt",
			);
		},
	);
	check(uses, "rotate user keys: new wraps, group keys re-sealed", () => {
		const keyP = xwingOnly.newGroupKey();
		const groupKey = xwingOnly.newGroupKey();
		const r = xwingOnly.rotateUserKeys({
			userId: "u1",
			wrappingKeys: [{ kind: "password", wrappingKey: keyP }],
			groupKeys: [{ groupId: "g1", keyVersion: 2, groupKey }],
		});
		xwingOnly.verifyIdentity({ userId: "u1", ...r.identity });
		eq(
			hex(
				xwingOnly.unwrapKey({
					wrapped: r.wraps[0]!.wrapped,
					wrappingKey: keyP,
					userId: "u1",
					kind: "password",
				}),
			),
			hex(r.userKeys.privateKey),
			"wrap",
		);
		eq(
			hex(
				xwingOnly.openGroupKey({
					sealed: r.groupKeys[0]!.sealed,
					groupId: "g1",
					keyVersion: 2,
					keyPair: r.userKeys,
					signerPublicKey: r.identity.signingPublicKey,
				}),
			),
			hex(groupKey),
			"group key",
		);
	});
	check(
		uses,
		"10 push notification: seal, open, refuse another context or signer",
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
			const sender = xwingOnly.signingKeys(xwingOnly.createUserKeys());
			const signedPush = xwingOnly.sealForUser({
				value,
				context: "notification",
				publicKey: user.publicKey,
				signer: sender,
			});
			eq(
				hex(
					xwingOnly.openSealed({
						sealed: signedPush,
						context: "notification",
						keyPair: user,
						signerPublicKey: sender.publicKey,
					}),
				),
				hex(value),
				"signed value",
			);
			refuses(
				() =>
					xwingOnly.openSealed({
						sealed,
						context: "notification",
						keyPair: user,
						signerPublicKey: sender.publicKey,
					}),
				"ezpriv: not signed",
			);
		},
	);
	check(
		uses,
		"11 QR sign-in: a device key, the ticked groups, unlinking",
		() => {
			const user = xwingOnly.createUserKeys();
			const signer = xwingOnly.signingKeys(user);
			const identity = {
				userId: "u1",
				publicKey: user.publicKey,
				...xwingOnly.signIdentity({ userKeys: user, userId: "u1" }),
			};
			const request = xwingOnly.newLinkRequest();
			const groupKey = xwingOnly.newGroupKey();
			const sent = xwingOnly.linkDevice({
				userKeys: user,
				userId: "u1",
				deviceId: "d1",
				groups: ["g1"],
				createdAt: Date.now(),
				groupKeys: [{ groupId: "g1", keyVersion: 1, groupKey }],
				channelId: "c1",
				linkPublicKey: request.publicKey,
				linkSecret: request.secret,
			});
			const input = {
				...sent,
				channelId: "c1",
				userId: "u1",
				linkKeys: request,
				identity,
			};
			const opened = xwingOnly.openDeviceLink(input);
			eq(
				hex(opened.groupKeys[0]?.groupKey ?? new Uint8Array()),
				hex(groupKey),
				"group key",
			);
			refuses(
				() => xwingOnly.openDeviceLink({ ...input, userId: "u2" }),
				"ezpriv: wrong context",
			);
			const list = { userId: "u1", sequence: 2, devices: [] };
			xwingOnly.verifyDeviceList({
				list: {
					...list,
					signature: xwingOnly.signDeviceList({ ...list, signer }),
				},
				identity,
				lastSequence: 1,
			});
			refuses(
				() => xwingOnly.checkDevice({ devices: list.devices, deviceId: "d1" }),
				"ezpriv: device removed",
			);
			const push = xwingOnly.sealForUser({
				value: text("hi"),
				context: "notification",
				publicKey: request.publicKey,
			});
			eq(
				hex(
					xwingOnly.openSealed({
						sealed: push,
						context: "notification",
						keyPair: request,
					}),
				),
				hex(text("hi")),
				"push to the device",
			);
		},
	);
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
