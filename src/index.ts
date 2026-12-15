import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import type { Sodium } from "./sodium.js";

export type { Sodium } from "./sodium.js";

/** The format version in SPEC.md. */
export const FORMAT = 3;
/** The version of device entries and device lists (`ezpriv/device`, `ezpriv/devices`) in SPEC.md. */
export const DEVICE_FORMAT = 1;
export const DEFAULT_PASSWORD_PARAMS: PasswordParams = {
	opsLimit: 3,
	memLimit: 64 * 1024 * 1024,
};

/** First byte of an Encrypted ciphertext: 1 without a key commitment (wraps, links, old rows), 2 with one (rows). */
const PLAIN = 1;
const COMMITTED = 2;
const KEY_BYTES = 32;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;
const SALT_BYTES = 16;
const SEAL_BYTES = 48;
const SIGNATURE_BYTES = 64;
const XWING_PUBLIC_KEY_BYTES = 1216;
const XWING_CIPHERTEXT_BYTES = 1120;
const MIN_PADDED = 32;
const ARGON2ID13 = 2; // libsodium's crypto_pwhash_ALG_ARGON2ID13
const MIN_OPS_LIMIT = 2; // OWASP's minimum for Argon2id: t=2, m=19 MiB
const MIN_MEM_LIMIT = 19 * 1024 * 1024;
// Caps what a server can make a client spend: 4x the default memory, so a phone's WASM heap
// survives it. Must stay below 2^31 bytes: react-native-libsodium casts memLimit to a C int.
const MAX_OPS_LIMIT = 16;
const MAX_MEM_LIMIT = 256 * 1024 * 1024;
const PASSWORD_CONTEXT = "ezprivpw";
const PASSKEY_CONTEXT = "ezprivpk";
const SIGNING_CONTEXT = "ezprivsg";
/** `key_R`'s BLAKE2b key, by entropy length: 12 words (16 bytes) or 18 (24). */
const RECOVERY_LABELS: Record<number, string> = {
	16: "ezpriv recovery v1",
	24: "ezpriv recovery v2",
};

export interface KeyPair {
	publicKey: Uint8Array;
	privateKey: Uint8Array;
}

/**
 * What a new browser shows as a QR code: `publicKey` and `secret`. The key pair is the device's
 * own, kept for as long as it stays linked; the private key never leaves it.
 */
export interface LinkRequest extends KeyPair {
	secret: Uint8Array;
}

/** A user's published key and its signature, as `signIdentity` makes them. */
export interface Identity {
	userId: string;
	publicKey: Uint8Array;
	signingPublicKey: Uint8Array;
	signature: Uint8Array;
}

/**
 * One device in a user's device list: its own key pair's public key and the groups the user
 * let it open (`"all"`: every group, present and future). `createdAt` is milliseconds since 1970.
 */
export interface DeviceEntry {
	userId: string;
	deviceId: string;
	devicePublicKey: Uint8Array;
	groups: string[] | "all";
	createdAt: number;
}

/** A user's whole device list, signed by the user. `sequence` rises on every change. */
export interface DeviceList {
	userId: string;
	sequence: number;
	devices: DeviceEntry[];
	signature: Uint8Array;
}

/** A group key for one group and key version, sealed or opened. */
export interface SealedGroupKey {
	groupId: string;
	keyVersion: number;
	sealed: Uint8Array;
}
export interface GroupKey {
	groupId: string;
	keyVersion: number;
	groupKey: Uint8Array;
}

/** How a Sealed ciphertext reaches its recipient's key. See SPEC.md, "Suites". */
export type Kem = "X-Wing" | "X25519";

export interface Settings {
	/** The kind of key pair `createUserKeys`, `newDeviceKeys` and `newLinkRequest` make. Default `"X-Wing"`. */
	kem?: Kem;
	/** The suites this instance seals to and opens. Default `[kem]`. */
	accept?: Kem[];
}

/** One row, as `signRows` and `verifyRows` take it. */
export interface RowEntry {
	table: string;
	rowId: string;
	encrypted: Uint8Array;
}

/** The suite byte that starts a Sealed ciphertext, and its public key length. */
const SUITES: Record<Kem, { byte: number; publicKey: number }> = {
	X25519: { byte: 1, publicKey: KEY_BYTES },
	"X-Wing": { byte: 2, publicKey: XWING_PUBLIC_KEY_BYTES },
};
const KEMS = Object.keys(SUITES) as Kem[];

export interface PasswordParams {
	opsLimit: number;
	/** Bytes. */
	memLimit: number;
}

const encoder = new TextEncoder();
const utf8 = (text: string) => encoder.encode(text);

/** Netstrings (`<UTF-8 byte length>:<field>,`), so two different field lists never encode the same. */
export function frame(fields: string[]): string {
	return fields.map((field) => `${utf8(field).length}:${field},`).join("");
}

/**
 * The padded length of `n` bytes (the value plus its `0x80` marker): Padmé, at least 32.
 * A length then leaks O(log log n) bits, for at most 12% more bytes. See SPEC.md, "Padding".
 */
export function paddedLength(n: number): number {
	if (n <= MIN_PADDED) return MIN_PADDED;
	const e = Math.floor(Math.log2(n));
	const step = 2 ** (e - Math.floor(Math.log2(e)) - 1);
	return Math.ceil(n / step) * step;
}

function pad(value: Uint8Array): Uint8Array {
	const out = new Uint8Array(paddedLength(value.length + 1));
	out.set(value);
	out[value.length] = 0x80;
	return out;
}

function unpad(padded: Uint8Array): Uint8Array {
	let end = padded.length - 1;
	while (end >= 0 && padded[end] === 0) end--;
	if (end < 0 || padded[end] !== 0x80) throw new Error("ezpriv: bad padding");
	return padded.slice(0, end);
}

function concat(...parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		out.set(part, offset);
		offset += part.length;
	}
	return out;
}

/** Compares without stopping at the first difference. */
function equal(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
	return diff === 0;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
	for (let i = 0; i < Math.min(a.length, b.length); i++) {
		const d = (a[i] ?? 0) - (b[i] ?? 0);
		if (d !== 0) return d;
	}
	return a.length - b.length;
}

function assertLength(name: string, bytes: Uint8Array, length: number) {
	if (bytes.length !== length) {
		throw new Error(`ezpriv: ${name} must be ${length} bytes`);
	}
}

function assertCounter(name: string, value: number) {
	if (!Number.isSafeInteger(value) || value < 0) {
		throw new Error(`ezpriv: ${name} must be a non-negative integer`);
	}
}

/** Checks the length after the first byte, then strips that byte. */
function body(ciphertext: Uint8Array, minLength: number): Uint8Array {
	if (ciphertext.length < 1 + minLength) {
		throw new Error("ezpriv: ciphertext too short");
	}
	return ciphertext.subarray(1);
}

/** A public key's suite, from its length. */
function kemOf(publicKey: Uint8Array): Kem {
	const kem = KEMS.find((k) => SUITES[k].publicKey === publicKey.length);
	if (!kem) throw new Error("ezpriv: publicKey must be 32 or 1216 bytes");
	return kem;
}

export function createCrypto(sodium: Sodium, settings: Settings = {}) {
	const kem = settings.kem ?? "X-Wing";
	const accept = [...(settings.accept ?? [kem])];
	if (!KEMS.includes(kem) || accept.some((k) => !KEMS.includes(k))) {
		throw new Error("ezpriv: unknown kem");
	}
	if (!accept.includes(kem)) throw new Error("ezpriv: accept must include kem");
	const accepted = (k: Kem) => {
		if (!accept.includes(k)) throw new Error("ezpriv: suite not accepted");
	};

	const kdf = (id: number, context: string, key: Uint8Array) =>
		sodium.crypto_kdf_derive_from_key(KEY_BYTES, id, context, key);
	const hash = (message: Uint8Array, label: string) =>
		sodium.crypto_generichash(KEY_BYTES, message, utf8(label));

	/** What a signature covers: the label and fields, then `bytes`. See SPEC.md, "Signatures". */
	const signed = (label: string, fields: string[], bytes: Uint8Array) =>
		concat(utf8(frame(["ezpriv/sig", label, ...fields])), bytes);

	function sign(signer: KeyPair, message: Uint8Array) {
		assertLength("signer privateKey", signer.privateKey, 2 * KEY_BYTES);
		return sodium.crypto_sign_detached(message, signer.privateKey);
	}

	function verify(
		signature: Uint8Array,
		message: Uint8Array,
		publicKey: Uint8Array,
	) {
		assertLength("signerPublicKey", publicKey, KEY_BYTES);
		let ok = false;
		try {
			ok =
				signature.length === SIGNATURE_BYTES &&
				sodium.crypto_sign_verify_detached(signature, message, publicKey);
		} catch {
			// libsodium.js throws on some invalid keys, the native bindings return false.
		}
		if (!ok) throw new Error("ezpriv: bad signature");
	}

	function encrypt(value: Uint8Array, key: Uint8Array, fields: string[]) {
		assertLength("key", key, KEY_BYTES);
		const nonce = sodium.randombytes_buf(NONCE_BYTES);
		const ad = frame([String(PLAIN), ...fields]);
		const sealed = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
			value,
			ad,
			null,
			nonce,
			key,
		);
		return concat(Uint8Array.of(PLAIN), nonce, sealed);
	}

	function decrypt(ciphertext: Uint8Array, key: Uint8Array, fields: string[]) {
		assertLength("key", key, KEY_BYTES);
		if (ciphertext[0] !== PLAIN) throw new Error("ezpriv: unsupported version");
		const rest = body(ciphertext, NONCE_BYTES + TAG_BYTES);
		const ad = frame([String(PLAIN), ...fields]);
		try {
			return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
				null,
				rest.subarray(NONCE_BYTES),
				ad,
				rest.subarray(0, NONCE_BYTES),
				key,
			);
		} catch {
			throw new Error("ezpriv: cannot decrypt");
		}
	}

	/** `BLAKE2b(key = key, nonce ‖ ad)`: only one key opens the ciphertext. See SPEC.md, "Key commitment". */
	const commitment = (key: Uint8Array, nonce: Uint8Array, ad: string) =>
		sodium.crypto_generichash(KEY_BYTES, concat(nonce, utf8(ad)), key);

	function encryptCommitted(
		value: Uint8Array,
		key: Uint8Array,
		fields: string[],
	) {
		assertLength("key", key, KEY_BYTES);
		const nonce = sodium.randombytes_buf(NONCE_BYTES);
		const ad = frame([String(COMMITTED), ...fields]);
		return concat(
			Uint8Array.of(COMMITTED),
			nonce,
			commitment(key, nonce, ad),
			sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
				pad(value),
				ad,
				null,
				nonce,
				key,
			),
		);
	}

	function decryptCommitted(
		ciphertext: Uint8Array,
		key: Uint8Array,
		fields: string[],
	) {
		assertLength("key", key, KEY_BYTES);
		if (ciphertext[0] !== COMMITTED)
			throw new Error("ezpriv: unsupported version");
		const rest = body(
			ciphertext,
			NONCE_BYTES + KEY_BYTES + MIN_PADDED + TAG_BYTES,
		);
		const nonce = rest.subarray(0, NONCE_BYTES);
		const ad = frame([String(COMMITTED), ...fields]);
		if (
			!equal(
				rest.subarray(NONCE_BYTES, NONCE_BYTES + KEY_BYTES),
				commitment(key, nonce, ad),
			)
		) {
			throw new Error("ezpriv: cannot decrypt");
		}
		let padded: Uint8Array;
		try {
			padded = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
				null,
				rest.subarray(NONCE_BYTES + KEY_BYTES),
				ad,
				nonce,
				key,
			);
		} catch {
			throw new Error("ezpriv: cannot decrypt");
		}
		return unpad(padded);
	}

	function seal(value: Uint8Array, publicKey: Uint8Array, fields: string[]) {
		const suite = kemOf(publicKey);
		accepted(suite);
		const { byte } = SUITES[suite];
		const plaintext = concat(utf8(frame([String(byte), ...fields])), value);
		try {
			if (suite === "X25519") {
				return concat(
					Uint8Array.of(byte),
					sodium.crypto_box_seal(plaintext, publicKey),
				);
			}
			const { ciphertext, sharedSecret } =
				sodium.crypto_kem_xwing_enc(publicKey);
			const nonce = sodium.randombytes_buf(NONCE_BYTES);
			return concat(
				Uint8Array.of(byte),
				ciphertext,
				nonce,
				sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
					plaintext,
					"",
					null,
					nonce,
					sharedSecret,
				),
			);
		} catch {
			// libsodium refuses small-order X25519 keys (32 zero bytes, for one) and X-Wing keys whose
			// X25519 half is one or whose ML-KEM half is out of range, each with its own message.
			throw new Error("ezpriv: invalid public key");
		}
	}

	/** Decrypts a Sealed ciphertext; the caller checks the header with `strip`. */
	function unseal(sealed: Uint8Array, keyPair: KeyPair) {
		const suite = KEMS.find((k) => SUITES[k].byte === sealed[0]);
		if (!suite) throw new Error("ezpriv: unsupported version");
		accepted(suite);
		assertLength("privateKey", keyPair.privateKey, KEY_BYTES);
		const byte = String(SUITES[suite].byte);
		if (suite === "X25519") {
			const box = body(sealed, SEAL_BYTES);
			try {
				return {
					byte,
					opened: sodium.crypto_box_seal_open(
						box,
						keyPair.publicKey,
						keyPair.privateKey,
					),
				};
			} catch {
				throw new Error("ezpriv: cannot open");
			}
		}
		const rest = body(sealed, XWING_CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES);
		const nonceEnd = XWING_CIPHERTEXT_BYTES + NONCE_BYTES;
		try {
			return {
				byte,
				opened: sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
					null,
					rest.subarray(nonceEnd),
					"",
					rest.subarray(XWING_CIPHERTEXT_BYTES, nonceEnd),
					sodium.crypto_kem_xwing_dec(
						rest.subarray(0, XWING_CIPHERTEXT_BYTES),
						keyPair.privateKey,
					),
				),
			};
		} catch {
			throw new Error("ezpriv: cannot open");
		}
	}

	/** The payload after `header`, or undefined when the plaintext starts with another one. */
	function strip(
		{ byte, opened }: { byte: string; opened: Uint8Array },
		fields: string[],
	) {
		const header = utf8(frame([byte, ...fields]));
		if (
			opened.length < header.length ||
			header.some((b, i) => opened[i] !== b)
		) {
			return undefined;
		}
		return opened.slice(header.length);
	}

	function open(sealed: Uint8Array, keyPair: KeyPair, fields: string[]) {
		const payload = strip(unseal(sealed, keyPair), fields);
		if (!payload) throw new Error("ezpriv: wrong context");
		return payload;
	}

	/** Splits `signature (64) ‖ rest` and checks the signature over `message(rest)`. */
	function checkSigned(
		payload: Uint8Array,
		signerPublicKey: Uint8Array,
		message: (rest: Uint8Array) => Uint8Array,
	) {
		if (payload.length < SIGNATURE_BYTES)
			throw new Error("ezpriv: ciphertext too short");
		const rest = payload.slice(SIGNATURE_BYTES);
		verify(
			payload.subarray(0, SIGNATURE_BYTES),
			message(rest),
			signerPublicKey,
		);
		return rest;
	}

	function newKeyPair(): KeyPair {
		const { publicKey, privateKey } =
			kem === "X25519"
				? sodium.crypto_box_keypair()
				: sodium.crypto_kem_xwing_keypair();
		return { publicKey, privateKey };
	}

	/** The Ed25519 key pair behind a user's key pair. */
	function signingKeys(userKeys: KeyPair): KeyPair {
		assertLength("privateKey", userKeys.privateKey, KEY_BYTES);
		const { publicKey, privateKey } = sodium.crypto_sign_seed_keypair(
			kdf(1, SIGNING_CONTEXT, userKeys.privateKey),
		);
		return { publicKey, privateKey };
	}

	const identityMessage = (userId: string, publicKey: Uint8Array) =>
		signed("ezpriv/identity", [userId], publicKey);

	function signIdentity({
		userKeys,
		userId,
	}: {
		userKeys: KeyPair;
		userId: string;
	}): { signingPublicKey: Uint8Array; signature: Uint8Array } {
		kemOf(userKeys.publicKey);
		const signer = signingKeys(userKeys);
		return {
			signingPublicKey: signer.publicKey,
			signature: sign(signer, identityMessage(userId, userKeys.publicKey)),
		};
	}

	function sealGroupKey({
		groupKey,
		groupId,
		keyVersion,
		publicKey,
		signer,
	}: {
		groupKey: Uint8Array;
		groupId: string;
		keyVersion: number;
		publicKey: Uint8Array;
		signer: KeyPair;
	}): Uint8Array {
		assertLength("groupKey", groupKey, KEY_BYTES);
		assertCounter("keyVersion", keyVersion);
		const fields = ["ezpriv/signed-group-key", groupId, String(keyVersion)];
		const signature = sign(
			signer,
			signed(fields[0] ?? "", fields.slice(1), concat(publicKey, groupKey)),
		);
		return seal(concat(signature, groupKey), publicKey, fields);
	}

	function openGroupKey({
		sealed,
		groupId,
		keyVersion,
		keyPair,
		signerPublicKey,
	}: {
		sealed: Uint8Array;
		groupId: string;
		keyVersion: number;
		keyPair: KeyPair;
		signerPublicKey: Uint8Array;
	}): Uint8Array {
		assertCounter("keyVersion", keyVersion);
		const fields = ["ezpriv/signed-group-key", groupId, String(keyVersion)];
		const groupKey = checkSigned(
			open(sealed, keyPair, fields),
			signerPublicKey,
			(key) =>
				signed(
					fields[0] ?? "",
					fields.slice(1),
					concat(keyPair.publicKey, key),
				),
		);
		assertLength("groupKey", groupKey, KEY_BYTES);
		return groupKey;
	}

	function rowFields(table: string, rowId: string, keyVersion: number) {
		assertCounter("keyVersion", keyVersion);
		return ["ezpriv/row", table, rowId, String(keyVersion)];
	}

	/** BLAKE2b over the rows sorted by table and id: what `signRows` signs. */
	function rowsDigest(rows: RowEntry[]) {
		const entries = rows
			.map((r) => ({
				id: utf8(frame([r.table, r.rowId])),
				hash: hash(r.encrypted, "ezpriv/row-hash"),
			}))
			.sort((a, b) => compareBytes(a.id, b.id));
		for (let i = 1; i < entries.length; i++) {
			if (
				equal(
					entries[i - 1]?.id ?? new Uint8Array(),
					entries[i]?.id ?? new Uint8Array(),
				)
			) {
				throw new Error("ezpriv: duplicate row");
			}
		}
		return hash(
			concat(...entries.flatMap((e) => [e.id, e.hash])),
			"ezpriv/rows",
		);
	}

	const rowsMessage = (groupId: string, sequence: number, rows: RowEntry[]) => {
		assertCounter("sequence", sequence);
		return signed("ezpriv/rows", [groupId, String(sequence)], rowsDigest(rows));
	};

	function verifyIdentity({
		userId,
		publicKey,
		signingPublicKey,
		signature,
	}: Identity): void {
		kemOf(publicKey);
		verify(signature, identityMessage(userId, publicKey), signingPublicKey);
	}

	/** Sorted by UTF-8 bytes, duplicates refused: the order a list is signed in. */
	function sortedIds<T>(
		items: T[],
		id: (item: T) => string,
		duplicate: string,
	) {
		const sorted = items
			.map((item) => ({ item, id: utf8(id(item)) }))
			.sort((a, b) => compareBytes(a.id, b.id));
		for (let i = 1; i < sorted.length; i++) {
			if (equal(sorted[i - 1]?.id ?? utf8(""), sorted[i]?.id ?? utf8(""))) {
				throw new Error(duplicate);
			}
		}
		return sorted.map(({ item }) => item);
	}

	/** What `signDevice` signs. See SPEC.md, "Devices". */
	function deviceMessage(device: DeviceEntry) {
		accepted(kemOf(device.devicePublicKey));
		assertCounter("createdAt", device.createdAt);
		const groups =
			device.groups === "all"
				? ["all", ""]
				: [
						"list",
						frame(
							sortedIds(device.groups, (g) => g, "ezpriv: duplicate group"),
						),
					];
		return signed(
			"ezpriv/device",
			[
				String(DEVICE_FORMAT),
				device.userId,
				device.deviceId,
				String(device.createdAt),
				...groups,
			],
			device.devicePublicKey,
		);
	}

	const deviceHash = (device: DeviceEntry) =>
		hash(deviceMessage(device), "ezpriv/device-hash");

	function deviceListMessage(
		userId: string,
		sequence: number,
		devices: DeviceEntry[],
	) {
		assertCounter("sequence", sequence);
		const sorted = sortedIds(
			devices,
			(d) => d.deviceId,
			"ezpriv: duplicate device",
		);
		for (const device of sorted) {
			if (device.userId !== userId) throw new Error("ezpriv: wrong user");
		}
		const digest = hash(
			concat(
				...sorted.flatMap((d) => [utf8(frame([d.deviceId])), deviceHash(d)]),
			),
			"ezpriv/devices",
		);
		return signed(
			"ezpriv/devices",
			[String(DEVICE_FORMAT), userId, String(sequence)],
			digest,
		);
	}

	function signDevice({
		device,
		signer,
	}: {
		device: DeviceEntry;
		signer: KeyPair;
	}): Uint8Array {
		return sign(signer, deviceMessage(device));
	}

	function verifyDevice({
		device,
		signature,
		identity,
	}: {
		device: DeviceEntry;
		signature: Uint8Array;
		identity: Identity;
	}): void {
		verifyIdentity(identity);
		if (device.userId !== identity.userId)
			throw new Error("ezpriv: wrong user");
		verify(signature, deviceMessage(device), identity.signingPublicKey);
	}

	function assertDeviceGroup(device: DeviceEntry, groupId: string) {
		if (device.groups !== "all" && !device.groups.includes(groupId)) {
			throw new Error("ezpriv: group not in device entry");
		}
	}

	const deviceLinkFields = (channelId: string, userId: string) => [
		"ezpriv/device-link",
		channelId,
		userId,
	];

	return {
		/** What this instance makes, seals to and opens. */
		settings: Object.freeze({ kem, accept: Object.freeze(accept) }),

		/** A user's key pair, of kind `settings.kem`. The private key (32 bytes) is `key_A`. */
		createUserKeys: newKeyPair,

		/** The user's Ed25519 key pair, derived from `key_A`, so it needs no storage of its own. */
		signingKeys,

		/**
		 * Signs the user's public key with their signing key. Publish `publicKey`,
		 * `signingPublicKey` and `signature` together; others check them with `verifyIdentity`.
		 */
		signIdentity,

		/** Throws unless `signature` is the signing key's over this user's id and public key. */
		verifyIdentity,

		/**
		 * 30 digits in six groups that two people compare in person or on a call. They change when
		 * either key changes, so a server that swaps a key is caught.
		 */
		fingerprint({
			publicKey,
			signingPublicKey,
		}: {
			publicKey: Uint8Array;
			signingPublicKey: Uint8Array;
		}): string {
			kemOf(publicKey);
			assertLength("signingPublicKey", signingPublicKey, KEY_BYTES);
			const digest = hash(
				concat(signingPublicKey, publicKey),
				"ezpriv/fingerprint",
			);
			const groups: string[] = [];
			for (let i = 0; i < 6; i++) {
				const n = [...digest.subarray(5 * i, 5 * i + 5)].reduce(
					(acc, byte) => acc * 256 + byte,
					0,
				);
				groups.push(String(n % 100000).padStart(5, "0"));
			}
			return groups.join(" ");
		},

		/** A random 32-byte key for one group's rows. */
		newGroupKey: () => sodium.crypto_aead_xchacha20poly1305_ietf_keygen(),

		/** A random 16-byte salt for `passwordKeys`, stored next to the wrap. */
		newSalt: () => sodium.randombytes_buf(SALT_BYTES),

		/**
		 * Argon2id over the NFC-normalized password, then two subkeys:
		 * `keyP` wraps `key_A`, `authKey` is sent at sign-in instead of the password.
		 * The server can test guesses against `authKey`, so only a strong password keeps `key_A`
		 * safe from it: check passwords before calling this (README, "Passwords").
		 */
		passwordKeys({
			password,
			salt,
			params = DEFAULT_PASSWORD_PARAMS,
		}: {
			password: string;
			salt: Uint8Array;
			params?: PasswordParams;
		}): { keyP: Uint8Array; authKey: Uint8Array } {
			assertLength("salt", salt, SALT_BYTES);
			const { opsLimit, memLimit } = params;
			// react-native-libsodium casts these to a C int unchecked, so this is the only check on native.
			if (!Number.isSafeInteger(opsLimit) || !Number.isSafeInteger(memLimit)) {
				throw new Error("ezpriv: password params must be integers");
			}
			if (opsLimit < MIN_OPS_LIMIT || memLimit < MIN_MEM_LIMIT) {
				throw new Error("ezpriv: password params below the minimum");
			}
			if (opsLimit > MAX_OPS_LIMIT || memLimit > MAX_MEM_LIMIT) {
				throw new Error("ezpriv: password params above the maximum");
			}
			let master: Uint8Array;
			try {
				master = sodium.crypto_pwhash(
					KEY_BYTES,
					utf8(password.normalize("NFC")),
					salt,
					opsLimit,
					memLimit,
					ARGON2ID13,
				);
			} catch {
				// Argon2id fails when it can't allocate memLimit, with a message that differs by runtime.
				throw new Error("ezpriv: cannot hash password");
			}
			return {
				keyP: kdf(1, PASSWORD_CONTEXT, master),
				authKey: kdf(2, PASSWORD_CONTEXT, master),
			};
		},

		/** 18 English BIP-39 words carrying 192 random bits. */
		newRecoveryWords: () =>
			entropyToMnemonic(sodium.randombytes_buf(24), wordlist),

		/**
		 * `key_R` from 18 words, or from the 12 that earlier versions made.
		 * Throws on an unknown word, a bad checksum or another count.
		 */
		keyFromWords(words: string): Uint8Array {
			let entropy: Uint8Array;
			try {
				entropy = mnemonicToEntropy(
					words.trim().toLowerCase().split(/\s+/).join(" "),
					wordlist,
				);
			} catch {
				// @scure/bip39's messages can quote a mistyped word, which is part of a secret.
				throw new Error("ezpriv: invalid recovery words");
			}
			const label = RECOVERY_LABELS[entropy.length];
			if (!label) throw new Error("ezpriv: invalid recovery words");
			return sodium.crypto_generichash(KEY_BYTES, entropy, utf8(label));
		},

		/** `key_F` from a passkey's 32-byte PRF output. */
		keyFromPrf(prf: Uint8Array): Uint8Array {
			assertLength("prf", prf, KEY_BYTES);
			return kdf(1, PASSKEY_CONTEXT, prf);
		},

		/** Encrypts a key (usually `key_A`) under one way to unlock it. `kind` names that way. */
		wrapKey: ({
			key,
			wrappingKey,
			userId,
			kind,
		}: {
			key: Uint8Array;
			wrappingKey: Uint8Array;
			userId: string;
			kind: string;
		}) => encrypt(key, wrappingKey, ["ezpriv/wrap", userId, kind]),

		unwrapKey: ({
			wrapped,
			wrappingKey,
			userId,
			kind,
		}: {
			wrapped: Uint8Array;
			wrappingKey: Uint8Array;
			userId: string;
			kind: string;
		}) => decrypt(wrapped, wrappingKey, ["ezpriv/wrap", userId, kind]),

		/**
		 * Encrypts one row's content, padded, bound to its table, id and the group key's version,
		 * and committed to the key, so it opens under that key and no other.
		 */
		encryptRow: ({
			value,
			groupKey,
			keyVersion,
			table,
			rowId,
		}: {
			value: Uint8Array;
			groupKey: Uint8Array;
			keyVersion: number;
			table: string;
			rowId: string;
		}) =>
			encryptCommitted(value, groupKey, rowFields(table, rowId, keyVersion)),

		decryptRow: ({
			encrypted,
			groupKey,
			keyVersion,
			table,
			rowId,
		}: {
			encrypted: Uint8Array;
			groupKey: Uint8Array;
			keyVersion: number;
			table: string;
			rowId: string;
		}) =>
			decryptCommitted(
				encrypted,
				groupKey,
				rowFields(table, rowId, keyVersion),
			),

		/** Opens a row written before format 3 (no key version, padding or commitment). Re-encrypt it with `encryptRow`. */
		decryptOldRow: ({
			encrypted,
			groupKey,
			table,
			rowId,
		}: {
			encrypted: Uint8Array;
			groupKey: Uint8Array;
			table: string;
			rowId: string;
		}) => decrypt(encrypted, groupKey, ["ezpriv/row", table, rowId]),

		/**
		 * Signs the group's whole list of rows, so a member can tell when the server hides or
		 * swaps one. Raise `sequence` on every change; readers refuse a lower one than they've seen.
		 */
		signRows: ({
			groupId,
			sequence,
			rows,
			signer,
		}: {
			groupId: string;
			sequence: number;
			rows: RowEntry[];
			signer: KeyPair;
		}) => sign(signer, rowsMessage(groupId, sequence, rows)),

		/** Throws unless `signature` is `signerPublicKey`'s over exactly these rows. */
		verifyRows({
			groupId,
			sequence,
			rows,
			signature,
			signerPublicKey,
		}: {
			groupId: string;
			sequence: number;
			rows: RowEntry[];
			signature: Uint8Array;
			signerPublicKey: Uint8Array;
		}): void {
			verify(signature, rowsMessage(groupId, sequence, rows), signerPublicKey);
		},

		/** Seals a group key to one member's public key, signed by the member who seals it. */
		sealGroupKey,

		/** Opens a group key and throws unless `signerPublicKey`, a member the app trusts, sealed it. */
		openGroupKey,

		/** Opens a group key sealed before format 3, unsigned. Seal it again with `sealGroupKey`. */
		openOldGroupKey({
			sealed,
			groupId,
			keyPair,
		}: {
			sealed: Uint8Array;
			groupId: string;
			keyPair: KeyPair;
		}): Uint8Array {
			const groupKey = open(sealed, keyPair, ["ezpriv/group-key", groupId]);
			assertLength("groupKey", groupKey, KEY_BYTES);
			return groupKey;
		},

		/**
		 * Seals a value, padded, to a user's public key. Anyone (the server) can seal one; pass
		 * `signer` to sign it, so the recipient can tell who sent it. `context` names what it is
		 * ("movement", "notification") so one can't pass for another.
		 */
		sealForUser({
			value,
			context,
			publicKey,
			signer,
		}: {
			value: Uint8Array;
			context: string;
			publicKey: Uint8Array;
			signer?: KeyPair;
		}): Uint8Array {
			if (!signer)
				return seal(pad(value), publicKey, ["ezpriv/value", context]);
			const signature = sign(
				signer,
				signed("ezpriv/signed-value", [context], concat(publicKey, value)),
			);
			return seal(concat(signature, pad(value)), publicKey, [
				"ezpriv/signed-value",
				context,
			]);
		},

		/**
		 * Opens what `sealForUser` made. With `signerPublicKey` it must be signed by that key;
		 * without it, it must be unsigned, and anyone could have sealed it.
		 */
		openSealed({
			sealed,
			context,
			keyPair,
			signerPublicKey,
		}: {
			sealed: Uint8Array;
			context: string;
			keyPair: KeyPair;
			signerPublicKey?: Uint8Array;
		}): Uint8Array {
			const opened = unseal(sealed, keyPair);
			const plain = strip(opened, ["ezpriv/value", context]);
			const signedPayload = strip(opened, ["ezpriv/signed-value", context]);
			if (!signerPublicKey) {
				if (plain) return unpad(plain);
				throw new Error(
					signedPayload
						? "ezpriv: signed, pass signerPublicKey"
						: "ezpriv: wrong context",
				);
			}
			if (!signedPayload)
				throw new Error(plain ? "ezpriv: not signed" : "ezpriv: wrong context");
			let value: Uint8Array = new Uint8Array();
			checkSigned(signedPayload, signerPublicKey, (padded) => {
				value = unpad(padded);
				return signed(
					"ezpriv/signed-value",
					[context],
					concat(keyPair.publicKey, value),
				);
			});
			return value;
		},

		/** Opens what `sealForUser` made before format 3 (unpadded, unsigned). */
		openOldSealed: ({
			sealed,
			context,
			keyPair,
		}: {
			sealed: Uint8Array;
			context: string;
			keyPair: KeyPair;
		}) => open(sealed, keyPair, ["ezpriv/user", context]),

		/**
		 * Moves a user to a new key pair: new wraps for each way to unlock, and every group key
		 * sealed again to the new key, signed by it. Use it after a password or recovery words may
		 * have leaked: the old wraps open only the old `key_A`. Then delete the old wraps and sealed
		 * copies, publish the new identity, and if the old key may be in someone's hands, make new
		 * group keys too (example 08), since it already opened the old ones.
		 */
		rotateUserKeys({
			userId,
			wrappingKeys,
			groupKeys,
		}: {
			userId: string;
			wrappingKeys: { kind: string; wrappingKey: Uint8Array }[];
			groupKeys: {
				groupId: string;
				keyVersion: number;
				groupKey: Uint8Array;
			}[];
		}) {
			const userKeys = newKeyPair();
			const signer = signingKeys(userKeys);
			return {
				userKeys,
				identity: {
					publicKey: userKeys.publicKey,
					...signIdentity({ userKeys, userId }),
				},
				wraps: wrappingKeys.map(({ kind, wrappingKey }) => ({
					kind,
					wrapped: encrypt(userKeys.privateKey, wrappingKey, [
						"ezpriv/wrap",
						userId,
						kind,
					]),
				})),
				groupKeys: groupKeys.map(({ groupId, keyVersion, groupKey }) => ({
					groupId,
					keyVersion,
					sealed: sealGroupKey({
						groupKey,
						groupId,
						keyVersion,
						publicKey: userKeys.publicKey,
						signer,
					}),
				})),
			};
		},

		/**
		 * A device's own key pair, of kind `settings.kem`, for a browser that unlocks with the
		 * password, a passkey or the words: it seals the group keys to itself, then drops `key_A`.
		 * Keep the private key on the device that made it. A device opens `sealForUser` values
		 * sealed to its public key, like a user.
		 */
		newDeviceKeys: newKeyPair,

		/**
		 * Signs a device entry with the user's signing key (`signingKeys`). Members check it with
		 * `verifyDevice` before sealing anything to the device.
		 */
		signDevice,

		/**
		 * Throws unless `identity` checks out (`verifyIdentity`), the entry names that user and
		 * `signature` is the user's signing key's over exactly this entry.
		 */
		verifyDevice,

		/**
		 * Signs the user's whole device list. Raise `sequence` on every change, a removal included;
		 * readers refuse a lower one, so a server can't hide a removal or bring a device back.
		 */
		signDeviceList: ({
			userId,
			sequence,
			devices,
			signer,
		}: {
			userId: string;
			sequence: number;
			devices: DeviceEntry[];
			signer: KeyPair;
		}): Uint8Array =>
			sign(signer, deviceListMessage(userId, sequence, devices)),

		/**
		 * Throws unless `identity` checks out, `list` is that user's, signed by them, and its
		 * `sequence` is at least `lastSequence`, the highest this reader has verified (0 at first).
		 * Store `list.sequence` afterwards. Only devices in the newest list are linked.
		 */
		verifyDeviceList({
			list,
			identity,
			lastSequence,
		}: {
			list: DeviceList;
			identity: Identity;
			lastSequence: number;
		}): void {
			assertCounter("lastSequence", lastSequence);
			verifyIdentity(identity);
			if (list.userId !== identity.userId)
				throw new Error("ezpriv: wrong user");
			verify(
				list.signature,
				deviceListMessage(list.userId, list.sequence, list.devices),
				identity.signingPublicKey,
			);
			if (list.sequence < lastSequence)
				throw new Error("ezpriv: old device list");
		},

		/**
		 * The entry for `deviceId` in a list `verifyDeviceList` accepted. Throws `device removed`
		 * when it isn't there, and `group not in device entry` when `groupId` is given and the
		 * entry doesn't name it. Call it before sealing a group key to a device.
		 */
		checkDevice({
			devices,
			deviceId,
			groupId,
		}: {
			devices: DeviceEntry[];
			deviceId: string;
			groupId?: string;
		}): DeviceEntry {
			const device = devices.find((d) => d.deviceId === deviceId);
			if (!device) throw new Error("ezpriv: device removed");
			if (groupId !== undefined) assertDeviceGroup(device, groupId);
			return device;
		},

		/**
		 * A device key pair and a one-time secret for a browser that links from the phone. The QR
		 * code carries `publicKey` and `secret`, straight from screen to camera, so the server never
		 * sees the secret. Keep the key pair as the device's own; forget the secret once linked.
		 */
		newLinkRequest: (): LinkRequest => ({
			...newKeyPair(),
			secret: sodium.crypto_aead_xchacha20poly1305_ietf_keygen(),
		}),

		/**
		 * On the phone, after the user confirms and ticks the groups: signs the device entry, seals
		 * each group key to the device, signed, and makes `box`, which binds them to the QR code's
		 * secret, the channel and the user. Send all four; `key_A` never leaves the phone.
		 */
		linkDevice({
			userKeys,
			userId,
			deviceId,
			groups,
			createdAt,
			groupKeys,
			channelId,
			linkPublicKey,
			linkSecret,
		}: {
			userKeys: KeyPair;
			userId: string;
			deviceId: string;
			groups: string[] | "all";
			createdAt: number;
			groupKeys: GroupKey[];
			channelId: string;
			linkPublicKey: Uint8Array;
			linkSecret: Uint8Array;
		}): {
			device: DeviceEntry;
			signature: Uint8Array;
			groupKeys: SealedGroupKey[];
			box: Uint8Array;
		} {
			const signer = signingKeys(userKeys);
			const device: DeviceEntry = {
				userId,
				deviceId,
				devicePublicKey: linkPublicKey,
				groups: groups === "all" ? "all" : [...groups],
				createdAt,
			};
			const signature = signDevice({ device, signer });
			const sealed = groupKeys.map(({ groupId, keyVersion, groupKey }) => {
				assertDeviceGroup(device, groupId);
				return {
					groupId,
					keyVersion,
					sealed: sealGroupKey({
						groupKey,
						groupId,
						keyVersion,
						publicKey: linkPublicKey,
						signer,
					}),
				};
			});
			const fields = deviceLinkFields(channelId, userId);
			const box = seal(
				encrypt(
					concat(signer.publicKey, deviceHash(device)),
					linkSecret,
					fields,
				),
				linkPublicKey,
				fields,
			);
			return { device, signature, groupKeys: sealed, box };
		},

		/**
		 * On the computer: checks everything the phone sent before anything is saved. `box` must be
		 * for this channel, user and device key, and made with the QR code's secret; it names the
		 * signing key the phone used. `identity` must carry that key, the entry must be signed by
		 * it and name this device, and every group key must be for a group in the entry and signed
		 * by the user. Returns the entry and the opened group keys.
		 */
		openDeviceLink({
			box,
			channelId,
			userId,
			linkKeys,
			identity,
			device,
			signature,
			groupKeys,
		}: {
			box: Uint8Array;
			channelId: string;
			userId: string;
			linkKeys: LinkRequest;
			identity: Identity;
			device: DeviceEntry;
			signature: Uint8Array;
			groupKeys: SealedGroupKey[];
		}): { device: DeviceEntry; groupKeys: GroupKey[] } {
			const fields = deviceLinkFields(channelId, userId);
			const bound = decrypt(
				open(box, linkKeys, fields),
				linkKeys.secret,
				fields,
			);
			assertLength("device link", bound, 2 * KEY_BYTES);
			const signingPublicKey = bound.slice(0, KEY_BYTES);
			if (identity.userId !== userId) throw new Error("ezpriv: wrong user");
			if (!equal(identity.signingPublicKey, signingPublicKey))
				throw new Error("ezpriv: device link doesn't match");
			verifyDevice({ device, signature, identity });
			if (!equal(device.devicePublicKey, linkKeys.publicKey))
				throw new Error("ezpriv: wrong device");
			if (!equal(deviceHash(device), bound.subarray(KEY_BYTES)))
				throw new Error("ezpriv: device link doesn't match");
			return {
				device,
				groupKeys: groupKeys.map(({ groupId, keyVersion, sealed }) => {
					assertDeviceGroup(device, groupId);
					return {
						groupId,
						keyVersion,
						groupKey: openGroupKey({
							sealed,
							groupId,
							keyVersion,
							keyPair: linkKeys,
							signerPublicKey: signingPublicKey,
						}),
					};
				}),
			};
		},

		/**
		 * @deprecated Sends `key_A` itself to whoever showed the QR code. Use `linkDevice` and
		 * `openDeviceLink`. Kept for one release (0.4), removed after.
		 *
		 * On the phone: encrypts the user's key pair under the QR secret, then seals it to the
		 * browser's one-time public key. Ask the user to confirm before calling this: whoever
		 * showed the QR code gets the private key.
		 */
		sealForLink({
			userKeys,
			channelId,
			userId,
			linkPublicKey,
			linkSecret,
		}: {
			userKeys: KeyPair;
			channelId: string;
			userId: string;
			linkPublicKey: Uint8Array;
			linkSecret: Uint8Array;
		}): Uint8Array {
			assertLength("privateKey", userKeys.privateKey, KEY_BYTES);
			kemOf(userKeys.publicKey);
			const fields = ["ezpriv/link", channelId, userId];
			return seal(
				encrypt(
					concat(userKeys.privateKey, userKeys.publicKey),
					linkSecret,
					fields,
				),
				linkPublicKey,
				fields,
			);
		},

		/**
		 * @deprecated Opens what the deprecated `sealForLink` made. Use `openDeviceLink`.
		 *
		 * In the browser: opens the user's key pair. Only someone who read the QR code can have made
		 * `sealed`. Compare the returned `publicKey` with the account's before using the keys.
		 */
		openLink({
			sealed,
			channelId,
			userId,
			linkKeys,
		}: {
			sealed: Uint8Array;
			channelId: string;
			userId: string;
			linkKeys: LinkRequest;
		}): KeyPair {
			const fields = ["ezpriv/link", channelId, userId];
			const keys = decrypt(
				open(sealed, linkKeys, fields),
				linkKeys.secret,
				fields,
			);
			if (
				keys.length !== 2 * KEY_BYTES &&
				keys.length !== KEY_BYTES + XWING_PUBLIC_KEY_BYTES
			) {
				throw new Error("ezpriv: linked keys must be 64 or 1248 bytes");
			}
			const privateKey = keys.slice(0, KEY_BYTES);
			const publicKey = keys.slice(KEY_BYTES);
			// ponytail: a seal round trip proves the pair matches, for both suites; no derive-public-key
			// call exists for X-Wing in libsodium's bindings.
			const probe = ["ezpriv/link-check"];
			try {
				open(
					seal(new Uint8Array(0), publicKey, probe),
					{ privateKey, publicKey },
					probe,
				);
			} catch (error) {
				if ((error as Error).message === "ezpriv: suite not accepted")
					throw error;
				throw new Error("ezpriv: linked keys don't match");
			}
			return { privateKey, publicKey };
		},
	};
}

export type Crypto = ReturnType<typeof createCrypto>;
