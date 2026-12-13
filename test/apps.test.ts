import { readdirSync, readFileSync } from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import { beforeAll, expect, test } from "vitest";
import { runChecks } from "../apps/react-native/src/checks.ts";
import { createCrypto, frame } from "../src/index.ts";

const read = (path: string) =>
	JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

beforeAll(async () => {
	await sodium.ready;
});

test("the React Native app's checks all pass on libsodium-wrappers-sumo", () => {
	const cross = readdirSync(new URL("../vectors/cross/", import.meta.url))
		.filter((name) => name.endsWith(".json"))
		.map((name) => ({ name, data: read(`../vectors/cross/${name}`) }));

	const { checks, crossFile } = runChecks({
		sodium,
		ezpriv: { createCrypto, frame },
		vectors: read("../vectors/vectors.json"),
		xwing: read("../vectors/xwing.json"),
		cross,
		library: "node",
	});

	expect(checks.filter((c) => !c.ok)).toEqual([]);
	expect(checks.length).toBeGreaterThan(15);
	expect(crossFile.sealForUser.map((v: { kem: string }) => v.kem)).toEqual([
		"X25519",
		"X-Wing",
	]);
});
