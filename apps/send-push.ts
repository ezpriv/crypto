// Seals a notification to vectors.json's `userXWing` key, as the sender's app would, and prints
// the push payload: an APNs file for `xcrun simctl push`, or the data field for the Android app.
// Usage: node apps/send-push.ts ios|android "Title" "Body". Needs `pnpm build` first.
import { readFileSync } from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import { createCrypto } from "../dist/index.js";

const [
	platform = "ios",
	title = "Team space",
	body = "Ben updated Meeting notes",
] = process.argv.slice(2);
await sodium.ready;
const vectors = JSON.parse(
	readFileSync(new URL("../vectors/vectors.json", import.meta.url), "utf8"),
);
const sealed = createCrypto(sodium).sealForUser({
	value: new TextEncoder().encode(JSON.stringify({ title, body })),
	context: "notification",
	publicKey: sodium.from_hex(vectors.keys.userXWing.publicKey),
});
const ezpriv = Buffer.from(sealed).toString("base64url");

if (platform === "android") {
	console.log(ezpriv);
} else {
	console.log(
		JSON.stringify({
			"Simulator Target Bundle": "xyz.ezpriv.notifications",
			aps: {
				alert: { title: "New activity", body: "Open the app to see it" },
				"mutable-content": 1,
			},
			ezpriv,
		}),
	);
}
