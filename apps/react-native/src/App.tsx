import { createCrypto, frame } from "@ezpriv/crypto";
import { useEffect, useState } from "react";
import { Platform, ScrollView, StyleSheet, Text, View } from "react-native";
// A namespace import: the default export lacks crypto_box_seal on native.
import * as sodium from "react-native-libsodium";
import kotlin from "../../../vectors/cross/kotlin-jna.json";
import reactNativeAndroid from "../../../vectors/cross/react-native-android.json";
import reactNativeIos from "../../../vectors/cross/react-native-ios.json";
import swift from "../../../vectors/cross/swift-sodium.json";
import vectors from "../../../vectors/vectors.json";
import xwing from "../../../vectors/xwing.json";
import { type Check, runChecks } from "../../checks";

// A phone doesn't open its own file: it was made on this same binding.
const cross = [
	{ name: "kotlin-jna.json", data: kotlin },
	{ name: "swift-sodium.json", data: swift },
	{ name: "react-native-ios.json", data: reactNativeIos },
	{ name: "react-native-android.json", data: reactNativeAndroid },
].filter((f) => !f.name.startsWith(`react-native-${Platform.OS}`));

export default function App() {
	const [checks, setChecks] = useState<Check[] | null>(null);
	const [crossFile, setCrossFile] = useState("");

	useEffect(() => {
		// Let the first frame paint before Argon2id and X-Wing run on the JS thread.
		setTimeout(() => {
			const result = runChecks({
				sodium,
				ezpriv: { createCrypto, frame },
				vectors,
				xwing,
				cross,
				library: `react-native-libsodium on ${Platform.OS} (libsodium 1.0.22)`,
			});
			const json = JSON.stringify(result.crossFile);
			console.log(`EZPRIV_CROSS ${Platform.OS} ${json}`);
			setChecks(result.checks);
			setCrossFile(json);
		}, 50);
	}, []);

	const failed = checks?.filter((c) => !c.ok).length ?? 0;
	const summary = !checks
		? "Running…"
		: failed === 0
			? `All ${checks.length} checks passed`
			: `${failed} of ${checks.length} checks failed`;

	return (
		<View style={styles.screen}>
			<ScrollView contentContainerStyle={styles.list}>
				<Text testID="summary" style={styles.summary}>
					{summary}
				</Text>
				{checks?.map((c, n) => (
					<Text key={c.name} testID={`check-${n}`} style={styles.check}>
						{c.ok ? "✅" : "❌"} {c.group} · {c.name}
						{c.detail ? `\n   ${c.detail}` : ""}
					</Text>
				))}
				{crossFile ? (
					<Text testID="cross" selectable style={styles.cross}>
						{crossFile}
					</Text>
				) : null}
			</ScrollView>
		</View>
	);
}

const styles = StyleSheet.create({
	screen: { flex: 1, backgroundColor: "#fff" },
	list: { padding: 16, paddingTop: 48, gap: 6 },
	summary: { fontSize: 20, fontWeight: "600", marginBottom: 8 },
	check: { fontSize: 13 },
	cross: { fontSize: 9, color: "#666", marginTop: 16, fontFamily: "Menlo" },
});
