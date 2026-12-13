# Commands

Node 24+ (Node's type stripping runs `scripts/*.ts`) and pnpm `12.10.1` (`packageManager`).

| Command | Does |
|---|---|
| `pnpm install --frozen-lockfile` | Installs exactly the lockfile |
| `pnpm test` | Vitest, including `vectors/vectors.json` |
| `pnpm check-types` | `tsc --noEmit` over `src/`, `test/`, `scripts/`, `example/`; needs `pnpm build` first for `example/` |
| `pnpm build` | `tsc -p tsconfig.build.json` → `dist/` (only `src/`) |
| `pnpm lint` | `biome ci .` (no writes; what CI runs) |
| `pnpm check` | `biome check --write .` (format, lint and organize imports with fixes) |
| `pnpm check-pins` | Fails if a dependency or `packageManager` isn't an exact version ([decision 002](../decisions/002-exact-pins.md)) |
| `pnpm examples` | Runs every `example/*/index.ts` in order; needs `pnpm build` first, since the examples import `@ezpriv/crypto` from `dist/` |
| `pnpm check-site` | Checks `docs/`: a page, `flow.js` and README per example, flows naming real actors, local links, a README linking to the site in every folder, vendored Three.js hashes |
| `python3 -m http.server 8080 --directory docs` | Serves the website locally (without `_headers`) |
| `pnpm vectors` | Regenerates `vectors/vectors.json`. Derived keys stay the same; ciphertexts change because nonces and ephemeral keys are random |
| `cd ports/swift && swift test` | The Swift port against every vector and cross file |
| `cd ports/kotlin && ./gradlew test` | The Kotlin port against every vector and cross file; needs libsodium 1.0.22 (`brew install libsodium`; `SODIUM_LIB_DIR` if it isn't in `/opt/homebrew/lib`) |
| `cd apps/react-native && npm install && npm run ios` (or `android`) | The phone app; needs `pnpm build` first and `LANG=en_US.UTF-8` for `pod install`. Its `EZPRIV_CROSS` log line is `vectors/cross/react-native-<os>.json` |
| `cd apps/ios-notifications && xcodegen generate && xcodebuild test -scheme EzprivNotifications -destination 'platform=iOS Simulator,name=iPhone 17'` | The Notification Service Extension against JS and Kotlin payloads |
| `cd apps/android-notifications && ./gradlew connectedDebugAndroidTest` | The Kotlin port on an Android device or emulator; needs `npm install` in `apps/react-native` (its `libsodium.so`) |
| `node apps/send-push.ts ios\|android` | Seals a push to the test key `userXWing`, for either notification app |
| `EZPRIV_WRITE_CROSS=1` before either port's test command | Rewrites that port's `vectors/cross/` file (ciphertexts change, keys don't) |
| `trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --skip-dirs node_modules .` | CI's Trivy scan. Use Trivy 0.72 or later: older versions can't read pnpm 12's lockfile |

Biome skips Markdown (`biome.json`): its Markdown formatter realigns every table.

Publishing happens only in `release.yml` on `main`. Never `npm publish` by hand, except the one-time `0.0.0` placeholder that let npm attach the trusted publisher.
