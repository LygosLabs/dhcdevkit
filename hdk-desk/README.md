# HDK offline recovery desk

After the [source build](../README.md#build-and-check-the-clients), open `dist/recovery-desk.html` locally in a modern browser with WebAssembly. There is no server or wallet connection. Use only disposable SHRINCSnet regtest fixtures.

**Example** opens a synthetic 52-exit loan. Choose a repayment or a liquidation and compare the single claim with the full backup. The page verifies both with the Rust WebAssembly library. The four alternative receipts are counterfactuals for teaching. A live oracle must only release one decision.

**Open files** accepts an HDKC recipient file plus an independently authenticated SHA-256, or an HDKR backup plus an independently approved offer ID. Supply independently obtained funding transaction hex and optionally a receipt in JSON. An embedded checksum or a digest delivered alongside a file cannot establish the sender's authority. The page shows the agreed outputs and exports settlement hex after verification. It cannot check the current chain, fee policy, event truth or unspent status. It never signs or broadcasts.

## Local build

Use Node 22, pnpm 10 and the sibling `hdk-wasm/dist` build. The checked-in synthetic sample is sufficient. Regenerate it only when deliberately refreshing the fixture with `HDK_BIN_DIR` set to the directory containing the native `hdk` executable and `npm run samples`.

```sh
pnpm install --frozen-lockfile --ignore-scripts
npm run build
npm test
```

The tests run the actual bundled application and Wasm module in an isolated DOM using Node file objects. They compare the settlement digest with native Rust, check both file formats and ensure stale requests or a failed verification clear the export. The DOM harness does not exercise a browser's native download dialog.

## Node-backed recovery trials

After the local build, set `HDK_BIN_DIR` to the absolute directory containing the alpha.3 Linux binaries and `NODESRC` to the built Hashstone checkout (or export `HDK_TARGET=shrincsnet` for the historical node) as described in the kit’s regtest guide. Keep the built TypeScript and WebAssembly clients beside this project. Run this from the recovery desk directory with a fresh output path.

```sh
bash ../hdk/tools/regtest.sh --matrix --sample --workers=8 --portable="$PWD/probe.mjs" --report="$PWD/desk-sample.csv"
```

Omit `--sample` for all 390 loans. The probe submits both formats to the bundled page when a named claim is available. The six timeouts use full backups only. The node runner checks settlement independently.

Experimental regtest only. Distributed under the [MIT License](../LICENSE).
