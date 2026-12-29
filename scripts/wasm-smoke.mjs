// Run crates/veil-core/examples/wasm_smoke.rs, built for
// wasm32-unknown-unknown, under node: a plain WebAssembly instance whose
// only imports are a clock and randomness (see scripts/check-wasm.sh).
//
//   node scripts/wasm-smoke.mjs path/to/wasm_smoke.wasm
import { loadWasm } from "./wasm-host.mjs";

const file = process.argv[2];
if (!file) {
  console.error("usage: node scripts/wasm-smoke.mjs <wasm_smoke.wasm>");
  process.exit(2);
}

const ex = await loadWasm(file);
const { memory } = ex;
const started = performance.now();
const code = ex.veil_smoke_run();
const ms = (performance.now() - started).toFixed(0);
const ptr = ex.veil_smoke_report_ptr();
const len = ex.veil_smoke_report_len();
const report = new TextDecoder().decode(new Uint8Array(memory.buffer, ptr, len));
process.stdout.write(report);
if (code !== 0) {
  console.error(`wasm_smoke failed (code ${code}): ${report}`);
  process.exit(1);
}
console.log(`wasm_smoke: ok in ${ms} ms on wasm32-unknown-unknown`);
