// Verify crates/veil-core/examples/web_secret_worker.rs on wasm32-unknown-unknown
// under node (scripts/check-wasm.sh):
//   1. unseals a PRF-encrypted browser device identity inside Worker WASM memory
//      without exposing plain private keys;
//   2. refuses wrong PRF outputs and mismatched credential IDs;
//   3. verifies signed KeyRings, project fingerprints, and content-addressed
//      ObjectIds, opening an authorized sealed secret on demand;
//   4. refuses post-revocation rotated generations, wrong project fingerprints,
//      empty/deleted ring maps, and tampered object IDs.
import { readFileSync } from "node:fs";
import { bindBuffers, loadWasm } from "./wasm-host.mjs";
import assert from "node:assert/strict";

const file = process.argv[2];
const fixtureJson = process.argv[3];
if (!file || !fixtureJson) {
  console.error("usage: node scripts/web-secret-worker.mjs <web_secret_worker.wasm> <fixture.json>");
  process.exit(2);
}

const fx = JSON.parse(readFileSync(fixtureJson, "utf8"));

const ex = await loadWasm(file);
const { memory } = ex;
const { putBytes, putStr, freeAll } = bindBuffers(memory, ex.veil_worker_alloc, ex.veil_worker_free);

const dec = new TextDecoder();

function fromHex(h) {
  return Uint8Array.from(Buffer.from(h, "hex"));
}

// As the server's Worker script reads an answer: copy it out, then have the
// WASM zero and empty it (the answer of an opened secret is its plaintext).
function readOut() {
  const ptr = ex.veil_worker_out_ptr();
  const len = ex.veil_worker_out_len();
  const text = dec.decode(new Uint8Array(memory.buffer, ptr, len));
  ex.veil_worker_clear_out();
  assert.equal(ex.veil_worker_out_len(), 0, 'the answer was not cleared');
  assert.ok(new Uint8Array(memory.buffer, ptr, len).every((b) => b === 0), 'the answer was not zeroed');
  return text;
}

const prfBytes = fromHex(fx.prf_hex);
const objBytes = fromHex(fx.object_hex);
const rotObjBytes = fromHex(fx.rotated_object_hex);

// 1. Verify PRF-sealed browser device identity in WASM memory; wrong PRF or credential fails.
{
  const cred = putStr(fx.credential_id);
  const prf = putBytes(prfBytes);
  const sealed = putStr(fx.sealed_identity_hex);
  assert.equal(ex.veil_worker_verify_device(cred[0], cred[1], prf[0], prf[1], sealed[0], sealed[1]), 0);
  const dev = JSON.parse(readOut());
  assert.deepEqual(Object.keys(dev).sort(), ["fingerprint", "member_id", "public_identity", "signing_key"]);
  assert(dev.public_identity.startsWith("veil1"));
  assert.equal(dev.fingerprint.length, 24);

  const wrongPrf = new Uint8Array(32);
  wrongPrf.fill(0x99);
  const wrongPrfB = putBytes(wrongPrf);
  assert.equal(ex.veil_worker_verify_device(cred[0], cred[1], wrongPrfB[0], wrongPrfB[1], sealed[0], sealed[1]), 1);

  const wrongCred = putStr("cred-other");
  assert.equal(ex.veil_worker_verify_device(wrongCred[0], wrongCred[1], prf[0], prf[1], sealed[0], sealed[1]), 1);
  freeAll([cred, prf, sealed, wrongPrfB, wrongCred]);
}

// 2. Authorized secret opens cleanly; wrong project fingerprint, tampered ObjectId,
//    deleted rings, or post-revocation generation all fail closed.
{
  const cred = putStr(fx.credential_id);
  const prf = putBytes(prfBytes);
  const sealed = putStr(fx.sealed_identity_hex);
  const rings = putStr(fx.rings_json);
  const projFp = putStr(fx.project_fp);
  const oid = putStr(fx.object_id);
  const obj = putBytes(objBytes);

  function open(ringMap, fingerprint, id, bytes) {
    return ex.veil_worker_open_secret(...cred, ...prf, ...sealed, ...ringMap, ...fingerprint, ...id, ...bytes);
  }

  assert.equal(open(rings, projFp, oid, obj), 0);
  const opened = JSON.parse(readOut());
  assert.equal(opened.scope, "team");
  assert.equal(opened.binary, false);
  assert.equal(opened.text, fx.expected_plaintext);

  const badFp = putStr("0000-0000-0000-0000-0000");
  const badOid = putStr("f".repeat(64));
  const emptyRings = putStr("{}");
  assert.equal(open(rings, badFp, oid, obj), 1);
  assert.equal(open(rings, projFp, badOid, obj), 1);
  assert.equal(open(emptyRings, projFp, oid, obj), 1);

  const rotOid = putStr(fx.rotated_object_id);
  const rotObj = putBytes(rotObjBytes);
  const revoked = putStr(fx.revoked_rings_json);
  // The stale ring lacks the rotated generation. A current ring also
  // denies the old object because the device is no longer a member.
  assert.equal(open(rings, projFp, rotOid, rotObj), 1);
  assert.equal(open(revoked, projFp, oid, obj), 1);
  assert.equal(open(revoked, projFp, rotOid, rotObj), 1);

  freeAll([cred, prf, sealed, rings, projFp, oid, obj, badFp, badOid, emptyRings, rotOid, rotObj, revoked]);
}

console.log("web_secret_worker: ok on wasm32-unknown-unknown");
