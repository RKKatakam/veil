import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";

export async function loadWasm(file) {
  let memory;
  const imports = {
    env: {
      veil_now_ms: () => Date.now(),
      // getrandom's custom backend: fill [ptr, ptr+len) from WebCrypto
      // (getRandomValues takes at most 65536 bytes per call).
      veil_random_fill: (ptr, len) => {
        for (let off = 0; off < len; off += 65536) {
          const n = Math.min(65536, len - off);
          webcrypto.getRandomValues(new Uint8Array(memory.buffer, ptr + off, n));
        }
        return 0;
      },
    },
  };

  const { instance } = await WebAssembly.instantiate(readFileSync(file), imports);
  memory = instance.exports.memory;
  return instance.exports;
}

export function bindBuffers(memory, allocate, free) {
  const enc = new TextEncoder();
  function putBytes(bytes) {
    if (bytes.length === 0) return [0, 0];
    const ptr = allocate(bytes.length);
    // Allocation may grow memory, invalidating any existing views.
    new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
    return [ptr, bytes.length];
  }
  function putStr(s) {
    return putBytes(enc.encode(s));
  }
  function freeAll(allocs) {
    for (const [ptr, len] of allocs) {
      if (len > 0) free(ptr, len);
    }
  }
  return { putBytes, putStr, freeAll };
}
