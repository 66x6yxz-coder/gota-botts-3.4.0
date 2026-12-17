'use strict';
/*
 * tools/verify-roundtrip.js — prove the clone's 7d plaintext path is byte-exact.
 *
 * Walks caps.jsonl, pairs every rx7a with the next tx(op=0x7d) from the same
 * browser session, decrypts the browser's 7d, then checks:
 *   1. build7DFrame(plaintext, 7A) == the original ciphertext  (cipher proof)
 *   2. JSON.stringify(JSON.parse(plaintext)) === plaintext     (blob re-serialize proof —
 *      this is what --clone actually sends, minus the salt re-bind)
 *   3. same but with salt re-bound to a synthetic 7A            (the clone's real path)
 * Any mismatch = the clone's 7d is NOT the browser's 7d and every clone test
 * was testing a corrupted blob.
 */
const fs = require('fs');
const path = require('path');
const C = require('../lib/crypto');

const file = process.argv[2] || path.join(__dirname, '..', 'caps.jsonl');
const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

let pending7a = null;
let pairs = 0;
let failCipher = 0, failJson = 0, failSalt = 0;
let lenDeltas = {};

for (const e of lines) {
  if (e.t === 'rx7a') { pending7a = e.hx; continue; }
  if (e.t === 'tx' && (e.op | 0) === 0x7d && pending7a) {
    pairs++;
    const frame7a = Buffer.from(pending7a, 'hex');
    const wire = Buffer.from(e.hx, 'hex');           // full browser 7d frame [7d][len16][scr]
    const scr = wire.subarray(3);
    const plain = C.decrypt7d(scr, frame7a);          // original plaintext
    // 1. cipher round-trip: re-encrypt the plaintext under the SAME 7A
    const rebuilt = C.build7DFrame(Buffer.from(plain, 'utf8'), frame7a);
    const cipherOk = rebuilt.equals(wire);
    // 2. JSON re-serialize (what --clone sends, before the salt swap)
    let jsonOk = null, delta = 0;
    try {
      const re = JSON.stringify(JSON.parse(plain));
      jsonOk = re === plain;
      delta = Buffer.byteLength(re) - Buffer.byteLength(plain);
      lenDeltas[delta] = (lenDeltas[delta] || 0) + 1;
    } catch (err) { jsonOk = false; }
    // 3. salt re-bind under a synthetic fresh 7A (the live clone path)
    let saltOk = null;
    try {
      const rng = (function* () { let s = 0x1234abcD; while (true) { s = (s * 1664525 + 1013904223) >>> 0; yield s / 0x100000000; } })();
      const syn = C.buildSynthetic7A(() => rng.next().value);
      const f = C.parse7A(syn);
      const blob = JSON.parse(plain);
      const oldSalt = blob.salt;
      blob.salt = f.t3 | 0;
      const re = JSON.stringify(blob);
      saltOk = (blob.salt === oldSalt || re.length === plain.length + String(blob.salt).length - String(oldSalt).length);
    } catch (err) { saltOk = false; }
    if (!cipherOk) failCipher++;
    if (jsonOk === false) failJson++;
    if (saltOk === false) failSalt++;
    console.log(`pair #${pairs}: wire ${wire.length}B plain ${Buffer.byteLength(plain)}B | cipher ${cipherOk ? '✅ byte-exact' : '❌ MISMATCH'} | json-reserialize ${jsonOk ? '✅ identical' : '❌ DIFFERS'} (${delta >= 0 ? '+' : ''}${delta}B) | salt-rebind ${saltOk ? '✅' : '❌'}`);
    pending7a = null;
  }
}
console.log(`\n${pairs} browser 7d/7A pairs — cipher fails: ${failCipher}, json-reserialize fails: ${failJson}, salt-rebind fails: ${failSalt}`);
console.log('plaintext length deltas (json vs original):', JSON.stringify(lenDeltas));
