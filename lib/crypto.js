'use strict';
/*
 * Gota.io login crypto — offline ports of the cracked handshake
 * (source: gota-7b-algorithm (3).md, offline WASM analysis 2026-12-13/14):
 *   - 7A challenge parse + 7B answer (bytecode VM + final mix + base36)
 *   - e2 "gota.version-proof.v1" digest, BOTH client variants:
 *       camlan (gota.io)   : mix64 IVs from the 128B key
 *       std    (play.gota.io): 3-way XOR fold IVs from two 96B blobs
 *     (the compress is plain stock SHA-256 rounds + stock schedule — the
 *      "permuted schedule" in the report was an indexing mislabel, proven
 *      here: schedule 'a' (textbook) reproduces the P8 live digest exactly,
 *      the alternative indexing does not)
 *   - 7d fingerprint blob scrambler (xorshift32 keystream, seed from 7A frame)
 *
 * Verified against live captures:
 *   - P8 (gota.io 2026-12-14): e2 inputs ver=5 room=18748 nonce=0xf2f12497
 *     randmagic=0x72ac9d70 t3=0xbccd0ca2 t4=0xf5960249 -> digest
 *     adb642e364fe8e5bad590176f89fdb8b  (selftest asserts this)
 *   - base36: 3066703493 -> "1EPU3K5" (P5)
 * Run `node lib/crypto.js selftest` to verify all of it offline.
 */

const BASE36 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';

// ---------------- 32-bit helpers ----------------
const u32 = (x) => x >>> 0;
const rotl32 = (x, n) => { x >>>= 0; n &= 31; return n === 0 ? x : (((x << n) | (x >>> (32 - n))) >>> 0); };
const rotr32 = (x, n) => { x >>>= 0; n &= 31; return n === 0 ? x : (((x >>> n) | (x << (32 - n))) >>> 0); };
const hex32 = (x) => u32(x).toString(16).padStart(8, '0');

function base36Encode(n) { // uppercase, no zero padding, 0 -> "0" (WASM f121 / 3144)
  n = u32(n);
  if (n === 0) return '0';
  let s = '';
  while (n > 0) { s = BASE36[n % 36] + s; n = Math.floor(n / 36); }
  return s;
}

// stable per-bot RNG (mulberry32)
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// FNV-1a 32-bit string hash (the client's f177 "variant": stock params).
// Used by the 7e fingerprint string: 7e.s == base36(fnv1a32(7d.mx)) —
// verified on two independent live captures (2026-12-16 camlan + P7 std).
function fnv1a32(s) {
  let h = 0x811c9dc5;
  const b = Buffer.from(String(s), 'latin1');
  for (let i = 0; i < b.length; i++) { h ^= b[i]; h = Math.imul(h, 0x01000193) >>> 0; }
  return h >>> 0;
}

// ---------------- 7A challenge parsing ----------------
// Frame: [0x7a][ver u8][room u16 + 2 zero bytes][nonce u32][rand24+magic u32]
//        [tblN u8][tblN bytes][t0..t4: 5 x u32]
function parse7A(frame) {
  if (!Buffer.isBuffer(frame)) frame = Buffer.from(frame);
  if (frame.length < 1 || frame[0] !== 0x7a) {
    throw new Error(`not a 7A frame (opcode 0x${frame.length ? frame[0].toString(16) : '?'})`);
  }
  const p = frame.subarray(1);
  const tblN = p[13];
  const need = 14 + tblN + 20;
  if (p.length < need) throw new Error(`7A payload too short: ${p.length}B, need ${need}B`);
  const b = 14 + tblN;
  return {
    ver: p[0],
    room: p.readUInt16LE(1),
    roomPad: p.readUInt32LE(1),          // room u16 + 2 zero bytes, used by the VM
    nonce: p.readUInt32LE(5),
    randmagic: p.readUInt32LE(9),        // rand24 (3B) + magic byte (top byte, outside the math)
    table: Array.from(p.subarray(14, 14 + tblN)),
    t0: p.readUInt32LE(b),
    t1: p.readUInt32LE(b + 4),
    t2: p.readUInt32LE(b + 8),
    t3: p.readUInt32LE(b + 12),          // fixed magic 0xBCCD0CA2
    t4: p.readUInt32LE(b + 16),
  };
}

// ---------------- 7B solver (the challenge VM) ----------------
// Accumulator (lo, hi) starts at 0; first run every opcode <=6 in table
// order, then the values 0..6 missing from the table (same accumulator).
function solve7B(frame) {
  const f = parse7A(frame);
  let lo = 0, hi = 0;
  const state = f.ver >= 5 ? 5 : f.ver;
  const exec = (v) => {
    switch (v) {
      case 0: lo = u32(Math.imul(f.t0, f.roomPad)); break;   // acc.lo = t0 * room (u32 mul)
      case 1: hi = u32(f.nonce ^ lo); break;                  // acc.hi = nonce ^ acc.lo
      case 2: hi = u32(hi + ((state << 16) & 0x00ff0000)); break;
      case 3: hi = u32(hi + (f.randmagic & 0xffff)); break;   // acc.hi += randmagic & 0xFFFF
      case 4: hi = rotl32(hi, f.nonce & 7); break;
      case 5: hi = u32(f.t1 ^ hi); break;
      case 6: hi = u32(hi ^ (hi >>> 7)); break;
      default: break; // 7 = no-op
    }
  };
  for (const v of f.table) if (v <= 6) exec(v);
  for (let v = 0; v <= 6; v++) if (!f.table.includes(v)) exec(v);
  const r3 = hi;

  let answerInt;
  if (f.ver >= 5) {            // final mix (WASM func 58, ver>=5 branch)
    const A = f.t4 & 0xffff;
    const B = f.t2 >>> 3;
    const Y = rotl32(u32(r3 ^ f.t2), f.t2 & 7);
    const V = u32(B ^ Y ^ f.t3);
    answerInt = u32(A ^ rotl32(V, (f.t3 >>> 16) & 7));
  } else if (f.ver === 4) {
    answerInt = u32((f.t2 >>> 3) ^ rotl32(u32(f.t2 ^ r3), f.t2 & 7));
  } else if (f.ver >= 2) {
    answerInt = u32(r3);
  } else {
    // full VM path for ver<2 exists in the wasm but was never seen live
    answerInt = u32(r3);
  }
  return { ...f, r3, answerInt, answer: base36Encode(answerInt) };
}

// 7B TX frame: [0x7b][echo of 7A payload[0:9]][u16le len][ascii answer]
function build7BFrame(frame7a) {
  const { answer } = solve7B(frame7a);
  const echo = (Buffer.isBuffer(frame7a) ? Buffer.from(frame7a) : Buffer.from(frame7a)).subarray(1, 10);
  const out = Buffer.alloc(1 + 9 + 2 + answer.length);
  out[0] = 0x7b;
  echo.copy(out, 1);
  out.writeUInt16LE(answer.length, 10);
  out.write(answer, 12, 'ascii');
  return out;
}

// ---------------- permuted-schedule SHA-256 (f89 / f340) ----------------
const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const sig0 = (x) => u32(rotr32(x, 7) ^ rotr32(x, 18) ^ (x >>> 3));
const sig1 = (x) => u32(rotr32(x, 17) ^ rotr32(x, 19) ^ (x >>> 10));
const bigSig0 = (x) => u32(rotr32(x, 2) ^ rotr32(x, 13) ^ rotr32(x, 22));
const bigSig1 = (x) => u32(rotr32(x, 6) ^ rotr32(x, 11) ^ rotr32(x, 25));

// state: 8 words; W16: 16 block words. Returns new 8-word state.
// schedule 'a': W[m+16] = W[m] + s0(W[m+1]) + W[m+9] + s1(W[m+14])
//   (= textbook SHA-256 in m-form; the report calls this the "permuted" one)
// schedule 'b': W[m+16] = W[m] + s0(W[m+15]) + W[m+7] + s1(W[m+2])
//   (= what the report's parenthetical called "stock"; genuinely different)
// The P8 live vector in selftest proves which one the wasm actually uses.
function compress256(state, W16, schedule = 'a') {
  const W = new Array(64);
  for (let i = 0; i < 16; i++) W[i] = u32(W16[i]);
  for (let m = 0; m < 48; m++) {
    if (schedule === 'b') {
      W[m + 16] = u32(W[m] + sig0(W[m + 15]) + W[m + 7] + sig1(W[m + 2]));
    } else {
      W[m + 16] = u32(W[m] + sig0(W[m + 1]) + W[m + 9] + sig1(W[m + 14]));
    }
  }
  let a = u32(state[0]), b = u32(state[1]), c = u32(state[2]), d = u32(state[3]);
  let e = u32(state[4]), f = u32(state[5]), g = u32(state[6]), h = u32(state[7]);
  for (let i = 0; i < 64; i++) {
    const ch = u32((e & f) ^ (~e & g));
    const t1 = u32(h + bigSig1(e) + ch + SHA256_K[i] + W[i]);
    const maj = u32((a & b) ^ (a & c) ^ (b & c));
    const t2 = u32(bigSig0(a) + maj);
    h = g; g = f; f = e; e = u32(d + t1); d = c; c = b; b = a; a = u32(t1 + t2);
  }
  return [
    u32(state[0] + a), u32(state[1] + b), u32(state[2] + c), u32(state[3] + d),
    u32(state[4] + e), u32(state[5] + f), u32(state[6] + g), u32(state[7] + h),
  ];
}

// ---------------- e2 version-proof digest ----------------
const CAMLAN_KEY_HEX =
  '278b4463bbd55b7b1a845e4b31d7924f463560fe413419a29a66ea5e8fcad32f' +
  '713ce96a0529a6450878d47f577238d8f722fb0c3cb4535ac90edd558a06bf9a' +
  '59b7fdbd433a46041687dfc42ee197049681e4968cc3f828bcd016c564b1165b' +
  'd9796fa7cade18b6a2b0aecbb31489aae5cfbb51893fa3ac1df8ba66464274bd';

// camlan IV gen: 8 words from a 64B chunk. w_i = rotr32(lo_i - hi_i, hi_i & 31)
function mix64(chunk64) {
  const out = new Array(8);
  for (let i = 0; i < 8; i++) {
    const lo = chunk64.readUInt32LE(i * 8);
    const hi = chunk64.readUInt32LE(i * 8 + 4);
    out[i] = rotr32(u32(lo - hi), hi & 31);
  }
  return out;
}

// std IV gen: 8 words from a 96B blob. out_k = T[3k] ^ T[3k+1] ^ T[3k+2] (u32 LE)
function fold96(blob96) {
  const T = new Array(24);
  for (let i = 0; i < 24; i++) T[i] = blob96.readUInt32LE(i * 4);
  const out = new Array(8);
  for (let k = 0; k < 8; k++) out[k] = u32(T[3 * k] ^ T[3 * k + 1] ^ T[3 * k + 2]);
  return out;
}

// Digest depends ONLY on: ver, room, nonce, t3, t4, rand24magic of the 7A frame.
// Message (54B): "gota.version-proof.v1" + 0x00 + 8 BE u32 [8, ver, room, nonce, t3, t4, randmagic, 1]
// block1 (64B): msg + 0x80@54 + 0x00@55 + u64le(0xB003000000000000)@56  (W-space = BE words)
// block2 (W-space): [postA 8 words] 0x80000000, 0x0 x6, 0x300
// digest = first 4 words of postB state, hex, 32 lowercase chars.
function e2Digest(frame7a, profile = 'camlan', stdKeys = null, schedule = 'a') {
  const f = parse7A(frame7a);

  let ivA, ivB;
  if (profile === 'camlan') {
    const key = Buffer.from(CAMLAN_KEY_HEX, 'hex');
    if (key.length !== 128) throw new Error(`camlan key length ${key.length}, expected 128`);
    ivA = mix64(key.subarray(0, 64));
    ivB = mix64(key.subarray(64, 128));
  } else if (profile === 'std') {
    if (!stdKeys || !stdKeys.ivA || !stdKeys.ivB) {
      throw new Error('std profile needs stdKeys.ivA/ivB (two 96B hex blobs) in config.json');
    }
    ivA = fold96(Buffer.from(stdKeys.ivA, 'hex'));
    ivB = fold96(Buffer.from(stdKeys.ivB, 'hex'));
  } else {
    throw new Error(`unknown profile '${profile}'`);
  }

  const block1 = Buffer.alloc(64);
  block1.write('gota.version-proof.v1', 0, 'ascii'); // 21 bytes
  block1[21] = 0x00;
  const fields = [8, f.ver, f.room, f.nonce, f.t3, f.t4, f.randmagic, 1];
  fields.forEach((v, i) => block1.writeUInt32BE(u32(v), 22 + i * 4));
  block1[54] = 0x80;
  block1[55] = 0x00;
  block1.writeBigUInt64LE(0xB003000000000000n, 56);

  const W1 = new Array(16);
  for (let j = 0; j < 16; j++) W1[j] = block1.readUInt32BE(j * 4); // W-space = BE words

  const postA = compress256(ivA, W1, schedule);
  const W2 = postA.concat([0x80000000, 0, 0, 0, 0, 0, 0, 0x300]);
  const postB = compress256(ivB, W2, schedule);

  return postB.slice(0, 4).map(hex32).join('').toLowerCase();
}

// e2 TX frame — styles observed/knobs:
//   'capture' (default, matches the live client): [0xe2][0x01][0x00][32 ascii hex][0x00] — 36B
//   'len16' : [0xe2][u16le 32][32 ascii] — 35B (earlier guess)
//   'raw'   : [0xe2][32 ascii] — 33B
function buildE2Frame(digest, style = 'capture') {
  if (!/^[0-9a-f]{32}$/.test(digest)) throw new Error('bad digest');
  if (style === 'capture') {
    const out = Buffer.alloc(1 + 2 + 32 + 1);
    out[0] = 0xe2;
    out[1] = 0x01;
    out[2] = 0x00;
    out.write(digest, 3, 'ascii');
    out[35] = 0x00;
    return out;
  }
  if (style === 'raw') {
    const out = Buffer.alloc(1 + 32);
    out[0] = 0xe2;
    out.write(digest, 1, 'ascii');
    return out;
  }
  const out = Buffer.alloc(1 + 2 + 32);
  out[0] = 0xe2;
  out.writeUInt16LE(32, 1);
  out.write(digest, 3, 'ascii');
  return out;
}

// ---------------- 7d fingerprint blob ----------------
// scramble: s starts at seed; for every byte: s ^= s<<13; s ^= s>>>17; s ^= s<<5;
// then payload[i] ^= s & 0xFF  (state advances BEFORE each byte).
function xorshift32Stream(seed, n) {
  let s = u32(seed);
  const masks = new Array(n);
  for (let i = 0; i < n; i++) {
    s = u32(s ^ (s << 13));
    s = u32(s ^ (s >>> 17));
    s = u32(s ^ (s << 5));
    masks[i] = s & 0xff;
  }
  return masks;
}

// seed = t3 ^ randmagic ^ t1 ^ t0 ^ nonce ^ room (six u32s of the 7A frame)
function seed7d(f) {
  return u32(f.t3 ^ f.randmagic ^ f.t1 ^ f.t0 ^ f.nonce ^ f.roomPad);
}

function scramble7d(payload, seed) {
  const masks = xorshift32Stream(seed, payload.length);
  const out = Buffer.from(payload);
  for (let i = 0; i < out.length; i++) out[i] ^= masks[i];
  return out;
}

// frame: [0x7d][u16le len][scrambled payload]
function build7DFrame(payload, frame7a) {
  const f = parse7A(frame7a);
  const seed = seed7d(f);
  const scr = scramble7d(payload, seed);
  const out = Buffer.alloc(3 + scr.length);
  out[0] = 0x7d;
  out.writeUInt16LE(scr.length, 1);
  scr.copy(out, 3);
  return out;
}

function decrypt7d(scrPayload, frame7a) {
  const f = parse7A(frame7a);
  return scramble7d(scrPayload, seed7d(f)).toString('utf8');
}

// ---------------- synthetic 7A builder (for the mock server / testing) ----------------
function buildSynthetic7A(rng, opts = {}) {
  const room = opts.room ?? Math.floor(rng() * 65535) + 1;
  const nonce = u32(Math.floor(rng() * 0x100000000));
  const rand24 = Math.floor(rng() * 0x1000000);
  const magic = opts.magic ?? 0x72;
  const table = opts.table ?? (() => {
    const t = [0, 1, 2, 3, 4, 5, 6];
    // shuffle
    for (let i = t.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [t[i], t[j]] = [t[j], t[i]]; }
    t.push(t[Math.floor(rng() * t.length)]); // one dup -> observed lengths 8/9
    return t;
  })();
  const t3 = 0xbccd0ca2;
  const t0 = u32(Math.floor(rng() * 0x100000000));
  const t1 = u32(Math.floor(rng() * 0x100000000));
  const t2 = u32(Math.floor(rng() * 0x100000000));
  const t4 = u32(Math.floor(rng() * 0x100000000));
  const p = Buffer.alloc(14 + table.length + 20);
  p[0] = opts.ver ?? 5;
  p.writeUInt16LE(room, 1);
  p.writeUInt32LE(nonce, 5);
  p.writeUInt32LE(u32((magic << 24) | rand24), 9);
  p[13] = table.length;
  table.forEach((v, i) => { p[14 + i] = v; });
  const b = 14 + table.length;
  p.writeUInt32LE(t0, b); p.writeUInt32LE(t1, b + 4); p.writeUInt32LE(t2, b + 8);
  p.writeUInt32LE(t3, b + 12); p.writeUInt32LE(t4, b + 16);
  return Buffer.concat([Buffer.from([0x7a]), p]);
}

// ---------------- selftests ----------------
function selftest() {
  const results = [];
  const check = (name, ok, detail) => {
    results.push({ name, ok, detail });
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  [' + detail + ']' : ''}`);
  };

  // base36 (P5: answerInt 3066703493 -> "1EPU3K5")
  check('base36(3066703493) == 1EPU3K5', base36Encode(3066703493) === '1EPU3K5', base36Encode(3066703493));
  check('base36(0) == 0', base36Encode(0) === '0');

  // stock SHA-256 rounds sanity (permuted=false must reproduce real SHA-256;
  // expected value computed with Node's own crypto module — no hand-typed constant)
  {
    const nodeCrypto = require('crypto');
    const msg = Buffer.from('abc');
    const block = Buffer.alloc(64);
    msg.copy(block, 0);
    block[msg.length] = 0x80;
    block.writeBigUInt64BE(BigInt(msg.length * 8), 56);
    const W = new Array(16);
    for (let j = 0; j < 16; j++) W[j] = block.readUInt32BE(j * 4);
    const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const out = compress256(IV, W, 'a');
    const digest = out.map(hex32).join('');
    const EXPECT = nodeCrypto.createHash('sha256').update('abc').digest('hex');
    check("schedule 'a' rounds == textbook SHA-256 (abc)", digest === EXPECT, digest);
  }

  // e2 camlan against live-captured P8 vector
  {
    // P8 (gota.io, 2026-12-14): ver 5, room 18748, nonce 0xf2f12497,
    // rand24|magic 0x72ac9d70, t3 0xbccd0ca2, t4 0xf5960249
    // -> digest adb642e364fe8e5bad590176f89fdb8b
    const p = Buffer.alloc(14 + 8 + 20);
    p[0] = 5;
    p.writeUInt16LE(18748, 1);
    p.writeUInt32LE(0xf2f12497, 5);
    p.writeUInt32LE(0x72ac9d70, 9);
    p[13] = 8;
    [0, 1, 2, 6, 5, 4, 3, 3].forEach((v, i) => { p[14 + i] = v; }); // table (irrelevant to e2)
    const b = 22;
    p.writeUInt32LE(0x11223344, b);      // t0 (irrelevant)
    p.writeUInt32LE(0x55667788, b + 4);   // t1 (irrelevant)
    p.writeUInt32LE(0x9aabbccd, b + 8);   // t2 (irrelevant)
    p.writeUInt32LE(0xbccd0ca2, b + 12);  // t3 fixed magic
    p.writeUInt32LE(0xf5960249, b + 16);  // t4
    const frame7a = Buffer.concat([Buffer.from([0x7a]), p]);
    const dA = e2Digest(frame7a, 'camlan', null, 'a');
    const dB = e2Digest(frame7a, 'camlan', null, 'b');
    const okA = dA === 'adb642e364fe8e5bad590176f89fdb8b';
    const okB = dB === 'adb642e364fe8e5bad590176f89fdb8b';
    check('e2 camlan == P8 live vector', okA || okB,
      `schedule a: ${dA}${okA ? ' MATCH' : ''} | schedule b: ${dB}${okB ? ' MATCH' : ''}`);
  }

  // LIVE capture golden vectors (gota.io, 2026-12-15, wss://213-245-254-51-ip.gota.io:1508)
  // 7A 42B challenge -> expected 7B answer + frame; e2 digest; 7d keystream.
  {
    const hex = '7a 05 c2 2d 00 00 9a db ad ca ac 14 d7 79 07 02 01 04 00 03 05 06 37 76 22 1e 43 3c 52 73 9d 35 40 47 a2 0c cd bc ed 1f c3 92'.replace(/\s+/g, '');
    const frame7a = Buffer.from(hex, 'hex');

    // 7B answer "1PI1K0Z" + full 19B frame
    const sol = solve7B(frame7a);
    check('LIVE 7B answer == 1PI1K0Z', sol.answer === '1PI1K0Z', sol.answer);
    const exp = '7b05c22d00009adbadca0700315049314b305a';
    check('LIVE 7B frame bytes exact', build7BFrame(frame7a).toString('hex') === exp);

    // e2 digest (camlan)
    const d2 = e2Digest(frame7a, 'camlan');
    check('LIVE e2 digest == dedcdd4bfc5743d4bad15251d3f2b443', d2 === 'dedcdd4bfc5743d4bad15251d3f2b443', d2);

    // e2 capture framing: [e2][01][00][32hex][00] = 36B
    const e2f = buildE2Frame(d2, 'capture');
    check('LIVE e2 frame style capture (36B, 01 00 .. 00)',
      e2f.length === 36 && e2f[0] === 0xe2 && e2f[1] === 0x01 && e2f[2] === 0x00 && e2f[35] === 0x00);

    // 7d: seed + first bytes of the real scrambled payload decrypt to the real JSON
    const d7 = Buffer.from('7d 35 02 18 6c 05 69 8b 2f 42 72 62 8b 57 29 eb 93 1d 17 02 74 4e 21 44 67 ba 39 9e b1 e6 bd d9 16 ea bd 86 86 8b 7a da 5e ef d8 a1 46 70 01 e3 b9 da 7d ee 38 81 09 c0 21 2f 04 f2 10 67 8f 9b'.replace(/\s+/g, ''), 'hex');
    const okLen7d = d7.readUInt16LE(1) === 565; // 3 + 565 = 568B total
    check('LIVE 7d framing len==565 (total 568B)', okLen7d);
    const payload = d7.subarray(3);
    const masks = xorshift32Stream(seed7d(parse7A(frame7a)), payload.length);
    const dec = Buffer.alloc(payload.length);
    for (let i = 0; i < payload.length; i++) dec[i] = payload[i] ^ masks[i];
    const ok7d = dec.toString('latin1').startsWith('{"tv":5,"el":0,"hv":0,"pf":"Win32","mx":"v5|');
    check('LIVE 7d keystream decrypts real fingerprint', ok7d, JSON.stringify(dec.toString('latin1').slice(0, 40)));
  }

  // LIVE capture golden vectors #2 (gota.io 2026-12-16, wss://213-245-254-51-ip.gota.io:1505,
  // spectate join). Third independent live session for the crypto chain.
  {
    const in7a = Buffer.from('7a052c04000054d35568e2d6ab7c09060003010502040506cfa9e56787c917ec81ba77dba20ccdbce7d5e7ff', 'hex');
    const exp7b = '7b052c04000054d3556807003156563352584a';
    const expE2 = 'e20100303564636530636234303437333038393436626463336637623430666564323900';
    const in7d = Buffer.from('7d2e02dceed7479ff48c2b15f0064d465f825ec56be3e9a2703af0544f6015b506994baa96e2425cabe76bb3fb4b310c569c7efd98828f0676564d57c36f761b9bb0b09809eab2cd645c6d8d1d3c0fbaa26a298f1e6c941719e544c829ea1aa4786bb261aa9675941089304686bff15295575409ce6c51640bce618fa665a204e8b2edb1f22c187c2a56c6d48fe5ff02fc02d6c9f9b429236bc97c52bb47bb137bda74ccfcca25848e896a8fa9bcec8391fe550b2eb9af9983c3203068b66118e061e82bc0b42fe39fd430e0740ad1c36833bd4328c282b148694a49c4913a07089021b2ee99d62f5f5a32d447a66c7af18772f1350593ee6a75ee68565ff9f9c3500f14ed1683202bf7083b5a6395aa93b89aa286694d68f072a3914a1391d691f822c16ae16e301b8c470dce7352077b63d7de850cda60ec148c05a9a83dbfbfcbcbc609682c036f50f953e4ce4a6effcda82faa547171b9dc8b955554eb3b7ec3686be8041a3645ff44be4e1e3327c1a7ce8bd05cb16a9e22bacae35649aae43e2b59cc255648dc6f1ba1da24429d2de1c808bee04f398e727d7175cc9f886640bd2d69ce856fcbaf58087fcb755426ee042cc1f547bfa130d86677ac8620e2212a2054cf2870a56cfd4ca19502bd0998d77fec69ae97fb1e3d70f7ca1d32f7819fcf32e895604c6569b68c0705cee5f8ba8f133347e3c3bbbd09b2f742d259d2782885f3caea4d8ed6aa7969a9f50bd3a305268f15f2b103cc6dd5b09bd5ec1c531b5d476eb9028f270192693a4a11', 'hex');
    const in7e = Buffer.from('7e37763a357c683a314a364c3347397c663a307c733a31314e394659467c703a4556335a59367c713a314737524541597c723a52505833525a', 'hex');

    const sol = solve7B(in7a);
    check('LIVE2 7B answer == 1VV3RXJ', sol.answer === '1VV3RXJ', sol.answer);
    check('LIVE2 7B frame byte-exact', build7BFrame(in7a).toString('hex') === exp7b);

    const d = e2Digest(in7a, 'camlan');
    check('LIVE2 e2 digest == 05dce0cb4047308946bdc3f7b40fed29', d === '05dce0cb4047308946bdc3f7b40fed29', d);
    check('LIVE2 e2 frame byte-exact', buildE2Frame(d, 'capture').toString('hex') === expE2);

    // 7d: full 558B payload decrypts to valid JSON with the session-bound salt
    check('LIVE2 7d frame is 561B (558B payload)', in7d.length === 561 && in7d.readUInt16LE(1) === 558);
    const json = decrypt7d(in7d.subarray(3), in7a);
    let fp2 = null;
    try { fp2 = JSON.parse(json); } catch (e) { /* flagged below */ }
    check('LIVE2 7d decrypts to valid JSON (558B)', !!fp2, json.slice(0, 60));
    if (fp2) {
      const f = parse7A(in7a);
      check('LIVE2 7d salt == t3 of the 7A (signed)', fp2.salt === (f.t3 | 0), `${fp2.salt} vs ${f.t3 | 0}`);
      check('LIVE2 7d salt == -1127412574', fp2.salt === -1127412574);
      check('LIVE2 7d checksumRef == "6F"', fp2.checksumRef === '6F');
      check('LIVE2 7d b2 == "1NZ420R.0"', fp2.b2 === '1NZ420R.0');
      check('LIVE2 7d mx == v5|LJWGR6|NTMHCP|268Q|1BLA12W', fp2.mx === 'v5|LJWGR6|NTMHCP|268Q|1BLA12W', fp2.mx);
      check('LIVE2 7d ti == {l:131,c:38535}', fp2.ti && fp2.ti.l === 131 && fp2.ti.c === 38535);
      // 7e: s == base36(fnv1a(mx)) — the server-verifiable pair
      const s = base36Encode(fnv1a32(fp2.mx));
      check('LIVE2 7e.s == base36(fnv1a32(mx)) == 11N9FYF', s === '11N9FYF', s);
      check('LIVE2 7e frame matches capture (len byte + payload)',
        in7e[0] === 0x7e && in7e[1] === in7e.length - 2 && in7e.subarray(2).toString('ascii').includes(`s:${s}`));
      // P7 std cross-check (different build, different machine — same rule)
      check('P7-std 7e.s == 6BA007 == base36(fnv1a32(mx))',
        base36Encode(fnv1a32('v5|8UB38F|7NNJXL|269Y|1BLA12W')) === '6BA007');
    }
  }

  // 7d roundtrip
  {
    const rng = mulberry32(1234);
    const frame = buildSynthetic7A(rng);
    const payload = Buffer.from(JSON.stringify({ hello: 'gota', n: 42 }));
    const enc = build7DFrame(payload, frame);
    check('7d frame opcode+len', enc[0] === 0x7d && enc.readUInt16LE(1) === payload.length);
    const body = enc.subarray(3);
    const dec = JSON.parse(decrypt7d(body, frame));
    check('7d roundtrip', dec.hello === 'gota' && dec.n === 42, decrypt7d(body, frame));
  }

  // 7B solver: deterministic on a synthetic frame; missing-value chain exercised
  {
    const rng = mulberry32(99);
    const frame = buildSynthetic7A(rng, { table: [1, 3, 5] }); // 0,2,4,6 missing
    const a = solve7B(frame).answer;
    const b = solve7B(frame).answer;
    check('7B deterministic + missing-chain runs', a === b && /^[0-9A-Z]{1,7}$/.test(a), a);
  }

  // camlan key length
  check('camlan key is 128B', Buffer.from(CAMLAN_KEY_HEX, 'hex').length === 128);

  const failed = results.filter(r => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  if (failed) process.exitCode = 1;
  return failed === 0;
}

// ---------------- CLI ----------------
function cli(argv) {
  const cmd = argv[0] || 'selftest';
  if (cmd === 'selftest') return selftest();
  if (cmd === 'solve' && argv[1]) {
    const frame = Buffer.from(argv[1].replace(/\s+/g, ''), 'hex');
    const r = solve7B(frame);
    console.log(JSON.stringify({
      answer: r.answer, answerInt: r.answerInt, ver: r.ver, room: r.room, nonce: hex32(r.nonce),
      randmagic: hex32(r.randmagic), table: r.table,
      t0: hex32(r.t0), t1: hex32(r.t1), t2: hex32(r.t2), t3: hex32(r.t3), t4: hex32(r.t4),
    }, null, 2));
    return true;
  }
  if (cmd === 'e2' && argv[1]) {
    const frame = Buffer.from(argv[1].replace(/\s+/g, ''), 'hex');
    const profile = argv[2] === 'std' ? 'std' : 'camlan';
    let stdKeys = null;
    try {
      const cfg = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, '..', 'config.json'), 'utf8'));
      stdKeys = cfg.stdKeys || null;
    } catch { /* config optional */ }
    try {
      console.log(`${profile}: ${e2Digest(frame, profile, stdKeys)}`);
    } catch (e) {
      console.log(`${profile}: ERROR ${e.message}`);
      process.exitCode = 1;
    }
    return true;
  }
  if (cmd === 'decrypt7d' && argv[1] && argv[2]) {
    const frame = Buffer.from(argv[1].replace(/\s+/g, ''), 'hex');
    const blob = Buffer.from(argv[2].replace(/\s+/g, ''), 'hex');
    console.log(decrypt7d(blob, frame));
    return true;
  }
  console.error('usage: node lib/crypto.js selftest | solve <7a-hex> | e2 <7a-hex> [camlan|std] | decrypt7d <7a-hex> <blob-hex>');
  process.exitCode = 2;
  return false;
}

module.exports = {
  parse7A, solve7B, build7BFrame, base36Encode,
  e2Digest, buildE2Frame,
  build7DFrame, decrypt7d, seed7d, scramble7d, xorshift32Stream,
  buildSynthetic7A, mulberry32, hex32, fnv1a32, selftest,
  cli, // so `node server.js selftest|solve|e2` works as documented
};

if (require.main === module) cli(process.argv.slice(2));
