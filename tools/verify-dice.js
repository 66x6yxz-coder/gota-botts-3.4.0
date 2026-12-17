#!/usr/bin/env node
'use strict';
/*
 * tools/verify-dice.js — verify the CRACKED challenge-dice derivation.
 *
 * THE CRACK (2026-12-17, session 6): the "session dice" are not client
 * randoms — the server ISSUES them inside the 7A challenge and verifies
 * every one. That was the 1008 "Invalid session" kick, 27-31ms after 7e,
 * for every bot version <= 3.3.4 (replayed dice = another connection's
 * challenge; rolled dice = a challenge the server never issued).
 *
 *   t           = answerInt              (the 7B answer integer)
 *   pRaw        = roomPad ^ nonce
 *   qRaw        = t0 ^ t1
 *   rRaw        = randmagic ^ t3         (NOT a µs uptime — old misreading)
 *   B           = t4
 *   checksumRef = base36(t4 & 0xff)
 *   b2          = base36(fnv("5\x1f"+bt+"\x1f3167554722\x1f"+dec(B)+"\x1f0\x1f"+s)) + ".0"
 *   h/p/q/r     = base36(fnv(...)) chains over bt and the raws (see lib/fp.js)
 *
 * Verified byte-exact (full 7e + b2 + checksumRef + salt) on 4 independent
 * live browser joins.
 *
 * Usage:
 *   node tools/verify-dice.js                    run the live-vector checks
 *   node tools/verify-dice.js <7aHex> <mx>       print the dice + full 7e
 *                                                the bot must send for that
 *                                                challenge (e.g. the "7A raw:"
 *                                                line from the bot log + the
 *                                                armed browser mx)
 */
process.chdir(require('path').join(__dirname, '..'));
const { fnv1a32, base36Encode, solve7B, parse7A } = require('../lib/crypto');

const b36 = (x) => base36Encode(x >>> 0);

function diceFrom7A(frame7a) {
  const f = parse7A(frame7a);
  const { answerInt } = solve7B(frame7a);
  return {
    f,
    t: answerInt >>> 0,
    pRaw: (f.roomPad ^ f.nonce) >>> 0,
    qRaw: (f.t0 ^ f.t1) >>> 0,
    rRaw: (f.randmagic ^ f.t3) >>> 0,
    bRaw: f.t4 >>> 0,
    checksumRef: b36(f.t4 & 0xff),
  };
}

function buildSevenE(mx, dice) {
  const s = b36(fnv1a32(mx));
  const bt = b36(dice.t);
  const h = b36(fnv1a32(`v5|t${bt}|f0|s${s}`));
  const p = b36(fnv1a32(`p|${bt}|${dice.pRaw >>> 0}`));
  const q = b36(fnv1a32(`q|${bt}|${dice.qRaw >>> 0}`));
  const r = b36(fnv1a32(`r|${bt}|${dice.rRaw >>> 0}`));
  const b2 = `${b36(fnv1a32(`5\x1f${bt}\x1f3167554722\x1f${dice.bRaw >>> 0}\x1f0\x1f${s}`))}.0`;
  return { s, bt, b2, sevenE: `v:5|h:${h}|f:0|s:${s}|p:${p}|q:${q}|r:${r}` };
}

// ---- live vectors: (7A hex, mx, the 7e the real browser sent) ----
const LIVE = [
  ['7a055b0300007d17ee300f20c5800904020500060103030045e07b7529532841bae7001aa20ccdbcdf523405',
   'v5|ZYY2XZ|NTMHCP|268Q|1BLA12W',
   'v:5|h:HAVQSB|f:0|s:OZN06Z|p:1WXKAF5|q:1DVNA1V|r:CWPCO6'],
  ['7a055d0300004308d2dec66ec580080004060103020500630f54c1e9653242be123c0ba20ccdbceefc7a35',
   'v5|ZYY2XZ|NTMHCP|268Q|1BLA12W',
   'v:5|h:Z72ZKA|f:0|s:OZN06Z|p:1TUWAVE|q:1M3D89A|r:VDZ0SV'],
  ['7a0597010000105b29289cdfc580070304050100020693a9aa5429dff0c7f8dc96f4a20ccdbc63ca2e91',
   'v5|ZYY2XZ|NTMHCP|268Q|1BLA12W',
   'v:5|h:1KKV7CC|f:0|s:OZN06Z|p:RYWXU0|q:1B4KPZ5|r:N5OALY'],
  ['7a052c04000054d35568e2d6ab7c09060003010502040506cfa9e56787c917ec81ba77dba20ccdbce7d5e7ff',
   'v5|LJWGR6|NTMHCP|268Q|1BLA12W',
   'v:5|h:1J6L3G9|f:0|s:11N9FYF|p:EV3ZY6|q:1G7REAY|r:RPX3RZ'],
];

if (process.argv.length >= 4) {
  const frame7a = Buffer.from(process.argv[2].replace(/\s+/g, ''), 'hex');
  const mx = process.argv[3];
  const dice = diceFrom7A(frame7a);
  const out = buildSevenE(mx, dice);
  console.log('challenge dice (ALL derived from this 7A):');
  console.log(`  t (answerInt) = ${dice.t}   bt = ${out.bt}`);
  console.log(`  pRaw = ${dice.pRaw}   qRaw = ${dice.qRaw}`);
  console.log(`  rRaw = ${dice.rRaw}   B = ${dice.bRaw}`);
  console.log(`  checksumRef = ${dice.checksumRef}   salt = ${dice.f.t3 | 0}   s = ${out.s}`);
  console.log('\n7e the bot MUST send for this challenge:');
  console.log(`  ${out.sevenE}`);
  console.log(`\n7d fields: b2 = ${out.b2}  checksumRef = ${dice.checksumRef}`);
  process.exit(0);
}

let ok = true;
const check = (name, cond, extra) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  (' + extra + ')' : ''}`);
  if (!cond) ok = false;
};
for (const [i, [a7, mx, want]] of LIVE.entries()) {
  const dice = diceFrom7A(Buffer.from(a7, 'hex'));
  const got = buildSevenE(mx, dice).sevenE;
  check(`live vector ${i}: full browser 7e reproduced from the 7A`, got === want, got);
  check(`live vector ${i}: checksumRef = b36(t4 & 0xff)`,
    ['67', '6M', '2R', '6F'][i] === dice.checksumRef, dice.checksumRef);
}
console.log(ok ? '\nALL DICE CHECKS PASSED' : '\nSOME CHECKS FAILED');
process.exit(ok ? 0 : 1);
