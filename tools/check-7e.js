#!/usr/bin/env node
'use strict';
/*
 * tools/check-7e.js — self-test for the cracked 7E generator (2026-12-17).
 *
 * Ground truth = (a) the instrumented-wasm probe dumps (Firefox 162 +
 * Chrome 159 on the same machine, gota-probe-dump.json / gota-probe-dump (1).json)
 * and (b) FOUR live browser joins (7A + 7e + 7d) whose full 7e must be
 * reproduced from the 7A ALONE — the challenge-dice crack:
 *   t = answerInt, pRaw = roomPad^nonce, qRaw = t0^t1, rRaw = randmagic^t3,
 *   B = t4, checksumRef = base36(t4 & 0xff)
 *
 * Run:  node tools/check-7e.js
 */
process.chdir(require('path').join(__dirname, '..'));

const { buildSessionFingerprint, getOrCreateIdentity, dqForTz, clearSessionDice, DEFAULT_SESSION_TTL_MS, freshDice, sevenEFor, b2For } = require('../lib/fp');
const { fnv1a32, base36Encode } = require('../lib/crypto');
const { fingerprint7EPacket } = require('../lib/packets');

let ok = true;
const check = (name, cond, extra) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? `  (${extra})` : ''}`);
  if (!cond) ok = false;
};

/* ── 1. component FNV hashes (straight from the f177/f121 rings) ────────── */
check('FNV(UA Firefox) == 8WI8AY', fnv1a32('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0') === 538327690);
check('FNV(UA Chrome)  == MXHK95', fnv1a32('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36') === 1386502601);
check('FNV("en-US")    == 191JR7D', fnv1a32('en-US') === 2723579257);
check('FNV("Win32")    == 1P9ZQC', fnv1a32('Win32') === 102922788);
check('FNV("{}")       == NF0RVP', fnv1a32('{}') === 1415952421);
check('FNV(tz Berlin)  & 0xFFFF == 50577', (fnv1a32('Europe/Berlin|-60') & 0xFFFF) === 50577);
check('base36(50577)   == "130X"', base36Encode(50577) === '130X');

/* ── 2. FULL 7e reconstruction — Firefox probe (2026-12-17T05:16) ────────
 * mx  = v5|E1NPOG|1NEUFU8|1QHG|1BLA12W   (f177 ring i=25)
 * t   = 3347794681  pRaw = 1438293040  qRaw = 2824000190  rRaw = 1050875685
 * expected wire fields (f121 ring): s=KWBA6T h=14OYU2F p=UODP2K q=13HQOX3 r=JM5R8V
 * expected b2 preimage hash (f121 ring i=11): IB7E5O
 */
const FF = {
  mx: 'v5|E1NPOG|1NEUFU8|1QHG|1BLA12W',
  t: 3347794681, pRaw: 1438293040, qRaw: 2824000190, rRaw: 1050875685, bRaw: 656732721,
  s: 'KWBA6T', h: '14OYU2F', p: 'UODP2K', q: '13HQOX3', r: 'JM5R8V', b2: 'IB7E5O.0',
};
/* ── Chrome probe (2026-12-17T05:18) ─────────────────────────────────────── */
const CH = {
  mx: 'v5|1VFQCXT|Y40UPL|268A|1BLA12W',
  t: 3579646531, pRaw: 2483211297, qRaw: 4048704322, rRaw: 1052579179, bRaw: 1070781832,
  s: '704F6E', h: '1MHA53L', p: '1IUGU76', q: 'LXGQZG', r: '58UK21', b2: '1RWXK7I.0',
};

for (const [name, P] of [['Firefox', FF], ['Chrome', CH]]) {
  const s = base36Encode(fnv1a32(P.mx));
  check(`${name}: s == ${P.s}`, s === P.s, s);
  const bt = base36Encode(P.t);
  const core = `v5|t${bt}|f0|s${s}`;
  check(`${name}: core hash h == ${P.h}`, base36Encode(fnv1a32(core)) === P.h, core);
  check(`${name}: p == ${P.p}`, base36Encode(fnv1a32(`p|${bt}|${P.pRaw}`)) === P.p);
  check(`${name}: q == ${P.q}`, base36Encode(fnv1a32(`q|${bt}|${P.qRaw}`)) === P.q);
  check(`${name}: r == ${P.r}`, base36Encode(fnv1a32(`r|${bt}|${P.rRaw}`)) === P.r);
  const b2 = `${base36Encode(fnv1a32(`5\x1f${bt}\x1f3167554722\x1f${P.bRaw}\x1f0\x1f${s}`))}.0`;
  check(`${name}: b2 == ${P.b2}`, b2 === P.b2, b2);
  const sevenE = `v:5|h:${base36Encode(fnv1a32(core))}|f:0|s:${s}|p:${base36Encode(fnv1a32(`p|${bt}|${P.pRaw}`))}|q:${base36Encode(fnv1a32(`q|${bt}|${P.qRaw}`))}|r:${base36Encode(fnv1a32(`r|${bt}|${P.rRaw}`))}`;
  check(`${name}: full 7e assembles`, sevenE.startsWith('v:5|h:') && sevenE.length >= 45 && sevenE.length <= 60, `${sevenE.length}B`);
}

/* ── 3. wire format + CHALLENGE-bound dice (the 2026-12-17 crack) ───── */
{
  // minimal but well-formed 7A: ver=5, tblN=0, t3 = 0xBCCD0CA2 magic,
  // t4 from a real capture (low byte >= 36 keeps checksumRef 2 chars)
  const fake7A = Buffer.alloc(35);
  fake7A[0] = 0x7a; fake7A[1] = 5;
  fake7A.writeUInt32LE(0x11111111, 6);   // nonce
  fake7A.writeUInt32LE(0xBCCD0CA2, 27); // t3 magic
  fake7A.writeUInt32LE(0x053452DF, 31); // t4 (real caps value → checksumRef "67")
  const id = getOrCreateIdentity(97, { identityFile: '/tmp/check-7e-ids.json' });
  const fp = buildSessionFingerprint(id, fake7A, { profile: 'camlan' });
  const pkt = fingerprint7EPacket(fp.sevenE);
  check('7e wire: [0x7e][len][payload]', pkt[0] === 0x7e && pkt[1] === fp.sevenE.length && pkt.slice(2).toString('ascii') === fp.sevenE, `${pkt.length}B`);
  check('7e wire: payload shape', /^v:5\|h:[0-9A-Z]{5,7}\|f:0\|s:[0-9A-Z]{5,7}\|p:[0-9A-Z]{5,7}\|q:[0-9A-Z]{5,7}\|r:[0-9A-Z]{5,7}$/.test(fp.sevenE), fp.sevenE);
  const j = JSON.parse(fp.json);
  check('7d.salt == -1127412574 (t3 magic, signed)', j.salt === -1127412574, String(j.salt));
  check('7d.dq == "130X" (derived from tz)', j.dq === '130X', j.dq);
  check('7d.b2 shape: 7 base36 chars + ".0"', /^[0-9A-Z]{6,7}\.0$/.test(j.b2), j.b2);
  check('7d.checksumRef: 2 base36 chars in the observed 49..238 range', /^[0-9A-Z]{2}$/.test(j.checksumRef) && parseInt(j.checksumRef, 36) >= 49 && parseInt(j.checksumRef, 36) <= 238, `${j.checksumRef} (${parseInt(j.checksumRef, 36)})`);
  const s = base36Encode(fnv1a32(fp.mx));
  check('7e.s == base36(fnv(mx)) — the 7d↔7e tie', fp.sevenE.includes(`s:${s}`));
  // the b2 tie: b2 must hash the SAME t that built h/p/q/r
  const m = /\|h:([0-9A-Z]+)\|/.exec(fp.sevenE);
  check('7e.h recomputes from mx+t (b2 tie intact)', m && m[1] === base36Encode(fnv1a32(`v5|t${base36Encode(fp.diceT)}|f0|s${s}`)), m && m[1]);
  check('7d.b2 recomputes from the same dice (t+B+s preimage)', j.b2 === b2For({ t: fp.diceT, bRaw: fp.diceB }, s), j.b2);
  // ── THE fix under test: dice are CHALLENGE-BOUND — forced by each 7A.
  // Same challenge → identical 7e; different challenge → different 7e.
  const fp2 = buildSessionFingerprint(id, fake7A, { profile: 'camlan' });
  const j2 = JSON.parse(fp2.json);
  check('machine identity stable across connections (mx/vp/dq/s)', fp.mx === fp2.mx && j.fp.bm.vp === j2.fp.bm.vp && j2.dq === '130X');
  check('same 7A → IDENTICAL 7e/b2/checksumRef (dice are deterministic)', fp.sevenE === fp2.sevenE && fp.diceT === fp2.diceT && j.b2 === j2.b2);
  const fake7B = Buffer.from(fake7A);
  fake7B.writeUInt32LE(0x22222222, 6);   // a different nonce → different answerInt
  fake7B.writeUInt32LE(0x912ECA63, 31); // and a different t4 → different cr
  const fp3 = buildSessionFingerprint(id, fake7B, { profile: 'camlan' });
  const j3 = JSON.parse(fp3.json);
  check('different 7A → different 7e/b2/checksumRef (dice follow the challenge)', fp3.sevenE !== fp.sevenE && fp.diceT !== fp3.diceT && j3.b2 !== j.b2 && j3.checksumRef !== j.checksumRef, `h ${/\|h:([0-9A-Z]+)/.exec(fp.sevenE)[1]} → ${/\|h:([0-9A-Z]+)/.exec(fp3.sevenE)[1]}`);
  // ── 4. identity-donor mode (--clone): browser machine fields + OUR 7A's dice ──
  const donor = { blob: JSON.parse(fp.json), sevenE: fp.sevenE };
  const d1 = buildSessionFingerprint(id, fake7A, { profile: 'camlan', browserFP: donor });
  const d2 = buildSessionFingerprint(id, fake7B, { profile: 'camlan', browserFP: donor });
  const jd = JSON.parse(d1.json), jd2 = JSON.parse(d2.json);
  check('donor: machine fields verbatim (mx/fp/ti/dq/salt)', d1.mx === donor.blob.mx && JSON.stringify(jd.fp) === JSON.stringify(donor.blob.fp) && JSON.stringify(jd.ti) === JSON.stringify(donor.blob.ti) && jd.dq === donor.blob.dq);
  check('donor: s tie intact (== base36(fnv(browser mx)))', d1.sevenE.includes(`s:${base36Encode(fnv1a32(donor.blob.mx))}`));
  check('donor: SAME challenge → same 7e (challenge-bound, not random)', d1.sevenE === donor.sevenE, d1.sevenE);
  check('donor: different challenge → different 7e (never a cross-connection replay)', d2.sevenE !== donor.sevenE && d2.sevenE !== d1.sevenE);
  check('donor: b2/checksumRef re-derived per challenge', jd2.b2 !== jd.b2 && jd2.checksumRef !== jd.checksumRef, `${jd.checksumRef} vs ${jd2.checksumRef}`);
  check('donor: b2 ties to the dice + browser s', jd.b2 === b2For({ t: d1.diceT, bRaw: d1.diceB }, base36Encode(fnv1a32(donor.blob.mx))), jd.b2);
  check('donor: cloned flag set (bot log labels it)', d1.cloned === true && d2.cloned === true);

  /* ── 5. LIVE END-TO-END: the donor path reproduces the REAL browser's 7e
   * byte-exact from that join's own 7A + mx (4 independent live joins —
   * this is the crack that ended the 1008 "Invalid session"). ───────── */
  const LIVE_DICE = [
    ['7a055b0300007d17ee300f20c5800904020500060103030045e07b7529532841bae7001aa20ccdbcdf523405',
     'v5|ZYY2XZ|NTMHCP|268Q|1BLA12W',
     'v:5|h:HAVQSB|f:0|s:OZN06Z|p:1WXKAF5|q:1DVNA1V|r:CWPCO6', '67'],
    ['7a055d0300004308d2dec66ec580080004060103020500630f54c1e9653242be123c0ba20ccdbceefc7a35',
     'v5|ZYY2XZ|NTMHCP|268Q|1BLA12W',
     'v:5|h:Z72ZKA|f:0|s:OZN06Z|p:1TUWAVE|q:1M3D89A|r:VDZ0SV', '6M'],
    ['7a0597010000105b29289cdfc580070304050100020693a9aa5429dff0c7f8dc96f4a20ccdbc63ca2e91',
     'v5|ZYY2XZ|NTMHCP|268Q|1BLA12W',
     'v:5|h:1KKV7CC|f:0|s:OZN06Z|p:RYWXU0|q:1B4KPZ5|r:N5OALY', '2R'],
    ['7a052c04000054d35568e2d6ab7c09060003010502040506cfa9e56787c917ec81ba77dba20ccdbce7d5e7ff',
     'v5|LJWGR6|NTMHCP|268Q|1BLA12W',
     'v:5|h:1J6L3G9|f:0|s:11N9FYF|p:EV3ZY6|q:1G7REAY|r:RPX3RZ', '6F'],
  ];
  for (const [i, [a7, mx, want, cr]] of LIVE_DICE.entries()) {
    const dl = buildSessionFingerprint(id, Buffer.from(a7, 'hex'), { profile: 'camlan', browserFP: { blob: { mx } } });
    const jl = JSON.parse(dl.json);
    check(`live vector ${i}: donor path reproduces the browser's actual 7e byte-exact`, dl.sevenE === want, dl.sevenE);
    check(`live vector ${i}: checksumRef = base36(t4 & 0xff)`, jl.checksumRef === cr, jl.checksumRef);
  }
  finish();
}

function finish() {
  try { require('fs').unlinkSync('/tmp/check-7e-ids.json'); } catch { /* ok */ }
  console.log(ok ? '\nALL 7E CHECKS PASSED — generator matches the real client bit-for-bit' : '\nSOME CHECKS FAILED');
  process.exit(ok ? 0 : 1);
}
