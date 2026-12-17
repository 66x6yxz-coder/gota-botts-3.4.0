'use strict';
/*
 * lib/fp.js — per-bot identity + the 7d fingerprint blob and the 7e string.
 *
 * ════════════════════════════════════════════════════════════════════════
 *  THE 7E IS FULLY CRACKED (2026-12-17, session 5)
 * ════════════════════════════════════════════════════════════════════════
 *  Method: instrumented-wasm probe (f177/f121 rings) on the real camlan
 *  client, run in Firefox + Chrome on the same machine, cross-validated
 *  against 3 live captures — 28/28 values bit-exact.
 *
 *  The client (wasm f73 = the 7E builder) rolls the dice FRESH ON EVERY JOIN
 *  (caps.jsonl ground truth, 2026-12-17: three browser joins — byte-identical
 *  mx/s/vp/scr/cv/au/ft/hc/dm/dq/ti, but h/p/q/r/b2/checksumRef DIFFERENT
 *  on every single join; same again in the 2026-12-17 07:23/07:24 session).
 *  The h/p/q/r/b2/checksumRef commitments are therefore SINGLE-USE SESSION
 *  TOKENS: the server registries them on receipt and 1008-"Invalid session"
 *  kicks any connection that presents a burned set — which is exactly what
 *  every --replay7e / verbatim-7e-clone attempt ever did. Never replay them:
 *
 *  THE DICE ARE SERVER-ISSUED (cracked 2026-12-17, session 6 — this was the
 *  1008 "Invalid session" all along, 27-31ms after the 7e): the server
 *  issues them INSIDE the 7A challenge and recomputes every one. The wasm
 *  probe saw the 7E builder's inputs and guessed "client-random"; they are
 *  all simple functions of the current challenge:
 *
 *    t    = answerInt              (= the 7B answer integer!)
 *    pRaw = roomPad ^ nonce
 *    qRaw = t0 ^ t1
 *    rRaw = randmagic ^ t3         (looks like a µs uptime — it isn't)
 *    B    = t4                      (feeds b2)
 *    checksumRef = base36(t4 & 0xff)
 *  Verified byte-exact (full 7e + b2 + checksumRef + salt) on 4 independent
 *  live browser joins (tools/verify-dice.js).
 *
 *    s    = base36( FNV1a32(mx) )                         [7d.mx ↔ 7e.s tie]
 *    core = "v5|t" + b36(t) + "|f0|s" + s
 *    h    = base36( FNV1a32(core) )
 *    p    = base36( FNV1a32("p|" + b36(t) + "|" + dec(pRaw)) )
 *    q    = base36( FNV1a32("q|" + b36(t) + "|" + dec(qRaw)) )
 *    r    = base36( FNV1a32("r|" + b36(t) + "|" + dec(rRaw)) )
 *    7e   = "v:5|h:"+h+"|f:0|s:"+s+"|p:"+p+"|q:"+q+"|r:"+r
 *    wire = [0x7e][u8 len][7e]
 *
 *    b2   = base36( FNV1a32("5\x1f"+b36(t)+"\x1f3167554722\x1f"+dec(B)
 *                         +"\x1f0\x1f"+s) ) + ".0"       [7d ↔ 7e tie via t,s]
 *    dq   = base36( FNV1a32(tz) & 0xFFFF )   ("Europe/Berlin|-60" → "130X")
 *           — verified live: every capture on this machine sent dq="130X"
 *
 *  FNV1a32 = FNV-1a-32 over the string's chars (UTF-16 code units;
 *  ASCII inputs == bytes). b36 = uppercase base36, no padding.
 *  "3167554722" = 0xBCCD0CA2 = the t3 challenge magic (a fixed constant).
 *
 *  Server-verifiable ties: s↔mx, dq↔tz, b2↔(t,B,s)↔7e(h,p,q,r) — the bot now
 *  satisfies ALL of them by construction, with fresh per-session values.
 * ════════════════════════════════════════════════════════════════════════
 *
 *  7d JSON (camlan build, key order matters — match it):
 *     {"tv":5,"el":0,"hv":0,"pf":"Win32","mx":"v5|AAAAAA|BBBBBB|26CC|MMMMMMM",
 *      "fp":{"bm":{"ua":"<65 chars>#HHHHHH","lg":"en-US","ls":"en-US","pf":"Win32",
 *      "hc":8,"dm":8,"scr":"WxH/WxH/24/24@scale","vp":"WxH/W2xH2","tz":"…|…","ck":1,
 *      "pg":"7:Microsoft #1PSW3NO|PDF Viewer|CNOPmyC~7:EB8DJH:LKPPHK","css":"webkit",
 *      "wg":"v:Brave|r:Brave"},"cv":"cHHHHHH","au":"aHHHHHH","ft":"fMMMMMMM"},
 *      "ti":{"l":131,"c":38535},"dq":"130X","salt":-1127412574,
 *      "checksumRef":"6F","b2":"1NZ420R.0"}
 *
 *   ★ salt == t3 of the CURRENT 7A challenge as SIGNED i32 (0xBCCD0CA2 →
 *     -1127412574 — t3 is a fixed magic, so this is constant in practice).
 *   ★ ti {l:131,c:38535} client-build constant — sent verbatim.
 *   ★ pg / ua(65+#hash) / css / wg: shared Windows-Chrome/Brave constants —
 *     sent verbatim (randomizing them is what got the v3.0 bots flagged).
 *   ★ mx parts, vp, scr, hc/dm, tz, cv/au: per-bot IDENTITY (cached profile).
 *   ★ t/pRaw/qRaw/rRaw/B + checksumRef: CHALLENGE DICE — derived from THIS
 *     connection's own 7A (freshDice(frame7a)). Replaying another
 *     connection's dice OR rolling randoms = 1008 "Invalid session" —
 *     which is what killed every version <= 3.3.4. Not cacheable, not
 *     random: forced by the challenge (the old TTL cache is a pass-through).
 *   ★ rRaw = randmagic ^ t3 (the old "uptime" reading was a range
 *     coincidence); checksumRef = base36(t4 & 0xff) — both challenge-bound.
 *   ★ opts.seveneOverride {h,p,q,r} (--replay7e diagnostic only — burned
 *     tokens by definition; expect the 1008.
 *   ★ --clone is now an IDENTITY DONOR: the browser's machine fields
 *     (mx/fp/ti/dq/salt) verbatim + OUR fresh dice (b2/checksumRef/7e
 *     rebuilt). The bot is then fingerprint-wise a second tab of the same
 *     machine — which multi-tab play legitimizes.
 */

const { mulberry32, base36Encode, fnv1a32, parse7A, solve7B } = require('./crypto');

const NAME_POOL = [
  'kayzen', 'M1LO', 'drift', 'nova', 'ziggy', 'rektless', 'sn0w', 'pixl',
  'toast', 'venom', 'l1nx', 'mango', 'echo', 'prowl', 'storm', 'jax',
  'yuki', 'breeze', 'orbit', 'lynx', 'quix', 'nyx', 'vex', 'ramen',
  'wolfe', 'kira', 'dax', 'onyx', 'falk', 'rin', 'zephyr', 'coda',
  'arcan', 'kito', 'mika', 'sable', 'trax', 'juno', 'kael', 'n0va',
];

const UA_POOL = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
];

const SCREEN_POOL = [
  '1920x1080/1920x1080/24/24@1',
  '1680x1050/1680x1050/24/24@1.25',
  '2560x1440/2560x1440/24/24@1',
  '1366x768/1366x768/24/24@1',
  '1536x864/1536x864/24/24@1.25',
];

/*
 * Real-client constants (fpConstants mode, default ON) — verbatim from the
 * 2026-12-16 capture (Brave on Win64). These are shared by every standard
 * Windows Chrome/Brave client, so reusing them is what a real new client
 * would send; RANDOMIZING them is what got the v3.0 bots flagged.
 */
const FP_CONSTANTS = {
  pg: '7:Microsoft #1PSW3NO|PDF Viewer|CNOPmyC~7:EB8DJH:LKPPHK',
  ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHT#MXHK95',
  css: 'webkit',
  wg: 'v:Brave|r:Brave',
  lg: 'en-US',
  ls: 'en-US',
  pf: 'Win32',
  ck: 1,
  ti: { l: 131, c: 38535 },
};

// t3 magic = 0xBCCD0CA2 = 3167554722 — the fixed challenge constant that
// appears inside the b2 preimage string (as UNSIGNED decimal).
const T3_MAGIC = 0xBCCD0CA2;

// stable humanlike bot name (same bot always gets the same name)
function botName(id, cfg) {
  if (cfg && typeof cfg.botName === 'string' && cfg.botName.length) {
    const prefix = cfg.botName;
    return id === 0 ? prefix : `${prefix}${id + 1}`;
  }
  const r = mulberry32(0x5EED0000 + id * 7919);
  const name = NAME_POOL[Math.floor(r() * NAME_POOL.length)];
  const suffix = Math.floor(r() * 100);
  return suffix > 60 ? `${name}${suffix}` : name;
}

// n base36 chars (the fingerprint hash style: 6-7 uppercase alnum)
function hN(r, n) {
  const A = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let s = '';
  for (let i = 0; i < n; i++) s += A[Math.floor(r() * 36)];
  return s;
}

function cryptoU32() {
  return require('crypto').randomBytes(4).readUInt32LE(0) >>> 0;
}

/*
 * The per-CONNECTION session dice (t/pRaw/qRaw/rRaw/B/checksumRef).
 * caps.jsonl ground truth (2026-12-17, 3 browser joins): the real client
 * re-rolls these on EVERY join — same machine fields, different h/p/q/r /
 * b2 / checksumRef each time. They are single-use session tokens: the
 * server registries each burned set and 1008s any connection that reuses
 * one. So the default here is: FRESH DICE ON EVERY CALL. The TTL cache
 * (getSessionDice) is kept ONLY for explicit A/B experiments
 * (opts.sevenESessionMs > 0) — never the default.
 */
const BOOT_TS = Date.now(); // "page uptime" zero-point for uptime-shaped rRaw

function freshDice(frame7a) {
  // CHALLENGE DICE (cracked 2026-12-17, session 6): the server ISSUES all of
  // these inside the 7A and verifies each one — that was the 1008 "Invalid
  // session" (27-31ms after the 7e) that killed every bot version <= 3.3.4:
  // replayed dice belonged to ANOTHER connection's challenge; rolled dice
  // belonged to no challenge at all. All derived from the CURRENT 7A:
  //   t = answerInt (the 7B answer integer!), pRaw = roomPad^nonce,
  //   qRaw = t0^t1, rRaw = randmagic^t3, B = t4,
  //   checksumRef = base36(t4 & 0xff)
  // Verified byte-exact on 4 independent live browser joins (tools/verify-dice.js).
  const f = parse7A(frame7a);
  const { answerInt } = solve7B(frame7a);
  return {
    t: answerInt >>> 0,
    pRaw: (f.roomPad ^ f.nonce) >>> 0,
    qRaw: (f.t0 ^ f.t1) >>> 0,
    rRaw: (f.randmagic ^ f.t3) >>> 0,
    bRaw: f.t4 >>> 0,
    checksumRef: base36Encode(f.t4 & 0xff),
  };
}

// OPT-IN ONLY (A/B diagnostics): dice cached per identity for ttlMs + jitter.
// OBSOLETE — challenge dice are forced by each connection's 7A and can never
// be cached or reused; this is a pass-through kept for API compatibility.
const DEFAULT_SESSION_TTL_MS = 0; // 0 = fresh per connection (challenge-bound)

function getSessionDice(id, ttlMs, frame7a) {
  return freshDice(frame7a);
}

function clearSessionDice(id) {
  // no-op — challenge dice are never cached (see freshDice)
}

/*
 * newIdentity(id, cfg) — the STABLE per-bot "machine": same name, UA,
 * screen, timezone, machine hash and vp on every reconnect (like the
 * real client's cached fingerprint).
 *
 * 2026-12-17 fixes (both observed live in the caps run):
 *   - RANDOM seed: the old `mulberry32(0x1D37170 + id*26699)` was fully
 *     deterministic — every farm on earth generated the SAME identities for
 *     bots 0..N. Now: crypto-random seed, every index drawn UNCONDITIONALLY
 *     before any clientUa override, so the draw count can never shift.
 *   - getOrCreateIdentity(): persists to identities.json — a bot keeps its
 *     machine across restarts instead of re-rolling per process.
 */
function newIdentity(id, cfg = {}) {
  // crypto-random seed — unique per identity, not per-id formula
  const r = mulberry32(require('crypto').randomBytes(4).readUInt32LE(0));
  const machineHash = hN(r, 7); // mx part 4 + ft suffix (stable per bot)
  // draw EVERY index unconditionally; apply overrides AFTER, so the draw
  // count never depends on cfg (that was the one-char identity shift bug)
  const uaIdx = Math.floor(r() * UA_POOL.length);
  const scrIdx = Math.floor(r() * SCREEN_POOL.length);
  const hcIdx = Math.floor(r() * 4);
  const dmIdx = Math.floor(r() * 4);
  const [w, h] = SCREEN_POOL[scrIdx].split('@')[0].split('/')[0].split('x').map((x) => +x);
  // vp live shape: vw ≈ 0.76..0.80 of screen width, vh ≈ 0.974 of height,
  // second pair vw+8 / vh+2..8 — FROZEN per identity (the real browser sent
  // the byte-identical vp in all three 2026-12-17 sessions)
  const vw = Math.round(w * (0.76 + r() * 0.04));
  const vh = Math.round(h * 0.974);
  const vp = `${vw}x${vh}/${Math.min(w, vw + 8)}x${vh + 2 + Math.floor(r() * 6)}`;
  return {
    id,
    machineHash,
    // identity-stable browser "hardware" hashes (real clients: identical
    // across sessions; a fresh one per session = new device each reconnect)
    mx2: hN(r, 6),           // mx part 2 (canvas-ish, machine-stable)
    mx3: `26${hN(r, 2)}`,    // mx part 3 (stable on the same box)
    cvHash: `c${hN(r, 6)}`,  // canvas hash — stable per machine
    auHash: `a${hN(r, 6)}`,  // audio hash — stable per machine
    fullUA: cfg.clientUa || UA_POOL[uaIdx], // WS header UA (7d ua is a constant)
    scr: SCREEN_POOL[scrIdx],
    hc: [4, 8, 12, 16][hcIdx],
    dm: [8, 16, 16, 32][dmIdx],
    mx1: hN(r, 6),           // mx part 1 — PROFILE-stable (browser mx frozen across sessions)
    vp,                      // viewport — FROZEN per identity (real client caches it)
    tz: cfg.fpTz || 'Europe/Berlin|-60',
    // NOTE: dq is now DERIVED (base36(fnv1a32(tz) & 0xFFFF)) — see below.
  };
}

// ---- identity persistence: a bot keeps its machine across restarts ----
function identityFile(cfg) {
  if (cfg && typeof cfg.identityFile === 'string' && cfg.identityFile) return cfg.identityFile;
  return require('path').join(process.cwd(), 'identities.json');
}

const ID_FIELDS = ['machineHash', 'mx1', 'mx2', 'mx3', 'cvHash', 'auHash', 'fullUA', 'scr', 'vp', 'hc', 'dm', 'tz'];

function getOrCreateIdentity(id, cfg = {}) {
  const fs = require('fs');
  let store = {};
  try { store = JSON.parse(fs.readFileSync(identityFile(cfg), 'utf8')) || {}; } catch { /* first run */ }
  const key = String(id);
  if (store[key] && ID_FIELDS.every((f) => store[key][f] != null)) {
    store[key].id = id;
    return store[key];
  }
  const it = newIdentity(id, cfg);
  store[key] = it;
  try { fs.writeFileSync(identityFile(cfg), JSON.stringify(store, null, 2)); } catch { /* read-only fs: per-process identities */ }
  return it;
}

// dq = base36(FNV1a32(tz) & 0xFFFF) — machine/timezone-stable, server
// cross-checkable against the 7d's own tz field. Verified live ("130X"
// for "Europe/Berlin|-60", 5 independent sessions across 3 days/browsers).
function dqForTz(tz) {
  return base36Encode(fnv1a32(tz) & 0xFFFF);
}

/*
 * buildSessionFingerprint(identity, frame7a, opts) — build the 7d JSON and
 * the matching 7e string for ONE connection. Needs the 7A frame (the salt
 * is t3 of the current challenge).
 *   opts.profile:         'camlan' (default, no "pl") | 'std' (adds "pl":6)
 *   opts.fpConstants:     true (default) — send the real-client constant fields
 *   opts.sevenESessionMs: dice TTL — 0 (DEFAULT) = fresh single-use dice on
 *                         every connection (live-observed client behavior);
 *                         >0 = opt back into the old TTL cache (A/B only)
 *   opts.seveneOverride:  {h,p,q,r} (--replay7e diagnostic only — burned
 *                         tokens, expect the 1008)
 * Returns { json, mx, sevenE, cloned, diceT }.
 */
function buildSessionFingerprint(identity, frame7a, opts = {}) {
  const { parse7A } = require('./crypto');
  const f = parse7A(frame7a);
  const salt = f.t3 | 0; // ★ bind the blob to THIS challenge (server-checked)

  // --clone = IDENTITY DONOR: the browser's machine fields (mx, fp.*, ti, dq)
  // verbatim + the CHALLENGE DICE derived from OUR OWN 7A. The browser's
  // dice belonged to ITS challenge (issued by the server inside each 7A,
  // single-use per connection); ours are derived from ours. The bot is
  // fingerprint-wise a second tab of the same machine, cryptographically
  // indistinguishable from a genuine join.
  if (opts.browserFP && opts.browserFP.blob) {
    const out = JSON.parse(JSON.stringify(opts.browserFP.blob));
    out.salt = salt;
    const s = base36Encode(fnv1a32(out.mx)); // == the browser's s (armed self-check)
    const dice = freshDice(frame7a);
    out.b2 = b2For(dice, s);
    out.checksumRef = dice.checksumRef;
    return { json: JSON.stringify(out), mx: out.mx, sevenE: sevenEFor(dice, s), cloned: true, diceT: dice.t, diceB: dice.bRaw };
  }

  const r = mulberry32((f.nonce ^ f.t0 ^ (Date.now() & 0xffffff)) >>> 0);
  const consts = opts.fpConstants === false ? null : FP_CONSTANTS;

  // mx: ALL parts identity-stable — the real client caches its fingerprint
  // per browser profile (byte-identical mx across three live sessions)
  const mx = `v5|${identity.mx1}|${identity.mx2}|${identity.mx3}|${identity.machineHash}`;
  const vp = identity.vp;
  const ua = consts ? consts.ua : `${identity.fullUA.slice(0, 65)}#${hN(r, 6)}`;
  const dq = dqForTz(identity.tz);

  // ---- the challenge dice (t/pRaw/qRaw/rRaw/B) — see header ────
  // CHALLENGE-BOUND: derived from THIS connection's 7A. Never cached, never
  // random (both were the 1008). opts.sevenESessionMs is ignored — kept for
  // CLI compatibility only.
  const dice = freshDice(frame7a);

  // ---- THE 7E (cracked 2026-12-17; probe-verified bit-exact) ────
  const s = base36Encode(fnv1a32(mx));
  const h = sevenEFor(dice, s, opts.seveneOverride || null);

  const bm = {
    ua,
    lg: consts ? consts.lg : 'en-US',
    ls: consts ? consts.ls : 'en-US',
    pf: consts ? consts.pf : 'Win32',
    hc: identity.hc,
    dm: identity.dm,
    scr: identity.scr,
    vp,
    tz: identity.tz,
    ck: consts ? consts.ck : 1,
    pg: consts ? consts.pg : `7:Microsoft #${hN(r, 6)}|PDF Viewer|${hN(r, 6)}~7:${hN(r, 6)}:${hN(r, 6)}`,
    css: consts ? consts.css : 'webkit',
    wg: consts ? consts.wg : 'v:Brave|r:Brave',
  };
  const fp = { bm, cv: identity.cvHash, au: identity.auHash, ft: `f${identity.machineHash}` };
  const out = {
    tv: 5, el: 0, hv: 0, pf: consts ? consts.pf : 'Win32', mx, fp,
    ti: { l: FP_CONSTANTS.ti.l, c: FP_CONSTANTS.ti.c }, // build constant
    dq, salt, checksumRef: dice.checksumRef, b2: b2For(dice, s),
  };
  if (opts.profile === 'std') out.pl = 6; // std build only (P7 sample)

  return { json: JSON.stringify(out), mx, sevenE: h, cloned: false, diceT: dice.t, diceB: dice.bRaw };
}

/*
 * sevenEFor(dice, s[, override]) — the 7e string from the dice + machine s.
 * override = --replay7e diagnostic: splice a browser's burned h/p/q/r in
 * (single-use tokens — a diagnostic that must eat the 1008 by design).
 */
function sevenEFor(dice, s, override) {
  if (override) return `v:5|h:${override.h}|f:0|s:${s}|p:${override.p}|q:${override.q}|r:${override.r}`;
  const bt = base36Encode(dice.t);
  return `v:5|h:${base36Encode(fnv1a32(`v5|t${bt}|f0|s${s}`))}|f:0|s:${s}`
    + `|p:${base36Encode(fnv1a32(`p|${bt}|${dice.pRaw}`))}`
    + `|q:${base36Encode(fnv1a32(`q|${bt}|${dice.qRaw}`))}`
    + `|r:${base36Encode(fnv1a32(`r|${bt}|${dice.rRaw}`))}`;
}

/* b2For(dice, s) — hash-chain over the session summary; ties the SAME t that
 * built h/p/q/r (plus B and s) into the 7d. Must be rebuilt whenever the dice
 * roll — a stale b2 against fresh 7e dice (or vice versa) breaks the tie. */
function b2For(dice, s) {
  return `${base36Encode(fnv1a32(`5\x1f${base36Encode(dice.t)}\x1f${T3_MAGIC}\x1f${dice.bRaw}\x1f0\x1f${s}`))}.0`;
}

// stable per-bot user agent for the WS handshake headers
function botUserAgent(seed, clientUa) {
  if (clientUa) return clientUa;
  const r = mulberry32(0xDA7A0000 + (seed >>> 0) * 104729);
  return UA_POOL[Math.floor(r() * UA_POOL.length)];
}

module.exports = {
  botName, botUserAgent, newIdentity, getOrCreateIdentity,
  buildSessionFingerprint, dqForTz, clearSessionDice, getSessionDice, freshDice,
  sevenEFor, b2For,
  NAME_POOL, FP_CONSTANTS, T3_MAGIC, DEFAULT_SESSION_TTL_MS,
};
