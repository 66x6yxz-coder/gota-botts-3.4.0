#!/usr/bin/env node
'use strict';
/*
 * server.js — the local hub.
 *
 * Listens on 127.0.0.1:5000 (configurable) and speaks two simple protocols
 * with the browser userscript:
 *   WebSocket (ws://127.0.0.1:5000)  — JSON text frames
 *   HTTP      (http://127.0.0.1:5000)— POST /msg (same JSON), GET /status
 * Messages (both transports, identical shape):
 *   {t:'server', url, origin, host}  game server detected by the userscript
 *   {t:'mouse', x, y}                main player mouse (from TX 0x10 hook)
 *   {t:'split'}                      split all bots
 *   {t:'feed', down: true|false}     hold/release feed
 *   {t:'stop'}                       stop all bots
 *   {t:'maxlive', n}                 live-bot target (slider): bots i<n spawn,
 *                                    i>=n despawn back to spectate (joinMode hold)
 *   {t:'spawnall'} / {t:'despawnall'} buttons for the same
 *   {t:'status'}                     request a status push
 *   {t:'tx', op, n, hx}              ONE client TX frame (hex) — first of its
 *                                    opcode per connection; opcode census data
 *   {t:'txcensus', ops, frames}      periodic per-opcode TX counts from the
 *                                    real client (what we must imitate)
 *
 * Commands:
 *   node server.js            run the hub (waits for the userscript)
 *   node server.js test [...]  1 verbose bot; --url ws://... | --proxy i | --direct
 *                              --replay7e — bot reuses the browser's captured
 *                                  h/p/q/r with its OWN s (kick A/B test)
 *                              --clone — the bot resends the browser's ENTIRE
 *                                  captured 7d (decoded live) + its 7e
 *                                  verbatim, salt re-bound to its own
 *                                  challenge — the decisive fingerprint A/B
 *                                  (best with --tunnel)
 *                              --caps — dump every captured frame + the bot's
 *                                  own 7d plaintext to caps.jsonl (for the
 *                                  agent to reverse h/p/q/r offline)
 *   node server.js demo        full offline demo against tools/fake-server.js
 *   node server.js solve <7a-hex>          print the 7B answer (cross-check!)
 *   node server.js e2 <7a-hex> [camlan|std] print the e2 digest
 *   node server.js selftest    run the crypto selftests
 *   node server.js proxies     print the parsed proxy table (masked)
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

const cryptoLib = require('./lib/crypto');
const { BotManager, parseProxies, loadProxyFile } = require('./lib/manager');
const P = require('./lib/packets');

const ROOT = __dirname;

// ---------------------------------------------------------------- config
function loadConfig(file) {
  const p = file || path.join(ROOT, 'config.json');
  let cfg = {};
  try { cfg = JSON.parse(fs.readFileSync(p, 'utf8')); } catch { /* optional */ }
  return cfg;
}

function mask(s) { return s == null ? '' : `${String(s).slice(0, 2)}***(${String(s).length})`; }

// ---------------------------------------------------------------- hub
// capture-style wall clock on every hub/bot line — the 18:33 play capture
// that decoded the frame order carried [HH:MM:SS.mmm] on every frame; our
// logs now do too, so a live kick can be timed against each handshake step
function tsNow() {
  const d = new Date();
  return `[${d.toTimeString().slice(0, 8)}.${String(d.getMilliseconds()).padStart(3, '0')}]`;
}

function createHub(cfg, opts = {}) {
  const log = (line) => {
    if (opts.quiet !== true) console.log(`${tsNow()} ${line}`);
    opts.onLog && opts.onLog(line);
  };

  const manager = new BotManager(cfg, (m) => log(`[hub] ${m}`));
  manager.on('log', (line) => log(`[bot] ${line}`));

  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && (req.url === '/status' || req.url === '/status/')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(manager.status()));
      return;
    }
    if (req.method === 'POST' && (req.url === '/msg' || req.url === '/')) {
      let body = '';
      req.on('data', (c) => { body += c; if (body.length > 4096) req.destroy(); });
      req.on('end', () => {
        try { handleMsg(JSON.parse(body)); res.writeHead(200); res.end('ok'); }
        catch (e) { res.writeHead(400); res.end(String(e.message || e)); }
      });
      return;
    }
    res.writeHead(404); res.end('not found');
  });

  const wss = new WebSocket.Server({ server });
  const clients = new Set();

  // ---- bot tunnels (transport: "tunnel" — bots dial through the browser) ----
  const tunnels = new Map(); // id -> TunnelSocket
  let scriptSock = null; // latest live userscript ws connection
  const tunnelSend = (obj) => {
    if (scriptSock && scriptSock.readyState === WebSocket.OPEN) {
      try { scriptSock.send(JSON.stringify(obj)); } catch { /* ignore */ }
    }
  };
  const tunnelHub = {
    registerTunnel: (t) => tunnels.set(t.id, t),
    unregisterTunnel: (id) => tunnels.delete(id),
    tunnelSend,
  };
  manager.tunnelHub = tunnelHub;

  // ---- real-client TX captures (ground truth for bot behavior) ----
  // {t:'tx'} arrives once per NEW opcode (or changed content) per game
  // connection; txcensus carries the per-opcode frame counts. First-seen
  // frames are logged; the latest of each opcode is kept for replay/diff.
  const txSeen = new Map(); // op -> {hex, len, ts, count}
  let lastBrowser7e = null; // the browser's latest 7e string — logs every dice rotation
  // the browser's own 7A challenge (from userscript 2.9.1+) + what OUR solver
  // would answer — armed by rx7a, consumed by the 7B/e2 self-test in case 'tx'
  let browser7a = null;
  let browser7aHex = null; // raw hex, NOT consumed by the self-test (--clone decrypts the browser 7d with it)
  let browser7dHex = null; // latest browser 7d TX — pairs with the latest 7A (the browser's 7d follows its 7A)
  const opLabel = (op) => `0x${op.toString(16).padStart(2, '0')}(${P.opName(op).replace(/[^a-z0-9-]/gi, '')})`;

  const pushStatus = () => {
    const s = JSON.stringify({ t: 'status', ...manager.status(), clientTx: [...txSeen.entries()].map(([op, v]) => ({ op, len: v.len, count: v.count })) });
    for (const c of clients) { if (c.readyState === WebSocket.OPEN) c.send(s); }
  };
  setInterval(pushStatus, 1000).unref();

  // ---- clone-mode gate: the browser must LEAVE the game before we dial ----
  // Both 2026-12-17 runs (23:22:12 and 23:23:55): the bot dialed ~200ms
  // after "clone armed" while the browser was still PLAYING (its mouse
  // census kept climbing the whole time) — same fingerprint on two live
  // sessions, and the server 1008-kicked the duplicate ~28ms after its 7e.
  // The 0x10 heartbeat (~35-40/s in game, silent at the menu) says when the
  // fingerprint is free again. 4s of silence = left the game (one 0x10
  // frame is ~25-28ms apart; 4s ≈ 140 missed frames — no in-game gap comes
  // close; idle-spectate silence is the one caveat, hence the step-2 wording
  // "back to the menu", not "stand still").
  if (cfg.cloneFP) {
    let browserInGame = Date.now() - (cfg._browserLastMouseTs || 0) < 4000;
    const gateWatcher = setInterval(() => {
      const inGame = Date.now() - (cfg._browserLastMouseTs || 0) < 4000;
      if (inGame === browserInGame) return;
      browserInGame = inGame;
      if (!inGame) {
        if (cfg._browserFP && !cfg._browserLeft) {
          cfg._browserLeft = Date.now(); // opens the manager's dial gate
          log("[hub] your browser LEFT the game → the fingerprint is free — dialing the clone now. Don't rejoin while it runs.");
        }
      } else if (manager.running && manager.bots.some((b) => b.ws || b.state === 'spawned' || b.state === 'observing')) {
        log('[hub] ℹ your browser is back IN the game — fine (the bot derives its dice from its own challenge, like a second tab), but if this run still gets a 1008, leave via the MENU button (ESC only pauses — it does NOT close the socket) and retest with the browser out');
      }
    }, 500);
    gateWatcher.unref();
  }

  let graceTimer = null;
  const armGrace = () => {
    if (opts.testMode) return;
    clearTimeout(graceTimer);
    graceTimer = setTimeout(() => {
      if (clients.size === 0 && manager.running) {
        log('[hub] userscript gone >15s — stopping bots');
        manager.stopBots();
      }
    }, 15000);
  };

  function handleMsg(msg) {
    if (!msg || typeof msg.t !== 'string') return;
    switch (msg.t) {
      case 'server': {
        // the real browser's identity rides along — bots reuse it for their
        // WS upgrade headers so the farm looks like the machine it runs on
        if (msg.ua) { cfg.clientUa = String(msg.ua); manager.clientUa = cfg.clientUa; }
        if (msg.lang) cfg.clientLang = String(msg.lang);
        const r = manager.setServer(msg.url, msg.origin, msg.host);
        log(`[hub] game server: ${r.url} (profile=${r.profile}${cfg.clientUa ? `, clientUa=${cfg.clientUa.slice(0, 40)}…` : ''})`);
        break;
      }
      case 'mouse': {
        // the browser's game heartbeat: 0x10 flows ~35-40/s while it is IN
        // the game and stops dead at the menu — the clone gate keys off this
        // (cfg._browserLastMouseTs, hub watcher below)
        cfg._browserLastMouseTs = Date.now();
        manager.setMouse(msg.x | 0, msg.y | 0);
        break;
      }
      case 'split': manager.splitAll(); break;
      case 'feed': manager.feed(!!msg.down); break;
      case 'stop': manager.stopBots(); break;
      case 'maxlive': {
        const v = manager.setMaxLive(msg.n | 0);
        log(`[hub] live-bots slider → ${v}`);
        break;
      }
      case 'spawnall': log(`[hub] spawn all → ${manager.spawnAll()}`); break;
      case 'despawnall': log(`[hub] despawn all → ${manager.despawnAll()}`); break;
      case 'status': pushStatus(); break;
      case 'tx': {
        const op = msg.op | 0;
        const hx = typeof msg.hx === 'string' ? msg.hx.toLowerCase().replace(/[^0-9a-f]/g, '') : '';
        if (hx && hx.length % 2 === 0) {
          // ★ live crypto self-test: when the browser answers its captured 7A,
          // compare its actual 7B/e2 bytes with OUR solver's — instantly tells
          // us if the current server build changed its version-proof.
          if (browser7a && (op === 0x7b || op === 0xe2)) {
            try {
              if (op === 0x7b) {
                if (hx === browser7a.want7b) log('[hub] ✅ live self-test: browser 7B frame == our solve7B (bit-exact for this server build)');
                else log(`[hub] ⚠ live self-test: browser 7B ${hx.slice(0, 44)}… != our ${browser7a.want7b.slice(0, 44)}… — SERVER BUILD CHANGED, paste this line to the agent`);
              } else {
                const digestAscii = Buffer.from(hx.slice(6, 70), 'hex').toString('latin1'); // e2 01 00 <32 ascii> 00
                if (digestAscii === browser7a.wantE2) log('[hub] ✅ live self-test: browser e2 == our e2Digest (version-proof CURRENT for this server build)');
                else log(`[hub] ⚠ live self-test: browser e2 "${digestAscii}" != our "${browser7a.wantE2}" — SERVER BUILD CHANGED, paste this line to the agent`);
                browser7a = null; // 7B + e2 both compared — challenge consumed
              }
            } catch (e) { log(`[hub] self-test error: ${e.message}`); }
          }
          const prev = txSeen.get(op);
          // latest browser 7d TX (kept for --clone: pairs with the latest rx7a)
          if (op === 0x7d) browser7dHex = hx;
          // ★ browser 7e captured: (a) marks the browser's login COMPLETE — the
          // tunnel dial-gate opens here; (b) --replay7e arms its real h/p/q/r
          // (with our own s); (c) --clone arms the IDENTITY DONOR: decrypt its
          // 7d with its own 7A, self-check s — the bot then keeps the machine
          // fields and derives its session dice from ITS OWN 7A (the dice are
          // SERVER-ISSUED inside each challenge — session-6 crack; the
          // browser's belong to the browser's challenge, never replayable)
          if (op === 0x7e) {
            try {
              const s7e = Buffer.from(hx, 'hex').slice(2).toString('latin1');
              const g = (k) => (new RegExp(`\\|${k}:([0-9A-Za-z]+)`).exec(s7e) || [])[1] || null;
              const f = { h: g('h'), p: g('p'), q: g('q'), r: g('r'), s: g('s') };
              cfg._browserAuthed = Date.now(); // the browser finished its own login
              // session-dice rotation made visible: each join gets a fresh
              // 7A, so the challenge dice (and h/p/q/r) differ on EVERY join.
              // Log each new set so a stale-capture confusion can never recur.
              if (s7e !== lastBrowser7e) {
                lastBrowser7e = s7e;
                log(`[hub] browser 7e (this join): h:${f.h} p:${f.p} q:${f.q} r:${f.r} s:${f.s} — dice rotate per join (each 7A issues fresh ones; the bot derives its own from its OWN challenge, never these)`);
              }
              if (cfg.replay7e && f.h && f.p && f.q && f.r && (!cfg._browser7eFields || cfg._browser7eFields.h !== f.h)) {
                cfg._browser7eFields = f;
                log(`[hub] replay armed — browser 7e captured: h:${f.h} p:${f.p} q:${f.q} r:${f.r} (⚠ these dice were issued to the BROWSER's challenge — replaying them on another connection is expected to eat the 1008)`);
              }
              // ---- donor library (v3.3.6) ----
              // Decode EVERY browser identity that presents itself (cloneFP or not):
              // each DIFFERENT browser/profile/machine that joins through this hub
              // becomes a donor the clone bots can borrow. Same machine -> same mx
              // -> deduped. cfg._browserFPs is the library; bot.js spreads bots
              // across it round-robin (botsPerDonor tabs per machine max).
              if (f.h && f.s && browser7aHex && browser7dHex) {
                try {
                  const blob = JSON.parse(cryptoLib.decrypt7d(Buffer.from(browser7dHex, 'hex').slice(3), Buffer.from(browser7aHex, 'hex')));
                  if (!blob.mx) throw new Error('decoded 7d has no mx');
                  if (cryptoLib.base36Encode(cryptoLib.fnv1a32(blob.mx)) !== f.s) throw new Error(`decode self-check failed (7e s=${f.s} != fnv1a(mx) of the decoded blob)`);
                  if (!Array.isArray(cfg._browserFPs)) cfg._browserFPs = [];
                  if (!cfg._browserFPs.some((d) => d.blob.mx === blob.mx)) {
                    if (cfg._browserFPs.length >= 8) cfg._browserFPs.shift(); // keep the 8 freshest
                    cfg._browserFPs.push({ blob, sevenE: s7e, at: Date.now() });
                    log(`ub] donor library: captured machine identity mx=${blob.mx} (${cfg._browserFPs.length} donor(s)${cfg.cloneFP ? '' : ' — run with --clone to let bots use them'})`);
                    if (cfg.saveCaps) { try { fs.appendFileSync(cfg.saveCaps, JSON.stringify({ t: 'browser7d', sevenE: s7e, json: JSON.stringify(blob) }) + '\n'); } catch { /* ignore */ } }
                  }
                  if (cfg.cloneFP) cfg._browserFP = cfg._browserFPs[cfg._browserFPs.length - 1];
                  // (browser7d cap save moved inside the new-donor branch)
                  // live challenge-dice self-test: the browser's own 7e must
                  // reproduce byte-exact from its own 7A (session-6 crack).
                  // If this ever fails, the server build changed the game.
                  try {
                    const f7a = Buffer.from(browser7aHex, 'hex');
                    const p7 = cryptoLib.parse7A(f7a);
                    const bt = cryptoLib.base36Encode(cryptoLib.solve7B(f7a).answerInt >>> 0);
                    const sBr = cryptoLib.base36Encode(cryptoLib.fnv1a32(blob.mx));
                    const diceOk = cryptoLib.base36Encode(cryptoLib.fnv1a32(`v5|t${bt}|f0|s${sBr}`)) === f.h
                      && cryptoLib.base36Encode(cryptoLib.fnv1a32(`p|${bt}|${(p7.roomPad ^ p7.nonce) >>> 0}`)) === f.p
                      && cryptoLib.base36Encode(cryptoLib.fnv1a32(`q|${bt}|${(p7.t0 ^ p7.t1) >>> 0}`)) === f.q
                      && cryptoLib.base36Encode(cryptoLib.fnv1a32(`r|${bt}|${(p7.randmagic ^ p7.t3) >>> 0}`)) === f.r
                      && cryptoLib.base36Encode(p7.t4 & 0xff) === blob.checksumRef;
                    log(diceOk
                      ? '[hub] ✅ live self-test: the browser\'s 7e reproduces byte-exact from its own 7A (t=answerInt, pRaw=roomPad^nonce, qRaw=t0^t1, rRaw=randmagic^t3, B=t4, cr=b36(t4&0xff)) — the challenge-dice crack is current for this server build'
                      : '[hub] ⚠ live self-test FAILED: the challenge-dice derivation did NOT reproduce the browser\'s 7e — the server build changed something. Dice will not validate; do not waste dials.');
                  } catch (e2) { log(`[hub] ⚠ live self-test errored: ${e2.message}`); }
                  log(`ub] clone armed — browser IDENTITY captured + decoded (mx=${blob.mx}, donors=${(cfg._browserFPs || []).length}). Bots reuse ONLY the machine fields and derive their session dice from their OWN 7A — tabs of real machines, cryptographically legitimate.`);
                } catch (e) {
                  if (cfg.cloneFP) log(`[hub] clone arm FAILED: ${e.message} — join the game once more so a fresh 7A+7d+7e set is captured`);
                }
              }
            } catch { /* ignore */ }
          }
          if (cfg.saveCaps) {
            try { fs.appendFileSync(cfg.saveCaps, `${JSON.stringify({ t: 'tx', op, n: msg.n | 0, hx })}\n`); } catch { /* ignore */ }
          }
          if (!prev || prev.hex !== hx) {
            txSeen.set(op, { hex: hx, len: msg.n | 0 || hx.length / 2, ts: Date.now(), count: prev ? prev.count + 1 : 1 });
            if (!prev) {
              log(`[hub] client TX ${opLabel(op)} ${hx.length / 2}B captured — ${hx.slice(0, 96)}${hx.length > 96 ? '…' : ''}`);
            }
          } else if (prev) { prev.ts = Date.now(); prev.count++; }
        }
        break;
      }
      case 'rx7a': {
        // ★ the browser's own 7A challenge, captured live from whatever server
        // the user joined (userscript 2.9.1+). Arms the self-test: when the
        // browser's 7B/e2 census frames arrive (case 'tx'), they are compared
        // with our solver's output for THIS challenge.
        try {
          const f = Buffer.from(String(msg.hx || '').replace(/[^0-9a-f]/gi, ''), 'hex');
          if (f.length > 8 && f[0] === 0x7a) {
            if (cfg.saveCaps) { try { fs.appendFileSync(cfg.saveCaps, `${JSON.stringify({ t: 'rx7a', hx: f.toString('hex') })}\n`); } catch { /* ignore */ } }
            const prof = manager.profile || 'camlan';
            browser7aHex = f.toString('hex'); // keep the raw challenge — --clone decrypts the browser 7d with it
            browser7dHex = null; // new browser session: its 7d (which follows) must pair with THIS 7A
            browser7a = {
              want7b: cryptoLib.build7BFrame(f).toString('hex'),
              wantE2: cryptoLib.e2Digest(f, prof, cfg.stdKeys),
            };
            log(`[hub] ◀ browser 7A challenge captured (${f.length}B, profile=${prof}) — live crypto self-test armed; watch for the ✅/⚠ lines when your client answers`);
          }
        } catch (e) { log(`[hub] rx7a error: ${e.message}`); }
        break;
      }
      case 'txcensus': {
        const ops = msg.ops || {};
        const parts = Object.keys(ops)
          .map((k) => ({ op: parseInt(k, 10), n: ops[k] }))
          .sort((a, b) => b.n - a.n)
          .slice(0, 10)
          .map((e) => `${P.opName(e.op)}×${e.n}`);
        if (parts.length) log(`[hub] client TX census (${msg.frames | 0} frames): ${parts.join('  ')}`);
        break;
      }
      // ---- bot tunnel relay (userscript → hub) ----
      case 'tn-opened': {
        const t = tunnels.get(msg.id);
        if (!t) break;
        if (msg.ok) { t._onOpened(); log(`[tunnel] #${msg.id} open via browser (${t.url})`); }
        else { log(`[tunnel] #${msg.id} open FAILED in browser: ${msg.err || 'unknown'}`); t._onClosed(0, 'tunnel-open-failed'); }
        break;
      }
      case 'tn-rx': {
        const t = tunnels.get(msg.id);
        const hx = typeof msg.hx === 'string' ? msg.hx.toLowerCase().replace(/[^0-9a-f]/g, '') : '';
        if (t && hx && hx.length % 2 === 0) t._onMessage(hx);
        break;
      }
      case 'tn-closed': {
        const t = tunnels.get(msg.id);
        if (t) { log(`[tunnel] #${msg.id} closed (${msg.code}${msg.reason ? ` ${msg.reason}` : ''})`); t._onClosed(msg.code | 0, msg.reason || ''); }
        break;
      }
      default: break;
    }
  }

  wss.on('connection', (ws) => {
    clients.add(ws);
    scriptSock = ws; // latest connection drives bot tunnels
    log('[hub] userscript connected');
    clearTimeout(graceTimer);
    ws.on('message', (m) => {
      try { handleMsg(JSON.parse(m.toString())); } catch (e) { log(`[hub] bad message: ${e.message}`); }
    });
    ws.on('close', () => {
      clients.delete(ws);
      if (scriptSock === ws) {
        scriptSock = null;
        // tunnels died with the page — tell the bots so they respawn cleanly
        for (const t of tunnels.values()) t._onClosed(1006, 'userscript-disconnected');
        tunnels.clear();
      }
      armGrace();
    });
    ws.on('error', () => { try { ws.terminate(); } catch { /* ignore */ } clients.delete(ws); if (scriptSock === ws) scriptSock = null; armGrace(); });
    ws.send(JSON.stringify({ t: 'status', ...manager.status() }));
  });

  server.listen(cfg.hubPort || 5000, '127.0.0.1', () => {
    log(`[hub] listening on ws://127.0.0.1:${cfg.hubPort || 5000} (+ http://127.0.0.1:${cfg.hubPort || 5000})`);
  });

  return { server, wss, manager, log, handleMsg, pushStatus };
}

// ---------------------------------------------------------------- CLI
async function main() {
  const argv = process.argv.slice(2);
  const cmd = (argv.find((a) => !a.startsWith('--')) || 'run');
  const flags = new Set(argv.filter((a) => a.startsWith('--')).map((a) => a.slice(2).split('=')[0]));
  const flagVal = (name) => {
    const a = argv.find((x) => x.startsWith(`--${name}`));
    if (!a) return null;
    const eq = a.indexOf('=');
    if (eq > 0) return a.slice(eq + 1);
    return argv[argv.indexOf(a) + 1] && !argv[argv.indexOf(a) + 1].startsWith('--') ? argv[argv.indexOf(a) + 1] : null;
  };
  const cfgFile = flagVal('config');
  const cfg = loadConfig(cfgFile);

  if (cmd === 'selftest' || cmd === 'solve' || cmd === 'e2') {
    process.exit(cryptoLib.cli([cmd, ...argv.slice(argv.indexOf(cmd) + 1).filter((a) => !a.startsWith('--'))]) ? 0 : 1);
  }

  if (cmd === 'proxies') {
    const list = parseProxies(cfg.proxies);
    const file = cfg.proxiesFile != null ? String(cfg.proxiesFile) : 'proxies.txt';
    const fs2 = require('fs');
    const path2 = require('path');
    const abs = path2.isAbsolute(file) ? file : path2.join(process.cwd(), file);
    const loaded = loadProxyFile(abs);
    let extra = [];
    if (loaded) {
      const seen = new Set(list.map((p) => `${p.host}:${p.port}`));
      extra = loaded.proxies.filter((p) => !seen.has(`${p.host}:${p.port}`));
    }
    if (!list.length && !extra.length) { console.log('no proxies configured (fill config.json -> proxies and/or proxies.txt)'); return; }
    console.log(`${list.length} main (config.json) + ${extra.length} extra (${loaded ? 'proxies.txt' : 'no proxies.txt found'}) = ${list.length + extra.length} IPs → ${Math.round(list.length + extra.length) * (cfg.botsPerProxy || 1)} slots at ${cfg.botsPerProxy || 1}/IP`);
    list.forEach((p, i) => console.log(`  [${i}] ${p.host}:${p.port}  user=${mask(p.username)} pass=${mask(p.password)} proto=${p.protocol} (main)`));
    extra.forEach((p, i) => console.log(`  [${list.length + i}] ${p.host}:${p.port}  user=${mask(p.username)} pass=${mask(p.password)} proto=${p.protocol} (proxies.txt)`));
    return;
  }

  if (cmd === 'test') {
    const testCfg = { ...cfg, testMode: true, verbose: true, count: 1 };
    // a test bot must SPAWN to exercise the kick path — connect-only hold is
    // the farm default now, so override it unless --hold is explicit
    if (flags.has('hold')) {
      testCfg.joinMode = 'hold';
      console.log('[test] joinMode=hold — connect-only (spectate); the SPAWN button/slider joins it later');
    } else if (testCfg.joinMode === 'hold') {
      testCfg.joinMode = 'instant';
      console.log('[test] joinMode forced to instant (a single test bot must spawn to test the kick path — use --hold to test connect-only)');
    }
    if (flags.has('tunnel')) {
      // THE decisive experiment: the bot's socket is opened by the browser
      // itself (perfect TLS/headers/cookies). If it survives where the Node
      // socket didn't, the flag is transport-level, not content-level.
      testCfg.transport = 'tunnel';
      console.log('[test] transport=tunnel — the bot will dial THROUGH your browser (needs the userscript page open)');
    }
    if (flags.has('direct')) testCfg.proxies = [];
    else if (flagVal('proxy') != null) testCfg.proxies = [cfg.proxies[parseInt(flagVal('proxy'), 10)]].filter(Boolean);
    if (flags.has('replay7e')) {
      testCfg.replay7e = true;
      console.log('[test] replay7e — join the game once in your browser (logged out); once the hub says "replay armed" the bot\'s next attempt reuses your browser\'s h/p/q/r with its own s');
    }
    if (flags.has('clone')) {
      testCfg.cloneFP = true;
      console.log('[test] clone — steps: (1) join a gota.io game in your browser (each DIFFERENT browser/profile you use adds one machine identity to the donor library); (2) when the hub prints "clone armed", the bots reuse the captured machine identities and derive their session dice from their OWN 7A challenges — tabs of real machines. cloneHoldWhileBrowserInGame:false (default) lets the clone respawn while you keep playing.');
    }
    if (flags.has('caps')) {
      testCfg.saveCaps = path.join(ROOT, 'caps.jsonl');
      console.log(`[test] saving full captured frames (browser TX + browser 7A + bot 7d plaintext) to ${testCfg.saveCaps}`);
    }
    const url = flagVal('url') || cfg.testUrl;
    const profile = flagVal('profile');
    if (profile) testCfg.profile = profile;
    if (testCfg.transport !== 'tunnel' && (!testCfg.proxies || !testCfg.proxies.length)) {
      console.log('[test] no proxy selected — connecting directly (your real IP!)');
    }
    const hub = createHub(testCfg, { testMode: true });
    if (url) {
      console.log(`[test] target: ${url}${profile ? ` (profile ${profile})` : ''}`);
      hub.handleMsg({ t: 'server', url });
    } else {
      console.log('[test] no --url and no testUrl in config.json — waiting for the userscript to report the game server');
    }
    return;
  }

  if (cmd === 'demo') {
    const port = 9100;
    console.log('[demo] starting mock game server on ws://127.0.0.1:9100 …');
    const fake = spawn(process.execPath, [path.join(ROOT, 'tools', 'fake-server.js'), '--port', String(port)], { stdio: 'inherit' });
    // hold mode: bots connect as SPECTATORS first, then spawn on command —
    // this rehearses the full 2026-12-16 handshake (7B+e2 burst, 7d salt=t3,
    // e5 after ack, 7e with s=fnv(mx), 68 after 7c) in BOTH modes
    const demoCfg = { ...cfg, testMode: true, verbose: true, count: 2, proxies: [], mouseHz: 10, joinMode: 'hold', connectStaggerMs: [200, 600] };
    const hub = createHub(demoCfg, { testMode: true });
    const { manager } = hub;
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    (async () => {
      await wait(500);
      hub.handleMsg({ t: 'server', url: `ws://127.0.0.1:${port}`, origin: 'https://gota.io', host: 'gota.io' });
      console.log('\n[demo] bots are connecting as SPECTATORS (01 join) — watch the 7A→7B/e2/7d burst, e5, 7e, 68 flow\n');
      await wait(4000);
      console.log('[demo] spawning both spectators (the SPAWN button / slider) …');
      manager.spawnAll();
      await wait(3000);
      console.log('[demo] simulating the main player mouse for 5s …');
      for (let i = 0; i < 50; i++) { manager.setMouse(600 + i * 8, 400 + Math.round(Math.sin(i / 5) * 120)); await wait(100); }
      console.log('[demo] split command (E key in the real browser) …');
      manager.splitAll();
      await wait(700);
      console.log('[demo] feed hold (R key) …'); manager.feed(true);
      await wait(1200);
      console.log('[demo] feed release …'); manager.feed(false);
      await wait(1000);
      console.log('[demo] despawning one bot back to spectate (the slider) …');
      manager.setMaxLive(1);
      await wait(2000);
      console.log('[demo] killing both bots via the mock server (0xF0) to test respawn …');
      try { require('http').get(`http://127.0.0.1:${port}/kill`, () => {}); } catch { /* ignore */ }
      await wait(6000);
      console.log('[demo] done. Hub stays up — Ctrl+C to exit. This proved: handshake (both modes), salt=t3, e5/7e/68, spawn/despawn, mouse relay, split, feed, death-detection + respawn.');
    })();
    const bye = () => { try { fake.kill(); } catch { /* ignore */ } process.exit(0); };
    process.on('SIGINT', bye); process.on('SIGTERM', bye);
    fake.on('exit', bye);
    return;
  }

  // default: run
  createHub(cfg, {});
}

main().catch((e) => { console.error(e); process.exit(1); });
