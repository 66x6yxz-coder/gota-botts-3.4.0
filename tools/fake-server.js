#!/usr/bin/env node
'use strict';
/*
 * tools/fake-server.js — a mock gota.io game server for offline testing.
 *
 * Mirrors the LIVE capture sequences (gota.io 2026-12-15 + 2026-12-16):
 *   on connect  -> TX 0x40 (16B info), 0x0a (13B info), 0x44/0x45/0xef, then the 7A challenge
 *   on 7B       -> validates the answer with the same offline solver
 *   on e2       -> validates the digest (camlan profile, capture framing [e2][01][00][hex][00])
 *   on 7d       -> decrypts the fingerprint blob (xorshift32 keystream); ★ checks
 *                  salt == t3 of the 7A it sent (the server-verifiable bind)
 *   after valid 7d -> TX 0x47 auth-ack, 0x44 pid, 0x45 — then the world stream
 *   e5          -> expected within 1s of the ack (live client sends it +1ms) — MISSING e5
 *                  is the classic "Invalid session" profile
 *   on 7e       -> ★ cross-checks s == base36(fnv1a32(7d.mx)) — the pair the real
 *                  server can verify; then TX 0x7c (confirm)
 *   on 68       -> expected within 1s of the 0x7c (live client answers +10ms)
 *   on d9       -> ★ the post-spawn frame from the 18:33 PLAY capture (sent
 *                  +11ms after the first 0x02) — required for play sessions;
 *                  the spectate capture (03:26) has none, so hold bots don't
 *   join packet -> 00+name = play (0x02 world stream) · 01 = spectate (0xF0 00 02
 *                  stream); a LATE 00+name switches a spectator to play (the
 *                  joinMode "hold" experiment — unknown on the real server)
 *   GET /kill   -> sends 0xF0 to every live bot (death -> respawn test)
 * A session that completes hello, 7B, e2, 7d(salt ✓), e5, 7e(s ✓), 68 and —
 * in play mode — d9 prints SESSION VALID — that is the byte-level bar the
 * bots must clear.
 * Run: node tools/fake-server.js [--port 9100] [--auto-kill seconds] [--strict]
 */

const http = require('http');
const WebSocket = require('ws');

const { buildSynthetic7A, solve7B, e2Digest, decrypt7d, parse7A, mulberry32, base36Encode, fnv1a32 } = require('../lib/crypto');

const argv = process.argv.slice(2);
const port = (() => {
  const i = argv.indexOf('--port');
  return i >= 0 ? parseInt(argv[i + 1], 10) : 9100;
})();
const autoKill = (() => {
  const i = argv.indexOf('--auto-kill');
  return i >= 0 ? parseInt(argv[i + 1], 10) : 0;
})();
const strict = argv.includes('--strict'); // kick like the real server on missing e5/7e

const server = http.createServer((req, res) => {
  if (req.url === '/kill') {
    killAll();
    res.writeHead(200); res.end('killed');
  } else if (req.url === '/stats') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(sessions.map((s) => ({ pid: s.pid, name: s.name, mode: s.mode, mouse: s.mouse, splits: s.splits, feeding: s.feeding, authed: !!s.authed, e5: s.gotE5, sevenE: s.got7e, s68: s.got68 })), null, 2));
  } else { res.writeHead(404); res.end('not found'); }
});

const wss = new WebSocket.Server({ server });
const sessions = [];
let pidSeq = 0x1000 + Math.floor(Math.random() * 0x1000);

function tag(s) { return `[S${String(s.pid).padStart(4, '0')}]`; }
const t0 = Date.now();
function now() { return `+${((Date.now() - t0) / 1000).toFixed(2)}s`; }

function sendWs(s, buf, label) {
  if (s.ws.readyState === WebSocket.OPEN) {
    s.ws.send(buf);
    console.log(`${now()} ${tag(s)} TX ${label} ${buf.length}B ${buf.toString('hex').slice(0, 96)}`);
  }
}

// live-captured shapes (harmless constants — 0x40 replayed verbatim)
function info40() {
  return Buffer.from([0x40, 0xc2, 0x2d, 0x00, 0x96, 0xe7, 0x96, 0xe7, 0x6a, 0x18, 0x6a, 0x18, 0x40, 0x00, 0x00, 0x00]);
}
function info0a() {
  const b = Buffer.alloc(13);
  b[0] = 0x0a;
  b.writeFloatLE(0x3eaaaaab, 9);
  return b;
}
function info44() {
  const b = Buffer.alloc(10);
  b[0] = 0x44; b[1] = 0x01;
  return b;
}
function info45() { return Buffer.from([0x45, 0x00, 0x00]); }
function infoEf() { return Buffer.from([0xef, 0x08]); }
function authAck() { return Buffer.from([0x47]); }

function checkComplete(s) {
  const needD9 = s.mode === 'play'; // the 18:33 play capture has d9; spectate (03:26) has none
  if (s.authed && s.gotE5 && s.got7e && s.got68 && (!needD9 || s.gotD9) && !s.valid) {
    s.valid = true;
    console.log(`${now()} ${tag(s)} ★ SESSION VALID — hello+7B+e2+7d(salt✓)+e5+7e(s✓)+68${needD9 ? '+d9' : ''} all present (real-server sequence complete)`);
  }
}

wss.on('connection', (ws) => {
  const s = {
    ws, pid: 0, name: null, mode: 'play', mouse: null, splits: 0, feeding: false,
    worldTimer: null, mouseLog: 0, authed: false, seen7b: false, seen7d: false,
    gotE5: false, got7e: false, got68: false, gotD9: false, valid: false, e5Warned: false,
  };
  sessions.push(s);
  console.log(`${now()} [----] connection #${sessions.length} — replaying the live server sequence`);

  const rng = mulberry32((Date.now() & 0xffffffff) ^ Math.floor(Math.random() * 1e9));
  s.challenge = buildSynthetic7A(rng);
  // server info frames first (as in the capture), challenge ~60ms in
  setTimeout(() => {
    sendWs(s, info40(), '0x40 info');
    sendWs(s, info0a(), '0x0a info');
    setTimeout(() => {
      sendWs(s, info44(), '0x44 info');
      sendWs(s, info45(), '0x45 info');
      sendWs(s, infoEf(), '0xef info');
      sendWs(s, s.challenge, '7A challenge');
    }, 30);
  }, 60);

  ws.on('message', (m) => {
    const buf = Buffer.from(m);
    if (!buf.length) return;
    const op = buf[0];
    switch (op) {
      case 0x00: { // join name — at connect (play) or LATE (spectator spawning)
        let name = '';
        for (let off = 1; off + 1 < buf.length; off += 2) {
          const c = buf.readUInt16LE(off);
          if (c === 0) break;
          name += String.fromCharCode(c);
        }
        const late = s.mode === 'spectate';
        s.name = name || '(unnamed)';
        s.mode = 'play';
        console.log(`${now()} ${tag(s)} RX 0x00 join name="${s.name}"${late ? ' (LATE join from spectate — spawning)' : ' (at connect, as the live play client)'}`);
        if (!s.pid) s.pid = pidSeq += 3;
        if (late && s.worldTimer) { // switch the stream to play mode
          clearInterval(s.worldTimer);
          startWorld(s);
        }
        break;
      }
      case 0x01: { // spectate join — the 2026-12-16 capture's "01 at open"
        s.mode = 'spectate';
        console.log(`${now()} ${tag(s)} RX 01 spectate join (hold mode — streaming the spectate view)`);
        if (!s.pid) s.pid = pidSeq += 3;
        break;
      }
      case 0xf0:
        console.log(`${now()} ${tag(s)} RX 0xF0 hello (f0 ${buf[1]?.toString(16)}) — connect hello acknowledged`);
        break;
      case 0x7b: {
        const len = buf.readUInt16LE(10);
        const answer = buf.toString('ascii', 12, 12 + len);
        const expect = solve7B(s.challenge).answer;
        const ok = answer === expect;
        s.seen7b = true;
        console.log(`${now()} ${tag(s)} RX 7B answer="${answer}" ${ok ? 'VALID' : `INVALID (expected ${expect})`}`);
        if (!ok) { sendWs(s, Buffer.from([0x15, 0x00, 0x11]), 'reject'); ws.close(); }
        break;
      }
      case 0xe2: {
        // capture framing: [e2][01][00][32 ascii][00] (36B); len16/raw accepted too
        let digest = null;
        let style = 'len16';
        if (buf.length === 36 && buf[1] === 0x01 && buf[2] === 0x00 && buf[35] === 0x00) {
          digest = buf.toString('ascii', 3, 35); style = 'capture';
        } else if (buf.length === 35) {
          digest = buf.toString('ascii', 3, 35);
        } else if (buf.length === 33) {
          digest = buf.toString('ascii', 1, 33); style = 'raw';
        }
        const expect = e2Digest(s.challenge, 'camlan');
        s.gotE2 = digest === expect;
        console.log(`${now()} ${tag(s)} RX e2 "${digest}" (${style} framing) ${s.gotE2 ? 'VALID' : `off (expected ${expect})`}`);
        break;
      }
      case 0x7d: {
        const len = buf.readUInt16LE(1);
        try {
          const json = decrypt7d(buf.subarray(3, 3 + len), s.challenge);
          const fp = JSON.parse(json);
          s.seen7d = true;
          s.mxSeen = fp.mx; // remembered for the 7e cross-check
          const f = parse7A(s.challenge);
          const saltOk = fp.salt === (f.t3 | 0);
          console.log(`${now()} ${tag(s)} RX 7d ${len}B decrypted OK — tv=${fp.tv} mx=${fp.mx}`);
          console.log(`${now()} ${tag(s)}    salt=${fp.salt} ${saltOk ? '== t3 ✓ (session-bound)' : `✗ MISMATCH (expected ${f.t3 | 0}) — real server: 1008 Invalid session`}${fp.checksumRef ? ` checksumRef=${fp.checksumRef}` : ''}${fp.b2 ? ` b2=${fp.b2}` : ''}`);
          if (!saltOk && strict) { ws.close(1008, 'Invalid session'); break; }
          if (s.seen7b) {
            // auth complete -> ack + pid (live order: 47 ack, 44, 45, then world)
            s.authed = true;
            sendWs(s, authAck(), '0x47 auth-ack');
            const pidBuf = Buffer.alloc(2); pidBuf.writeUInt16LE(s.pid, 0);
            sendWs(s, Buffer.concat([Buffer.from([0x44]), pidBuf]), '0x44 pid');
            sendWs(s, info45(), '0x45');
            // e5 watchdog: the live client answers the ack within ~1ms
            setTimeout(() => {
              if (!s.gotE5 && s.ws.readyState === WebSocket.OPEN) {
                console.log(`${now()} ${tag(s)} ⚠ no e5 within 1s of the auth ack — live bots with this gap got the 1008 "Invalid session" kick`);
                if (strict) { try { s.ws.close(1008, 'Invalid session'); } catch { /* ignore */ } }
              }
            }, 1000);
            startWorld(s);
          }
        } catch (e) {
          console.log(`${now()} ${tag(s)} RX 7d ${len}B — decrypt/parse failed: ${e.message}`);
        }
        break;
      }
      case 0xe5: {
        s.gotE5 = true;
        const shapeOk = buf.length === 10 && buf[0] === 0xe5 && buf[1] === 0x08 && buf[2] === 0x3c;
        console.log(`${now()} ${tag(s)} RX e5 ${buf.toString('hex')} ${shapeOk ? '(shape matches the live capture)' : `(unexpected shape — captured: e5083c290040420f000c)`}`);
        checkComplete(s);
        break;
      }
      case 0x7e: {
        s.got7e = true;
        const str = buf.toString('ascii', 2, 2 + buf[1]);
        const fields = {};
        for (const part of str.split('|')) { const [k, v] = part.split(':'); fields[k] = v; }
        // ★ the server-side cross-check: s must match the mx from the 7d
        let sOk = null;
        if (s.mxSeen) sOk = fields.s === base36Encode(fnv1a32(s.mxSeen));
        console.log(`${now()} ${tag(s)} RX 7e "${str}"${sOk === null ? '' : sOk ? ' — s == base36(fnv(mx)) ✓ VALID' : ` — s ✗ MISMATCH (expected ${base36Encode(fnv1a32(s.mxSeen))}) — real server: 1008 Invalid session`}`);
        if (strict && sOk === false) { ws.close(1008, 'Invalid session'); break; }
        // the live server confirms ~100ms later; the client answers with 68
        setTimeout(() => {
          sendWs(s, Buffer.from([0x7c, 0x00, 0x00, 0x00]), '0x7c confirm');
          setTimeout(() => {
            if (!s.got68) console.log(`${now()} ${tag(s)} ⚠ no 68 within 1s of the 0x7c confirm`);
          }, 1000);
        }, 100);
        checkComplete(s);
        break;
      }
      case 0x68: {
        s.got68 = true;
        console.log(`${now()} ${tag(s)} RX 68 ${buf.toString('hex')} (client-stat after the 0x7c)`);
        checkComplete(s);
        break;
      }
      case 0x10: {
        s.mouse = { x: buf.readInt32LE(1), y: buf.readInt32LE(5) };
        if (++s.mouseLog % 10 === 1) console.log(`${now()} ${tag(s)} RX 0x10 mouse ${s.mouse.x},${s.mouse.y} (1/10 logged)`);
        break;
      }
      case 0xcb: {
        s.splits++;
        console.log(`${now()} ${tag(s)} RX 0xCB split toward ${buf.readInt32LE(1)},${buf.readInt32LE(5)} (n=${buf[9]})`);
        break;
      }
      case 0xd7: s.feeding = true; console.log(`${now()} ${tag(s)} RX 0xD7 feed START`); break;
      case 0xd8: s.feeding = false; console.log(`${now()} ${tag(s)} RX 0xD8 feed STOP`); break;
      case 0xd9: {
        // the 18:33 play capture: d9 goes out ~11ms after the first 0x02 —
        // the post-spawn frame the v3.2 bot never sent
        let nick = '';
        for (let off = 1; off + 1 < buf.length; off += 2) {
          const c = buf.readUInt16LE(off);
          if (!c) break;
          nick += String.fromCharCode(c);
        }
        s.gotD9 = true;
        console.log(`${now()} ${tag(s)} RX 0xD9 post-spawn confirm "${nick}" ${s.mode === 'play' ? '(play — required, live-captured +11ms after the first 0x02)' : '(spectate session — unexpected)'}`);
        checkComplete(s);
        break;
      }
      case 0x47: console.log(`${now()} ${tag(s)} RX 0x47 ping`); break;
      default:
        console.log(`${now()} ${tag(s)} RX op 0x${op.toString(16)} ${buf.length}B ${buf.toString('hex').slice(0, 64)}`);
    }
  });

  ws.on('close', () => {
    clearInterval(s.worldTimer);
    const i = sessions.indexOf(s);
    if (i >= 0) sessions.splice(i, 1);
    let note = '';
    if (s.valid) note = ' [was VALID]';
    else {
      const missing = [];
      if (!s.seen7b) missing.push('7b');
      if (!s.gotE2) missing.push('e2');
      if (!s.seen7d) missing.push('7d');
      if (s.authed && !s.gotE5) missing.push('e5');
      if (s.authed && !s.got7e) missing.push('7e');
      if (s.got7e && !s.got68) missing.push('68');
      if (s.mode === 'play' && s.got68 && !s.gotD9) missing.push('d9');
      if (missing.length) note = ` [incomplete: ${missing.join('+')} missing]`;
    }
    console.log(`${now()} ${tag(s)} disconnected${s.name ? ` ("${s.name}")` : ''}${note}`);
  });
});

// remember the mx from the 7d for the later 7e cross-check (patch: set in the 7d case)
function startWorld(s) {
  // play mode: 0x02 world stream. Spectate mode mirrors the live capture:
  // the first frames are 0x02 (world preview, +89ms/+316ms in the capture),
  // then the stream switches to 0xF0 00 02 … (~1.1s in) — so a spectator
  // sees the 02-first trigger for its 7e exactly like the real client.
  if (s.worldTimer) clearInterval(s.worldTimer);
  s.worldN = 0;
  s.worldTimer = setInterval(() => {
    if (s.ws.readyState !== WebSocket.OPEN) return;
    if (s.mode === 'spectate') {
      if (s.worldN++ < 2) { sendWs(s, worldFrame(), '0x02 world (spectate preview)'); return; }
      const b = Buffer.from([0xf0, 0x00, 0x02, 0x3d, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xd5, 0x1a, 0x3f, 0x0c, 0x51, 0x02, 0x9f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x0a, 0x00]);
      sendWs(s, b, '0xF0 spectate world');
    } else {
      sendWs(s, worldFrame(), '0x02 world');
    }
  }, 500);
}

function leaderboardFrame() {
  const entries = [
    { pid: 0x001f, name: 'Tau' },
    { pid: 0x1124, name: 'NISSA' },
  ];
  const parts = [Buffer.from([0x31])];
  const c = Buffer.alloc(4); c.writeUInt32LE(entries.length, 0); parts.push(c);
  for (const e of entries) {
    const p = Buffer.alloc(2); p.writeUInt16LE(e.pid, 0); parts.push(p);
    const nb = Buffer.alloc((e.name.length + 1) * 2);
    for (let i = 0; i < e.name.length; i++) nb.writeUInt16LE(e.name.charCodeAt(i), i * 2);
    parts.push(nb);
  }
  return Buffer.concat(parts);
}

// minimal valid world update: no removals, no destruction, empty metadata,
// empty entity section — 7 bytes: 02 00 00 | 00 00 | 00 | 00
function worldFrame() {
  return Buffer.from([0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
}

function killAll() {
  for (const s of sessions) {
    clearInterval(s.worldTimer);
    if (s.ws.readyState === WebSocket.OPEN) {
      console.log(`${now()} ${tag(s)} TX 0xF0 (killing "${s.name || 'unnamed'}")`);
      // v3.3.6 test: keep the socket OPEN (real server behavior — the death
      // screen reuses the session) and switch the stream to spectate; the
      // client is expected to rejoin with a fresh 00+name on the same WS.
      s.ws.send(Buffer.from([0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
      s.mode = 'spectate';
      s.gotD9 = false;
      if (s.worldTimer) { clearInterval(s.worldTimer); }
      startWorld(s);
    }
  }
}

server.listen(port, '127.0.0.1', () => {
  console.log(`mock game server: ws://127.0.0.1:${port}  (GET /kill kills all, GET /stats${strict ? ', STRICT 1008 kicks on' : ''})`);
  if (autoKill) setInterval(killAll, autoKill * 1000);
  setInterval(() => {
    const alive = sessions.filter((s) => s.worldTimer).length;
    if (alive) console.log(`${now()} [stats] ${alive} connected bot(s), ${sessions.filter((x) => x.valid).length} session(s) VALID`);
  }, 5000).unref();
});
