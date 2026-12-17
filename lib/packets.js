'use strict';
/*
 * lib/packets.js — wire-format builders and parsers per the protocol
 * cheatsheets (GOTA.IO PROTOCOL CHECKPOINT / ZHENs / ZHENS2 v14.2).
 * All integers little-endian unless noted. Strings: UTF-16LE null-terminated.
 */

const OP = {
  NAME: 0x00,        // TX spawn/join: [0x00][name UTF-16LE][u16 0] — play clients send at connect (live-captured)
  SPECTATE: 0x01,    // TX spectate join: [0x01] — 1B (live-captured 2026-12-16: sent at open with hello+ping)
  WORLD: 0x02,       // RX world update (play mode) — first one means: we are alive
  MOUSE: 0x10,       // TX mouse: [0x10][i32 x][i32 y] — 9 bytes (live-captured; also sent PRE-auth by the spectate client)
  PLAYER_INFO: 0x15, // RX
  PING: 0x47,        // TX/RX ping — [0x47] 1B; client sends one at connect, server acks with IN 0x47 right after the 7d
  STAT68: 0x68,      // TX client-stat: [0x68][96 00] — sent once ~10ms after IN 0x7c (live-captured)
  LEADERBOARD: 0x31, // RX
  FPRINT_7E: 0x7e,   // TX fingerprint string: [0x7e][u8 len]["v:5|h:…|f:0|s:…|p:…|q:…|r:…"] — ~100ms after the first world frame (live-captured)
  CONFIRM_7C: 0x7c,  // RX server confirm (4B, "7c 00 00 00") — arrives ~100ms after our 7e
  E5: 0xE5,          // TX client-stat: 10B, sent 1ms after the IN 47 auth-ack (live-captured)
  HANDSHAKE: 0x40,   // RX server info (16B in the live capture)
  PID: 0x44,         // RX own PID (10B in the live capture)
  SPLIT_CB: 0xCB,    // TX directional split (what the live client uses): [0xCB][i32 x][i32 y][0x01]
  EJECT_START: 0xD7, // TX hold-to-feed
  EJECT_STOP: 0xD8,  // TX release-feed
  RENAME: 0xD9,      // TX [0xD9][name UTF-16LE][u16 0] — nickname change (live-captured)
  SPECTATE: 0xF0,    // RX spectate world update — arriving means: we are dead (or spectating)
  HELLO: 0xF0,       // TX connect hello: [0xF0][0x05] — version 5 (live-captured, sent before everything)
}

// ---------- TX builders ----------
function namePacket(name) {
  const nick = String(name || '').slice(0, 21); // observed max name length 21
  const buf = Buffer.alloc(1 + (nick.length + 1) * 2);
  buf[0] = OP.NAME;
  for (let i = 0; i < nick.length; i++) buf.writeUInt16LE(nick.charCodeAt(i), 1 + i * 2);
  buf.writeUInt16LE(0, 1 + nick.length * 2);
  return buf;
}

function mousePacket(x, y) {
  const buf = Buffer.alloc(9);
  buf[0] = OP.MOUSE;
  buf.writeInt32LE(Math.round(x) | 0, 1);
  buf.writeInt32LE(Math.round(y) | 0, 5);
  return buf;
}

// directional split toward world coords — the confirmed split opcode (v14.2)
function splitPacket(x, y, count = 1) {
  const buf = Buffer.alloc(10);
  buf[0] = OP.SPLIT_CB;
  buf.writeInt32LE(Math.round(x) | 0, 1);
  buf.writeInt32LE(Math.round(y) | 0, 5);
  buf[9] = count; // 0x01 observed; possibly split-count/flags
  return buf;
}

function ejectStartPacket() { return Buffer.from([OP.EJECT_START]); }
function ejectStopPacket() { return Buffer.from([OP.EJECT_STOP]); }

// connect hello — exact bytes the live client sends right after ws open (f0 05)
function helloPacket() { return Buffer.from([0xF0, 0x05]); }
// ping — 0x47, 1B (old-protocol keepalive; live client sends it at connect, server acks with IN 0x47)
function pingPacket() { return Buffer.from([0x47]); }

// spectate join — the 1B "01" the live client sends at open when joining as
// a spectator (play clients send 00+name instead). Used by joinMode "hold".
function spectatePacket() { return Buffer.from([0x01]); }

// e5 client-stat — the 10B frame the live client sends ~1ms after the IN 47
// auth-ack. Captured: e5 08 3c 29 00 40 42 0f 00 0c (byte 3 varies across
// sessions: 0x20, 0x28, 0x29, 0x2a, 0x5c — looks like a timing/RTT metric;
// 5 live samples, ALL within 32..92ms). The 'rtt' style plugs in the
// measured WS connect RTT clamped to that observed band — outside it is
// a value no real client has produced.
function e5Packet(style = 'capture', rttMs = 0x29) {
  if (style === 'off') return null;
  const out = Buffer.from([0xE5, 0x08, 0x3c, 0x29, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x0c]);
  if (style === 'rtt') out[3] = Math.max(0x20, Math.min(0x5c, Math.round(rttMs) || 0x29));
  return out;
}

// 68 client-stat — [0x68][96 00], sent once ~10ms after the server's 0x7c
// confirm frame (live-captured; content unexplored, replayed verbatim)
function stat68Packet() { return Buffer.from([0x68, 0x96, 0x00]); }

// 7e fingerprint string — [0x7e][u8 len]["v:5|h:…|f:0|s:…|p:…|q:…|r:…"]
// built by fp.buildSessionFingerprint (s must equal base36(fnv1a32(mx))!)
function fingerprint7EPacket(str) {
  const s = Buffer.from(String(str), 'ascii');
  if (s.length > 255) throw new Error('7e string too long');
  return Buffer.concat([Buffer.from([OP.FPRINT_7E, s.length]), s]);
}

// TX rename: [0xD9][name UTF-16LE][u16 0]
function renamePacket(name) {
  const nick = String(name || '').slice(0, 21);
  const buf = Buffer.alloc(1 + (nick.length + 1) * 2);
  buf[0] = OP.RENAME;
  for (let i = 0; i < nick.length; i++) buf.writeUInt16LE(nick.charCodeAt(i), 1 + i * 2);
  buf.writeUInt16LE(0, 1 + nick.length * 2);
  return buf;
}

function legacySplitPacket() { return Buffer.from([0x11]); } // dead old-protocol split (decimal 17) — knob only

// old-protocol hello (0xFF + 6 + "Gota.io x.x.x" + 0) — off by default, a
// troubleshooting knob in case the server still expects a version hello
function legacyHelloPacket(versionString) {
  const s = String(versionString || 'Gota.io 3.2.13');
  const buf = Buffer.alloc(3 + s.length);
  buf[0] = 0xff;
  buf[1] = 6;
  for (let i = 0; i < s.length; i++) buf[2 + i] = s.charCodeAt(i);
  buf[2 + s.length] = 0;
  return buf;
}

// ---------- RX parsing ----------
// leaderboard: [0x31][u32 count][count x ([u16 pid][UTF-16LE name null-term])]
function parseLeaderboard(buf) {
  try {
    const count = buf.readUInt32LE(1);
    const entries = [];
    let off = 5;
    for (let i = 0; i < count && off + 2 <= buf.length; i++) {
      const pid = buf.readUInt16LE(off); off += 2;
      let name = '';
      while (off + 1 < buf.length) {
        const c = buf.readUInt16LE(off);
        if (c === 0) { off += 2; break; }
        name += String.fromCharCode(c);
        off += 2;
      }
      entries.push({ pid, name });
    }
    return { count, entries, endOffset: off };
  } catch (e) {
    return { count: -1, entries: [], error: e.message };
  }
}

// ---------- utils ----------
function hexdump(buf, max = 64) {
  const slice = buf.length > max ? buf.subarray(0, max) : buf;
  let s = '';
  for (let i = 0; i < slice.length; i++) s += slice[i].toString(16).padStart(2, '0') + (i % 4 === 3 ? ' ' : '');
  return `${buf.length}B ${s.trim()}${buf.length > max ? ' …' : ''}`;
}

function opName(op) {
  switch (op) {
    case 0x02: return 'world';
    case 0x0a: return 'server-info-a';
    case 0x10: return 'mouse';
    case 0x15: return 'player-info';
    case 0x31: return 'leaderboard';
    case 0x40: return 'handshake';
    case 0x44: return 'pid';
    case 0x45: return 'server-info-b';
    case 0x47: return 'ping';
    case 0x5c: return 'server-info-c';
    case 0x68: return 'client-stat';
    case 0x7a: return 'challenge(7A)';
    case 0x7b: return 'answer(7B)';
    case 0x7c: return 'pong';
    case 0x7e: return 'fingerprint(7E)';
    case 0xc5: return 'server-info-d';
    case 0xd7: return 'eject-start';
    case 0xd8: return 'eject-stop';
    case 0xd9: return 'rename';
    case 0xe2: return 'version-proof(e2)';
    case 0xe5: return 'client-stat-e5';
    case 0xef: return 'server-info-e';
    case 0xf0: return 'spectate';
    default: return `op:0x${(op ?? -1).toString(16)}`;
  }
}

module.exports = {
  OP,
  namePacket, mousePacket, splitPacket, renamePacket,
  ejectStartPacket, ejectStopPacket, legacySplitPacket, legacyHelloPacket,
  helloPacket, pingPacket, spectatePacket, e5Packet, stat68Packet, fingerprint7EPacket,
  parseLeaderboard, hexdump, opName,
};
