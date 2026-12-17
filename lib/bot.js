'use strict';
/*
 * lib/bot.js — one gota.io bot connection.
 *
 * Lifecycle:
 *   idle -> connecting -> challenge(7A) -> authed(7B/e2/7d sent)
 *        -> spawned (live bots: first 0x02)   | observing (hold bots: 01 join)
 *        -> dead -> (manager respawns it)
 *
 * Login handshake — replays the live client TIMING exactly. Two captures:
 * spectate join 2026-12-16 03:26 (wss://213-245-254-51-ip.gota.io:1505) and
 * the PLAY join 2026-12-16 18:33 (wss://212-245-254-51-ip.gota.io:1502,
 * healthy session, stayed alive the whole capture):
 *   on open   -> TX f0 05 (hello) + 47 (ping) + join packet, SAME TICK:
 *                  play mode:  TX 00 + name
 *                  hold mode: TX 01 (spectate)
 *   +3ms      -> TX 10 mouse starts (PRE-AUTH, camera rest near map center,
 *                keeps flowing at ~25Hz while the user moves — the play
 *                client is NEVER silent between join and spawn)
 *   on 7A     -> TX 7B (VM answer) and TX e2 (version-proof) SAME TICK,
 *                then TX 7d (+5..15ms) — fingerprint with salt=t3 of THIS 7A
 *   IN 47     -> auth ack: TX e5 immediately (+1ms in the capture)
 *   IN 44     -> pid frame. ALL-ZERO IS NORMAL: the healthy 18:33 browser
 *                session got 44 00*9 too and stayed connected — v3.2's
 *                "denied at auth" reading of that byte pattern was wrong.
 *   first 02  -> world started: TX d9 (rename confirm, +8..20ms — the frame
 *                the v3.2 bot never sent), then TX 7e (+80..150ms) — s =
 *                base36(fnv1a32(mx)), matching the 7d we just sent
 *   IN 7c     -> TX 68 96 00 (~+10ms)
 *   periodic  -> TX 47 ping (default 25s); 0x10 mouse is event-driven
 *
 * Crypto is byte-perfect against all three live captures (7B answer, e2
 * digest, 7d salt, 7e s-field all reproduce exactly — incl. the 18:33
 * challenge). What the 18:33 capture added: the d9 post-spawn frame and
 * the pre-auth mouse stream — both below.
 *
 * joinMode (config):
 *   hold (v3.4.0 DEFAULT — "connect-only"): 01 at connect (spectate), full
 *         crypto handshake (7A→7B/e2/7d/e5→7e→7c→68) — then the bot SITS as
 *         a spectator; spawn() sends 00+name on command (the userscript's
 *         SPAWN button / live-slider). The 2026-12-16 03:26 spectate capture
 *         proves the real client does exactly this at the menu; the LATE
 *         00+name join is still the experiment — the server may or may not
 *         acknowledge it (5s timeout logged, bot stays spectating if not)
 *   instant: 00+name at connect — the proven live-client PLAY flow
 *   auth: no join packet at all until spawn()
 */

const { EventEmitter } = require('events');
const fs = require('fs');
const WebSocket = require('ws');
const { SocksProxyAgent } = require('socks-proxy-agent');
const { HttpsProxyAgent } = require('https-proxy-agent');

const { parse7A, solve7B, build7BFrame, e2Digest, buildE2Frame, build7DFrame, hex32 } = require('./crypto');
const P = require('./packets');
const { getOrCreateIdentity, buildSessionFingerprint, botName, botUserAgent } = require('./fp');

const randInt = ([lo, hi]) => lo + Math.floor(Math.random() * (hi - lo + 1));

class Bot extends EventEmitter {
  constructor(opts) {
    super();
    this.id = opts.id;
    this.gameUrl = opts.gameUrl;
    this.origin = opts.origin || null;
    this.userAgent = opts.userAgent;
    this.proxy = opts.proxy || null;        // {host, port, username, password, protocol}
    this.profile = opts.profile || 'camlan';
    this.stdKeys = opts.stdKeys || null;
    this.cfg = opts.cfg || {};
    this.joinMode = opts.joinMode === 'hold' ? 'hold' : (opts.joinMode === 'auth' ? 'auth' : 'instant');
    this.transport = opts.transport === 'tunnel' ? 'tunnel' : 'direct';
    this.hubTransport = opts.hubTransport || null; // hub tunnel relay (tunnel mode)
    this.logFn = opts.log || (() => {});
    this.verbose = !!(this.cfg.verbose || this.cfg.testMode);

    this.name = botName(this.id, this.cfg);
    this.identity = getOrCreateIdentity(this.id, this.cfg); // stable per-bot "machine" (persisted in identities.json across restarts)
    this.ws = null;
    this.state = 'idle';
    this.mouse = null;           // last known player mouse {x, y}
    this.lastUserMouseAt = 0;     // when the hub last relayed the master's mouse
    this.anchor = null;          // wander center (master's last target, or spawn)
    this.wanderPhase = Math.random() * Math.PI * 2;
    this.lastSentTarget = null;   // last 0x10 target we actually transmitted
    this.lastMouseSendAt = 0;
    this.spawnedAt = 0;           // when we entered the world (backoff metric)
    this.feedHeld = false;
    this.lastWorld = 0;
    this._worldSeen = false;      // per-connection: first 0x02 of THIS life
    this._spawnRequested = false; // hold mode: user asked to spawn
    this._spawnWanted = false;    // spawn asked before auth completed
    this.autoSpawn = false;       // manager: respawn under the live-slider limit
    this._7dSent = false;
    this._e5Sent = false;
    this._e5Pending = false;
    this._7eSent = false;
    this._68Sent = false;
    this._connectRttMs = 0;
    this._dialedAt = 0;
    this.stats = { framesRx: 0, worldRx: 0, splits: 0, deaths: 0, connects: 0 };
    this.timers = [];
    // ---- same-socket cell respawn (v3.3.6) ----
    // captured live 2026-12-17 09:01:36 (the browser rejoined mid-session on
    // the SAME socket): dead -> TX 00+name -> first 0x02 -> TX d9+name.
    // NO new 7A/7B/7d/7e — the session stays valid across cell deaths.
    this._deathsThisSocket = 0;
    this._cellBackoffMs = 0;
    this._cellRespawnTimer = null;
    this._rejoining = false;
    this._rejoinSent = false;
    this._protoQueue = [];
    this._connectProto = null;
  }

  // every bot line carries connect-relative timing (capture-style): the
  // hub adds the wall clock, this adds "+123ms" since THIS dial — together
  // they answer "how long between the 02 and the kick?"
  _relMs() { return this._dialedAt ? Math.max(0, Date.now() - this._dialedAt) : 0; }

  log(msg) {
    this.emit('log', `[B${this.id} +${this._relMs()}ms] ${msg}`);
  }

  dlog(msg) { // debug-only line (verbose/test mode)
    if (this.verbose) this.log(msg);
  }

  // ---------------------------------------------------------------- dial
  start() {
    this.stopping = false;
    this.state = 'connecting';
    this.stats.connects++;
    this._worldSeen = false;
    this.spawnedAt = 0; // stale lifetimes must not count as "lived" on a new dial
    this._7dSent = this._e5Sent = this._e5Pending = false;
    this._7eSent = this._68Sent = this._7cSeen = false;
    this._spawnRequested = false;
    this._spawnWanted = false;
    if (!this.proxy) {
      this._protoQueue = ['direct'];
    } else {
      // v3.4.0: proxies.txt can carry any kind — map the protocol to the exact
      // transport. 'auto' (bare host:port lines) still tries socks5 → http.
      const p = (this.proxy.protocol || 'auto').toLowerCase();
      if (p === 'socks5' || p === 'socks5h') this._protoQueue = ['socks5'];
      else if (p === 'socks4' || p === 'socks4a') this._protoQueue = [p];
      else if (p === 'http') this._protoQueue = ['http'];
      else if (p === 'https') this._protoQueue = ['https'];
      else this._protoQueue = ['socks5', 'http'];
    }
    this._dialNext();
  }

  _dialNext() {
    // tunnel mode: the browser owns the socket — no transports to try here
    if (this.transport === 'tunnel') { this._dial('tunnel'); return; }
    const proto = this._protoQueue.shift();
    if (!proto) {
      this.state = 'dead';
      this.log(`connect failed via all transports (${this.proxy ? `${this.proxy.host}:${this.proxy.port}` : 'direct'})`);
      this.emit('dead', this, 'connect-failed');
      return;
    }
    this._connectProto = proto;
    this._dial(proto);
  }

  _dial(proto) {
    // browser tunnel: perfect Chrome TLS + upgrade headers + cookies by
    // construction — the 2026-12-16 test showed the server flags our
    // Node socket AT CONNECT (zero 0x44 pid before the challenge)
    if (proto === 'tunnel') {
      if (!this.hubTransport) {
        this.state = 'dead';
        this.log('transport=tunnel but no hub connection — cannot dial');
        this.emit('dead', this, 'no-tunnel');
        return;
      }
      const { TunnelSocket } = require('./tunnel');
      this._dialedAt = Date.now();
      const ws = new TunnelSocket(this.id, this.gameUrl, this.hubTransport);
      this.ws = ws;
      this._wireSocket(ws);
      return;
    }
    let agent = null;
    const p = this.proxy;
    try {
      if ((proto === 'socks5' || proto === 'socks5h' || proto === 'socks4' || proto === 'socks4a') && p) {
        const auth = p.username ? `${encodeURIComponent(p.username)}:${encodeURIComponent(p.password)}@` : '';
        agent = new SocksProxyAgent(`${proto}://${auth}${p.host}:${p.port}`, { timeout: 15000 });
      } else if ((proto === 'http' || proto === 'https') && p) {
        const auth = p.username ? `${encodeURIComponent(p.username)}:${encodeURIComponent(p.password)}@` : '';
        agent = new HttpsProxyAgent(`${proto}://${auth}${p.host}:${p.port}`, { timeout: 15000 });
      }
    } catch (e) {
      this.log(`agent build failed (${proto}): ${e.message}`);
      this._dialNext();
      return;
    }

    const headers = { 'User-Agent': this.userAgent };
    if (this.origin) headers['Origin'] = this.origin;
    // make the HTTP upgrade look like the browser it claims to be — a bare
    // ws-library upgrade (no Sec-Fetch/sec-ch-ua) is an instant bot tell at
    // transports that check, and costs nothing where they don't
    const m = /Chrome\/(\d+)/.exec(this.userAgent || '');
    const major = m ? m[1] : '131';
    headers['Accept-Language'] = 'en-US,en;q=0.9';
    headers['Cache-Control'] = 'no-cache';
    headers['Pragma'] = 'no-cache';
    headers['Sec-Fetch-Dest'] = 'websocket';
    headers['Sec-Fetch-Mode'] = 'websocket';
    headers['Sec-Fetch-Site'] = 'same-site';
    headers['sec-ch-ua'] = `"Chromium";v="${major}", "Not_A Brand";v="24"`;
    headers['sec-ch-ua-mobile'] = '?0';
    headers['sec-ch-ua-platform'] = '"Windows"';

    const wsOpts = {
      headers,
      handshakeTimeout: 15000,
      // Chrome ALWAYS offers permessage-deflate on WS upgrades — a bare
      // upgrade without Sec-WebSocket-Extensions is a transport-level tell
      perMessageDeflate: true,
    };
    if (agent) wsOpts.agent = agent;

    this.dlog(`dialing ${this.gameUrl}${proto !== 'direct' ? ` via ${proto} ${p.host}:${p.port}` : ' (direct)'}`);
    this._dialedAt = Date.now();
    const ws = new WebSocket(this.gameUrl, wsOpts);
    this.ws = ws;
    this._wireSocket(ws);
  }

  _wireSocket(ws) {
    // stale-socket guards: only react to events from the CURRENT socket
    ws.on('open', () => { if (this.ws === ws) this._onOpen(); });
    ws.on('message', (data) => { if (this.ws === ws) this._onFrame(Buffer.from(data)); });
    ws.on('close', (code, reason) => { if (this.ws === ws) this._onClose(code, reason && reason.toString()); });
    ws.on('error', (err) => { if (this.ws === ws) this._onError(err); });
  }

  _onOpen() {
    if (this.stopping) return;
    this.state = 'challenge';
    this._connectRttMs = Math.max(1, Date.now() - this._dialedAt);
    this.log(`connected to ${this.gameUrl}${this.transport === 'tunnel' ? ' via browser-tunnel' : (this._connectProto !== 'direct' ? ` via ${this._connectProto}` : '')} as "${this.name}" (${this.joinMode})`);
    const hs = this.cfg.handshake || {};
    if (hs.sendLegacyHello) {
      this.send(P.legacyHelloPacket(hs.legacyVersionString));
      this.dlog('sent legacy hello (0xFF 06 "Gota.io ...")');
    }
    // live-captured connect burst (2026-12-16: f0 05 + 47 + join, same tick)
    if (hs.sendClientHello !== false) {
      this.send(P.helloPacket());           // f0 05
      this.send(P.pingPacket());            // 47
    }
    if (this.joinMode === 'hold') {
      this.send(P.spectatePacket());        // 01 — spectate join, spawn comes later
      this.dlog('TX 01 (spectate join, hold mode)');
    } else if (this.joinMode === 'auth') {
      this.dlog('auth-only join mode — no join packet until spawn()');
    } else if (hs.nameAtConnect !== false) {
      this.send(P.namePacket(this.name));   // 00 + name, pre-auth
      this.dlog(`TX 00 join name "${this.name}" (pre-auth)`);
    }
    // the 18:33 PLAY capture: 0x10 starts ~3ms after the join packet and
    // keeps flowing BEFORE the challenge/spawn (camera rest near map
    // center, gentle drift, ~25Hz while moving). A session that is silent
    // from join to spawn reads as a bot — default ON.
    if (hs.preAuthMouse !== false) this._startPreAuthMouse();
    else if (hs.mouseAtConnect) { // legacy single-frame knob (tests)
      const first = this.mouse || { x: 0, y: 0 };
      this.send(P.mousePacket(first.x, first.y));
      this.dlog('TX 10 pre-auth camera position');
    }
    const pingMs = hs.pingIntervalMs != null ? hs.pingIntervalMs : 25000;
    if (pingMs) {
      const t = setInterval(() => {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) this.send(P.pingPacket());
      }, pingMs);
      this.timers.push(t); // cleared in _teardown (Node: clearTimeout handles intervals too)
    }
    const t = hs.challengeTimeoutMs || 5000;
    this.timers.push(setTimeout(() => {
      if (this.state === 'challenge') {
        this.log(`no 7A challenge within ${t}ms — see README troubleshooting`);
        this._teardown('challenge-timeout');
        this.state = 'dead';
        this.emit('dead', this, 'challenge-timeout');
      }
    }, t));
  }

  _onError(err) {
    if (this.stopping) return;
    if (this.state === 'connecting' && this._protoQueue.length) {
      this.dlog(`transport ${this._connectProto} failed (${err.message}), falling back`);
      this._dialNext();
      return;
    }
    this.dlog(`ws error: ${err.message}`);
  }

  _onClose(code, reason) {
    if (this.stopping) return;
    if (this.state === 'connecting' && this._protoQueue.length) {
      this.dlog(`transport ${this._connectProto} closed pre-open (${code}), falling back`);
      this._dialNext();
      return;
    }
    const wasAlive = this.state === 'spawned' || this.state === 'authed' || this.state === 'challenge' || this.state === 'observing' || this.state === 'respawning';
    // still in 'challenge' = the 7A never arrived: the server refused the
    // CONNECTION (IP flag / rate limit / empty ack), not our auth frames.
    const hadChallenge = this.state !== 'challenge';
    this._teardown(`closed (${code}${reason ? ` ${reason}` : ''})`);
    if (wasAlive) {
      this.state = 'dead';
      // the close CODE is the diagnosis (keep it in the died line):
      //   1008 'Invalid session' = auth verdict on our frames
      //   1013 'temporarily unavailable' / bare = connection-layer refusal
      const tail = `closed ${code}${reason ? ` '${reason.slice(0, 80)}'` : ''}`;
      if (!hadChallenge) {
        this.emit('dead', this, `no-challenge (${tail})`);
        this.log(`◀ ${tail} — no 7A challenge ever arrived: the server refused this connection BEFORE auth (IP flag / rate limit), not a frame-level rejection`);
      } else {
        this.emit('dead', this, `ws-${tail}`);
      }
    }
  }

  _teardown(why) {
    for (const t of this.timers) clearTimeout(t);
    this.timers = [];
    if (this.mouseLoop) { clearInterval(this.mouseLoop); this.mouseLoop = null; }
    if (this.preMouseLoop) { clearInterval(this.preMouseLoop); this.preMouseLoop = null; }
    if (this.watchdog) { clearInterval(this.watchdog); this.watchdog = null; }
    if (this.ws) {
      const w = this.ws;
      this.ws = null; // events from this socket are now ignored
      try { w.removeAllListeners(); } catch { /* ignore */ }
      // ws emits 'error' ("closed before established") when aborted mid-connect;
      // with our listeners removed that would crash the hub — re-attach a no-op.
      try { w.on('error', () => {}); } catch { /* ignore */ }
      try { w.terminate(); } catch { /* ignore */ }
    }
    this.dlog(`torn down (${why})`);
  }

  destroy() {
    this.stopping = true;
    this._teardown('destroy');
    this.state = 'idle';
  }

  // ---------------------------------------------------------------- frames in
  _onFrame(buf) {
    if (!buf || !buf.length) return;
    this.stats.framesRx++;
    const op = buf[0];
    if (this.verbose) {
      this.dlog(`RX ${P.opName(op)} ${P.hexdump(buf)}`);
    }
    switch (op) {
      case 0x7a: this._onChallenge(buf); break;
      case 0xf0: {
        // f0 00 02 … = spectate world stream. For a LIVE bot that means the
        // cell died. v3.3.6 default: respawn ON THE SAME SOCKET (what the
        // real client does — the captured 09:01:36 rejoin). The old behavior
        // (teardown + full reconnect) is kept behind cellAutoRespawn:false.
        if (this.state === 'spawned') {
          this.stats.deaths++;
          if (this.cfg.cellAutoRespawn === false) {
            this.log('died (0xF0 spectate stream started)');
            this._teardown('death-f0');
            this.state = 'dead';
            this.emit('dead', this, 'died-f0');
          } else {
            this._cellDied();
          }
        } else if (this.state === 'authed') {
          // v3.4.0 hold-mode fix: a spectate stream that starts with 0xF0
          // directly (no 0x02 preview first) is still "the world started" —
          // without this branch the bot sat in 'authed' forever, never sent
          // its 7e and hung half-logged-in. Now it becomes an observer and
          // completes the login like the captured spectate client.
          this.lastWorld = Date.now();
          this._onObserving();
        } else if (this.state === 'observing' || this.state === 'respawning') {
          this.lastWorld = Date.now(); // dead/spectating still streams the world
        }
        break;
      }
      case 0x02: {
        this.lastWorld = Date.now();
        this.stats.worldRx++;
        if (!this._worldSeen) {
          this._worldSeen = true;
          if (this._rejoining) {
            // dead-but-connected: a 0x02 here may be the spectate PREVIEW
            // (2 frames before the stream switches to 0xF0) — only a 0x02
            // AFTER our rejoin 00+name means we exist in the world again
            if (this._rejoinSent) {
              this._rejoining = false;
              this._spawnRequested = true;
              this._onAlive();
            }
          } else if (this._spawnRequested || this.joinMode === 'instant') this._onAlive();
          else this._onObserving();
        }
        break;
      }
      case 0x47: {
        // first 47 after auth = the ack the live client answers with e5
        if (!this._e5Sent && (this.state === 'authed' || this.state === 'spawned' || this.state === 'observing')) {
          if (this._7dSent) this._sendE5();
          else this._e5Pending = true; // ack raced our 7d — send e5 right after it
        }
        this.dlog('RX 47 ping/ack');
        break;
      }
      case 0x7c: {
        // server confirm ~100ms after our 7e; the live client answers 68 96 00.
        // Logged at info level: "7e sent → did the 7c ever arrive?" is the
        // fork between "fingerprint rejected" and "post-confirm kick".
        if (!this._7cSeen) this.log('◀7c server confirm (session accepted this far)');
        this._7cSeen = true;
        if (!this._68Sent && (this.cfg.handshake || {}).send68 !== false) {
          this._68Sent = true;
          const d = randInt((this.cfg.handshake || {}).stat68DelayMs || [8, 15]);
          this.timers.push(setTimeout(() => {
            if (this.ws) { this.send(P.stat68Packet()); this.log('▶68 client-stat (after 7c)'); }
          }, d));
        }
        break;
      }
      case 0x31: {
        if (this.verbose) {
          const lb = P.parseLeaderboard(buf);
          this.dlog(`leaderboard: ${lb.entries.map((e) => `${e.name}(${e.pid})`).join(', ')}`);
        }
        break;
      }
      case 0x40: {
        // server info: two u16 fields carry world-size candidates ([4:6],
        // [8:10], each duplicated). Take the plausible one (500..30000),
        // preferring the larger — used for believable spawn anchors.
        if (buf.length >= 12) {
          let half = 0;
          for (const off of [8, 4]) {
            const v = buf.readUInt16LE(off);
            if (v > 500 && v < 30000 && v > half) half = v;
          }
          if (half) this.worldHalf = half;
        }
        this.dlog(`RX server-info 0x40 (worldHalf=${this.worldHalf || '?'})`);
        break;
      }
      case 0x44: {
        // pid frame — ALL-ZERO IS NORMAL on this build: the healthy 18:33
        // browser session (played minutes, no kick) received 44 00*9 exactly
        // like our bots do. v3.2 called this "denied at auth"; that reading
        // was wrong and is retired — do not treat it as a verdict.
        this.dlog(`RX pid ${P.hexdump(buf, 16)}`);
        break;
      }
      case 0x45: this.dlog('RX server-info 0x45'); break;
      case 0x15: this.dlog('RX player-info 0x15'); break;
      default: this.dlog(`RX ${P.opName(op)}`); break;
    }
  }

  // ---------------------------------------------------------------- challenge
  // ---- donor library (v3.3.6, tightened in v3.4.0) ----
  // --clone with ONE captured browser identity = that donor backs exactly
  // ONE bot (botsPerDonor default 1 — "1 identity per bot": a machine with
  // many simultaneous tabs is its own farm tell, and 18 sessions wearing
  // one machine ID is a one-line server-side dedup). With several donors
  // captured (join once per browser/profile) the bots spread across them
  // round-robin, one bot per donor; the rest keep their own synthetic
  // per-bot identity (identities.json — unique mx per bot, stable across
  // restarts).
  _donorFP() {
    if (!this.cfg.cloneFP) return null;
    const list = this.cfg._browserFPs;
    if (Array.isArray(list) && list.length) {
      const perDonor = this.cfg.botsPerDonor || 1;
      if (this.id >= list.length * perDonor) return null; // over the tab cap — synthetic identity
      return list[this.id % list.length];
    }
    return this.cfg._browserFP || null;
  }

  _onChallenge(frame) {
    if (this.state !== 'challenge' && this.state !== 'authed') return;
    this.state = 'authed';
    const f = parse7A(frame);
    const sol = solve7B(frame);
    this.log(`◀7A ver=${f.ver} room=${f.room} nonce=${hex32(f.nonce)} table=[${f.table}]`);
    this.dlog(`  7A raw: ${frame.toString('hex')}`);

    // live client: 7B and e2 go out on the SAME tick, 7d ~10ms later
    this.log(`▶7B answer=${sol.answer} + ▶e2 (same tick, live-client timing)`);
    this.send(build7BFrame(frame));
    try {
      const digest = e2Digest(frame, this.profile, this.stdKeys);
      this.send(buildE2Frame(digest, (this.cfg.handshake || {}).e2FrameStyle || 'capture'));
      this.dlog(`▶e2 ${digest} (${this.profile})`);
    } catch (e) {
      this.log(`e2 FAILED: ${e.message}`);
    }

    const hs = this.cfg.handshake || {};
    const d7 = randInt(hs.d7DelayMs || [5, 15]);
    this.timers.push(setTimeout(() => {
      if (!this.ws) return;
      // the fingerprint is built HERE: its salt binds it to this challenge.
      // --clone: the hub decoded the browser's OWN 7d → this bot resends the
      // browser's ENTIRE blob (salt re-bound to OUR challenge) + the browser's
      // 7e verbatim. --replay7e: the browser's real h/p/q/r replace ours (s
      // stays derived from OUR mx). Before a capture arrives the bot falls
      // back to its own identity values — the log line says which mode each
      // attempt used.
      const clone = this._donorFP();
      const ov = (!clone && this.cfg.replay7e && this.cfg._browser7eFields) || null;
      const fp = buildSessionFingerprint(this.identity, frame, {
        profile: this.profile,
        seveneOverride: ov,
        browserFP: clone,
      });
      this._sessionFP = fp;
      if (this.cfg.saveCaps) {
        try { fs.appendFileSync(this.cfg.saveCaps, `${JSON.stringify({ t: 'bot7d', id: this.id, mx: fp.mx, sevenE: fp.sevenE, replay: !!ov, clone: !!clone, mode: clone ? 'donor' : (ov ? 'replay7e' : 'fresh'), diceT: fp.diceT, json: fp.json })}\n`); } catch { /* ignore */ }
      }
      this.send(build7DFrame(Buffer.from(fp.json, 'utf8'), frame));
      this._7dSent = true;
      this.log(`▶7d ${fp.json.length}B (salt=t3 ✓, ${clone ? 'BROWSER IDENTITY DONOR — their mx/cv/au/ft/ti/dq verbatim + CHALLENGE DICE derived from our own 7A (server-issued: t=answerInt, B=t4, cr=b36(t4&0xff))' : `mx=${fp.mx}`}${ov ? ', 7e=REPLAY(browser h/p/q/r + own s)' : ''})`);
      if (this._e5Pending) this._sendE5();
      // late spawn requested while we were still handshaking (hold/auth modes)
      if (this._spawnWanted && this.joinMode !== 'instant') {
        this._spawnWanted = false;
        this._doSpawn();
      } else if (this.autoSpawn && this.joinMode !== 'instant') {
        // respawned while under the live-slider limit — spawn right after auth
        this.autoSpawn = false;
        this._spawnRequested = true;
        this._doSpawn();
      }
    }, d7));
  }

  _sendE5() {
    if (this._e5Sent) return;
    const hs = this.cfg.handshake || {};
    if (hs.e5Style === 'off') { this._e5Sent = true; return; }
    this._e5Sent = true;
    // default 'rtt': byte 3 looks like a timing metric (observed 0x25..0x5c
    // across captures) — claiming 41ms through a proxy whose real RTT is
    // 200ms is exactly the kind of inconsistency a server can measure
    const style = hs.e5Style || 'rtt';
    const pkt = P.e5Packet(style, this._connectRttMs);
    if (pkt) {
      this.send(pkt);
      this.log(`▶e5 ${style}${style === 'rtt' ? ` (rtt=${this._connectRttMs}ms)` : ''}`);
    }
  }

  // a plausible anchor when the master hasn't given us a position yet:
  // NOT (0,0) — a cursor pinned to the exact world center is a bot tell
  _defaultAnchor() {
    const half = this.worldHalf || 4500;
    const rad = half * 0.3;
    return {
      x: Math.round((Math.random() * 2 - 1) * rad),
      y: Math.round((Math.random() * 2 - 1) * rad),
    };
  }

  // first 0x02 while live = we exist in the world
  _onAlive() {
    if (this.state === 'spawned') return;
    this.state = 'spawned';
    this.spawnedAt = Date.now();
    this.log('alive — 0x02 world stream started');
    this._afterWorld();
    // ★ the 18:33 play capture: the client sends a d9 (rename/nick confirm)
    // +11ms after the first world frame — the one auth-adjacent frame the
    // v3.2 bot NEVER sent. Content: the bot's own stable name.
    const hs = this.cfg.handshake || {};
    if (hs.sendD9 !== false) {
      const dD9 = randInt(hs.d9DelayMs || [8, 20]);
      this.timers.push(setTimeout(() => {
        if (this.ws && this.state === 'spawned') {
          this.send(P.renamePacket(this.name));
          this.log(`▶d9 "${this.name}" (+${dD9}ms, the live-client post-spawn frame)`);
        }
      }, dD9));
    }
    // first input goes out immediately — the real client transmits its cursor
    // position the moment it spawns; a session that never sends input reads
    // as a bot ("Invalid session" kick).
    const first = this.mouse || this.anchor || this._defaultAnchor();
    this.anchor = { x: first.x, y: first.y };
    this.lastSentTarget = { x: first.x, y: first.y };
    this.lastMouseSendAt = Date.now();
    this.send(P.mousePacket(first.x, first.y));
    if (this.feedHeld) {
      this.send(P.ejectStartPacket());
      this.dlog('re-applied held feed after respawn');
    }
    this._startLoops();
    // safety: authed but never became alive (a respawning cell has its own
    // 5s rejoin guard in _cellDied — this one must not fire while dead)
    this.timers.push(setTimeout(() => {
      if (this.state === 'authed' && this.ws) {
        this.log('no world stream after auth — treating as dead');
        this._teardown('no-world');
        this.state = 'dead';
        this.emit('dead', this, 'no-world');
      }
    }, 8000));
  }

  // first 0x02 while holding = spectate world view (not spawned)
  _onObserving() {
    if (this.state === 'observing') return;
    this.state = 'observing';
    const first = this.mouse || this._defaultAnchor();
    this.anchor = { x: first.x, y: first.y }; // camera drifts around here
    this.log('observing (spectate session, holding — not spawned)');
    this._afterWorld();
    this._startLoops(); // gentle camera drift keeps the session warm
  }

  // 7e goes out ~100ms after the first world frame, whatever the mode
  _afterWorld() {
    if (this._7eSent) return;
    this._7eSent = true;
    const hs = this.cfg.handshake || {};
    if (hs.send7e === false) return;
    const d = randInt(hs.sevenEDelayMs || [80, 150]);
    this.timers.push(setTimeout(() => {
      if (!this.ws || !this._sessionFP) return;
      this.send(P.fingerprint7EPacket(this._sessionFP.sevenE));
      const note = this._sessionFP.cloned
        ? ' (browser machine identity + CHALLENGE DICE from our own 7A — h/p/q/r/b2/checksumRef all server-verifiable)'
        : this.cfg.cloneFP && !this._donorFP()
          ? ' (⚠ identity donor armed but no browser fingerprint captured yet — this attempt used our own identity values; join the game once in your browser, wait for "clone armed", let it respawn)'
          : this.cfg.cloneFP && this.id >= ((this.cfg._browserFPs || []).length || 1) * (this.cfg.botsPerDonor || 2)
            ? ' (⚠ over the botsPerDonor tab cap — synthetic identity this attempt)'
            : this.cfg.replay7e && !this.cfg._browser7eFields
            ? ' (⚠ replay7e armed but no browser 7e captured yet — this attempt used our own identity values; wait for "replay armed" and let it respawn)'
            : '';
      this.log(`▶7e ${this._sessionFP.sevenE}${note}`);
    }, d));
  }

  // ---------------------------------------------------------------- pre-auth mouse
  // The 18:33 play capture: 0x10 frames flow from +3ms after the join packet
  // (BEFORE the 7A challenge) — the camera resting near map center, small
  // drift, ~25Hz while moving. The bot's cursor parks near center and
  // twitches until spawn, then the main loop takes over.
  _preSpawnAnchor() {
    return {
      x: Math.round((Math.random() * 2 - 1) * 1200),
      y: Math.round((Math.random() * 2 - 1) * 1200),
    };
  }

  _startPreAuthMouse() {
    if (this.preMouseLoop) return;
    if (!this.anchor) this.anchor = this._preSpawnAnchor();
    this.lastSentTarget = { x: this.anchor.x, y: this.anchor.y };
    this.lastMouseSendAt = Date.now();
    this.send(P.mousePacket(this.anchor.x, this.anchor.y));
    this.dlog(`TX 10 pre-auth camera ${this.anchor.x},${this.anchor.y} (rest near center, like the capture)`);
    this.preMouseLoop = setInterval(() => {
      if (this.state === 'spawned' || this.state === 'observing') { this._stopPreAuthMouse(); return; }
      // gentle random walk (±40) — a resting cursor still twitches
      this.anchor.x += Math.round((Math.random() - 0.5) * 80);
      this.anchor.y += Math.round((Math.random() - 0.5) * 80);
      this.lastSentTarget = { x: this.anchor.x, y: this.anchor.y };
      this.lastMouseSendAt = Date.now();
      this.send(P.mousePacket(this.anchor.x, this.anchor.y));
    }, 400);
  }

  _stopPreAuthMouse() {
    if (this.preMouseLoop) { clearInterval(this.preMouseLoop); this.preMouseLoop = null; }
  }

  _startLoops() {
    this._stopPreAuthMouse(); // spawn/observing: the main mouse loop owns 0x10 now
    if (this.mouseLoop || this.watchdog) return; // same-socket respawn: loops already running
    const hz = this.cfg.mouseHz || 25;
    const freshMs = this.cfg.inputFreshMs != null ? this.cfg.inputFreshMs : 900;
    const spectating = this.state === 'observing';
    // spectate camera: lazier cadence, longer keepalive (the live spectate
    // client only sent 0x10 while the camera was moving)
    const keepaliveMs = this.cfg.mouseKeepaliveMs != null
      ? this.cfg.mouseKeepaliveMs
      : (spectating ? 2000 : 400);
    const wanderR = this.cfg.inputWanderRadius != null ? this.cfg.inputWanderRadius : 140;
    const wanderOn = this.cfg.inputWander !== false;
    this.mouseLoop = setInterval(() => {
      // 'respawning' = cell dead, socket alive — the real client keeps
      // moving its camera cursor on the death screen, so 0x10 keeps flowing
      if (this.state !== 'spawned' && this.state !== 'observing' && this.state !== 'respawning') return;
      let target;
      if (this.mouse && Date.now() - this.lastUserMouseAt < freshMs) {
        target = this.mouse;                        // master active — follow exactly
      } else if (wanderOn) {
        // master idle — slow per-bot drift around the anchor (Lissajous-ish,
        // period ~10-16s, radius ~140 world units): the bot stays where the
        // master left it while the 0x10 cadence stays alive like a real client
        if (!this.anchor) this.anchor = { x: 0, y: 0 }; // guard: early frames
        this.wanderPhase += (spectating ? 0.008 : 0.021 + (this.id % 5) * 0.004) * (hz / 25);
        const r = wanderR * (0.35 + 0.3 * Math.sin(this.wanderPhase * 0.37));
        target = {
          x: Math.round(this.anchor.x + Math.cos(this.wanderPhase) * r),
          y: Math.round(this.anchor.y + Math.sin(this.wanderPhase * 1.13) * r),
        };
      } else {
        target = this.mouse || this.anchor || { x: 0, y: 0 };
      }
      // event-driven send policy: TX when the target moved (like a mousemove),
      // plus a keepalive so silence never exceeds mouseKeepaliveMs
      const moved = !this.lastSentTarget
        || Math.abs(target.x - this.lastSentTarget.x) >= 2
        || Math.abs(target.y - this.lastSentTarget.y) >= 2;
      const due = Date.now() - this.lastMouseSendAt >= keepaliveMs;
      if (target && (moved || due)) {
        this.lastSentTarget = { x: target.x, y: target.y };
        this.lastMouseSendAt = Date.now();
        this.send(P.mousePacket(target.x, target.y));
      }
    }, Math.round(1000 / hz));
    this.watchdog = setInterval(() => {
      if (this.state !== 'spawned' && this.state !== 'observing') return; // not while respawning: a dead client may get no world frames
      if (Date.now() - this.lastWorld > 6500) {
        this.log('world stream stalled >6.5s — treating as dead');
        this.stats.deaths++;
        this._teardown('stalled');
        this.state = 'dead';
        this.emit('dead', this, 'stalled');
      }
    }, 1500);
  }

  // ---------------------------------------------------------------- same-socket cell respawn
  // The server keeps the session valid across cell deaths (live-observed:
  // the browser rejoined on the same WS with just 00+name, then d9 on the
  // first 0x02 — no new challenge/fingerprint). Reconnecting after every
  // death instead burns the per-IP connect budget AND presents a fresh
  // session each time for no reason.
  _cellDied() {
    const maxDeaths = this.cfg.maxDeathsPerSocket || 12;
    this._deathsThisSocket++;
    const livedMs = this.spawnedAt ? Date.now() - this.spawnedAt : 0;
    // a life that lasted a while resets the backoff; a death 0-2.5s after
    // spawn doubles it (cap 10s) — looks like a human mashing respawn
    this._cellBackoffMs = livedMs > 2500 ? 0 : Math.min(10000, (this._cellBackoffMs || 0) * 2 || 500);
    if (this._deathsThisSocket > maxDeaths) {
      // too many deaths on one session — fall back to a full reconnect
      // (fresh handshake, fresh dice). A real player reloads eventually too.
      this.log(`cell died (0xF0) — ${this._deathsThisSocket} deaths this socket > ${maxDeaths}, full reconnect`);
      this._teardown('death-loop');
      this.state = 'dead';
      this.emit('dead', this, 'died-f0-reconnect');
      return;
    }
    const [lo, hi] = this.cfg.cellRespawnDelayMs || [400, 1200];
    const delay = randInt([lo, hi]) + this._cellBackoffMs;
    this.state = 'respawning';
    this.spawnedAt = 0;
    this._worldSeen = false;
    this._spawnRequested = false; // blocks the generic 0x02->alive path
    this._rejoining = true;       // alive only via the rejoin route below
    this._rejoinSent = false;
    this.log(`cell died (0xF0 spectate stream) — respawn in ${delay}ms (death ${this._deathsThisSocket} this socket${this._cellBackoffMs ? `, backoff ${this._cellBackoffMs}ms` : ''})`);
    this._cellRespawnTimer = setTimeout(() => { this._cellRespawnTimer = null; this._cellRejoin(); }, delay);
    this.timers.push(this._cellRespawnTimer);
    // if the rejoin never gets a play stream, fall back to a full reconnect
    const guard = setTimeout(() => {
      if (this.state === 'respawning' && this.ws) {
        this.log('rejoin not acknowledged within 5s (no play world stream) — full reconnect');
        this._teardown('respawn-timeout');
        this.state = 'dead';
        this.emit('dead', this, 'respawn-timeout');
      }
    }, delay + 5000);
    this.timers.push(guard);
  }

  // SPAWN button while a rejoin is pending: go NOW (drops the human delay)
  _cellRespawnNow() {
    if (this.state !== 'respawning') return;
    if (this._cellRespawnTimer) {
      clearTimeout(this._cellRespawnTimer);
      this._cellRespawnTimer = null;
    }
    this.log('respawn requested — rejoining now (SPAWN button)');
    this._cellRejoin();
  }

  // the captured rejoin: TX 00 + name. _onAlive sends the d9 + first mouse
  // when the play 0x02 stream returns (the _spawnRequested flag routes it).
  _cellRejoin() {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || this.state !== 'respawning') return;
    this.send(P.namePacket(this.name));
    this.lastSentTarget = null;
    this._worldSeen = false;
    this._rejoinSent = true; // the NEXT 0x02 is our play stream
    this.log(`rejoin — TX 00 name "${this.name}" (same socket, no new handshake)`);
  }

  // ---------------------------------------------------------------- spawn control (hold/auth modes)
  spawn() {
    if (this.state === 'respawning') { this._cellRespawnNow(); return; }
    if (this.state === 'spawned' || this._spawnRequested) return;
    if (this.joinMode === 'instant' && this.state !== 'observing' && this.state !== 'authed') {
      // instant bots already sent 00 at connect — spawn() only means
      // something for them AFTER a despawn (late rejoin from spectate)
      return;
    }
    this._spawnRequested = true;
    if (this._7dSent) this._doSpawn();
    else this._spawnWanted = true; // still handshaking — sent right after the 7d
  }

  _doSpawn() {
    if (!this.ws) return;
    this.send(P.namePacket(this.name));
    this.log(`spawn requested — TX 00 join name "${this.name}" (late join, ${this.joinMode} mode)`);
    this.anchor = this.anchor || (this.mouse ? { ...this.mouse } : this._defaultAnchor());
    this.lastSentTarget = null;
    this._worldSeen = false; // the next 0x02 marks us ALIVE (see _onFrame)
    // if the server refuses the late join, we keep observing — say so
    this.timers.push(setTimeout(() => {
      if (this.state === 'observing' && this._spawnRequested) {
        this._spawnRequested = false;
        this.log('spawn not acknowledged within 5s (no play world stream) — still spectating');
      }
    }, 5000));
  }

  despawn() {
    if (this.state === 'respawning') {
      // dead + a rejoin pending: just cancel it and stay a spectator
      if (this._cellRespawnTimer) { clearTimeout(this._cellRespawnTimer); this._cellRespawnTimer = null; }
      this._spawnRequested = false;
      this._rejoining = false;
      this._rejoinSent = false;
      this.state = 'observing';
      this.spawnedAt = 0;
      this.log('despawn requested — pending respawn cancelled, staying spectator');
      return;
    }
    if (this.state !== 'spawned') return;
    this._spawnRequested = false;
    this._worldSeen = true;
    this.state = this.joinMode === 'auth' ? 'authed' : 'observing';
    if (this.joinMode !== 'auth') {
      this.send(P.spectatePacket()); // 01 — best guess for "back to spectate"
      this.log('despawn requested — TX 01 (back to spectate; experimental)');
    } else {
      this.log('despawn requested — back to auth-only (no join packet)');
    }
    this.spawnedAt = 0;
  }

  // ---------------------------------------------------------------- control
  setMouse(x, y) {
    this.mouse = { x, y };
    this.lastUserMouseAt = Date.now();
    this.anchor = { x, y }; // when the master goes idle, bots loiter where they were told
  }

  aliveMs() { return this.spawnedAt ? Date.now() - this.spawnedAt : 0; }

  split() {
    if (this.state !== 'spawned') return;
    const target = this.mouse || { x: 0, y: 0 };
    this.stats.splits++;
    this.send(P.splitPacket(target.x, target.y, 1));
    this.dlog(`split → 0xCB toward ${Math.round(target.x)},${Math.round(target.y)}`);
  }

  feedDown() {
    if (this.state !== 'spawned') { this.feedHeld = true; return; }
    this.feedHeld = true;
    this.send(P.ejectStartPacket());
    this.dlog('feed start (0xD7)');
  }

  feedUp() {
    this.feedHeld = false;
    if (this.state !== 'spawned') return;
    this.send(P.ejectStopPacket());
    this.dlog('feed stop (0xD8)');
  }

  send(buf) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      try { this.ws.send(buf); } catch (e) { this.dlog(`send failed: ${e.message}`); }
    }
  }

  get stateLabel() {
    return `${this.state}${this.feedHeld ? ' (feeding)' : ''}`;
  }
}

module.exports = { Bot, randInt };
