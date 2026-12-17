'use strict';
/*
 * lib/manager.js — bot pool: spawn/respawn, proxy rotation, command fanout.
 *
 * v3.4.0 — connect-only flow + IP pacing:
 *   · joinMode "hold" is now the DEFAULT: bots connect, pass the full crypto
 *     handshake (7A→7B/e2/7d/e5/7e/7c→68) and sit as SPECTATORS. The SPAWN
 *     button / slider joins them — gradually (spawnStaggerMs), never a burst.
 *   · proxies.txt: drop proxies of ANY kind next to config.json (socks5://,
 *     socks4://, http://, https://, bare host:port, host:port:user:pass …).
 *     The 9 in config.json stay "ours" — bots fill them first (botsPerProxy
 *     each); txt proxies are the overflow + rotation pool, never the default
 *     bot count.
 *   · per-IP join pacing (perIpJoinGapMs): the 2026-12-17 09:53 run showed the
 *     1013 "Connection temporarily unavailable" refusals are a per-IP RATE
 *     limit — every proxy whose 2nd bot dialed <~300ms after the 1st was
 *     refused, every pair ≥1.1s apart got in. Dials on the same exit IP are
 *     now spaced by a configurable minimum (default 3s), scheduled ahead of
 *     time so 18 bots can never collide on one IP.
 *   · refusal-wave pause: ≥3 pre-auth refusals within 10s = the edge is hot —
 *     all new dials hold for refusalWavePauseMs (default 30s). Hammering a
 *     hot edge only deepens the flag (the 09:53 rotation retries ate instant
 *     refusals on FRESH IPs for exactly this reason).
 *   · escalating proxy cooldown: each consecutive pre-auth refusal on one
 *     proxy doubles its cooldown (60s/120s → … capped 15min); a proxy whose
 *     bot stayed alive >10s is forgiven.
 */

const { EventEmitter } = require('events');
const fs = require('fs');
const path = require('path');
const { Bot, randInt } = require('./bot');
const { botUserAgent } = require('./fp');

// cosmetic URL forms of the SAME server must not restart the farm:
// the ctor observer reports the raw ctor arg ("wss://h:1504"), the send sniffer
// sees the browser-normalized ws.url ("wss://h:1504/") — one server, two strings.
const normUrl = (u) => String(u || '').trim().replace(/\/+$/, '');

// Accepts proxy entries as objects {host, port, username, password, protocol}
// or strings: "host:port", "user:pass@host:port", "host:port:user:pass",
// "socks5://user:pass@host:port", "http://host:port".
function parseProxy(entry) {
  if (typeof entry === 'object' && entry !== null) {
    return {
      host: String(entry.host || entry.hostname || ''),
      port: parseInt(entry.port, 10) || 0,
      username: entry.username || entry.user || null,
      password: entry.password || entry.pass || null,
      protocol: (entry.protocol || 'auto').toLowerCase(),
    };
  }
  const raw = String(entry || '').trim();
  if (!raw) return null;
  let protocol = 'auto';
  let rest = raw;
  const m = /^([a-z0-9]+):\/\/(.*)$/i.exec(raw);
  if (m) { protocol = m[1].toLowerCase(); rest = m[2]; }
  let auth = null;
  const at = rest.lastIndexOf('@');
  if (at >= 0) { auth = rest.slice(0, at); rest = rest.slice(at + 1); }
  let host, port, username, password;
  if (auth) {
    const c = auth.indexOf(':');
    username = c >= 0 ? auth.slice(0, c) : auth;
    password = c >= 0 ? auth.slice(c + 1) : null;
  }
  const parts = rest.split(':');
  if (parts.length === 4) { // host:port:user:pass
    host = parts[0]; port = parts[1]; username = username || parts[2]; password = password ?? parts[3];
  } else {
    host = parts[0]; port = parts[1];
  }
  if (!host || !port) return null;
  return { host, port: parseInt(port, 10), username: username || null, password: password || null, protocol };
}

function parseProxies(list) {
  return (Array.isArray(list) ? list : []).map(parseProxy).filter(Boolean);
}

/*
 * proxies.txt — one proxy per line, ANY of the formats parseProxy knows:
 *   socks5://user:pass@host:port     socks4://host:port
 *   http://host:port                https://user:pass@host:port
 *   host:port                       host:port:user:pass
 *   user:pass@host:port
 * `#` and `//` lines are comments. Unknown lines are counted and skipped.
 * Returns null when the file does not exist (perfectly fine).
 */
function loadProxyFile(file) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch { return null; }
  const proxies = [];
  let bad = 0;
  for (let raw of text.split(/\r?\n/)) {
    raw = raw.trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('//')) continue;
    const p = parseProxy(raw);
    if (p && p.host && p.port) proxies.push(p); else bad++;
  }
  return { proxies, bad };
}

class BotManager extends EventEmitter {
  constructor(cfg, log = (() => {})) {
    super();
    this.cfg = cfg;
    this.log = log;
    // ---- proxy pool: config.json first ("ours"), proxies.txt as overflow ----
    this.mainProxies = parseProxies(cfg.proxies);
    for (const p of this.mainProxies) p.origin = 'main';
    this.fileProxies = [];
    const file = cfg.proxiesFile != null ? String(cfg.proxiesFile) : 'proxies.txt';
    const abs = path.isAbsolute(file) ? file : path.join(process.cwd(), file);
    const loaded = loadProxyFile(abs);
    if (loaded) {
      const seen = new Set(this.mainProxies.map((p) => `${p.host}:${p.port}`));
      for (const p of loaded.proxies) {
        const k = `${p.host}:${p.port}`;
        if (seen.has(k)) continue; // config.json wins over a txt duplicate
        seen.add(k);
        p.origin = 'file';
        this.fileProxies.push(p);
      }
      this.log(`[pool] proxies.txt: ${this.fileProxies.length} usable (${loaded.bad} skipped) — ${this.mainProxies.length} main + ${this.fileProxies.length} extra = ${this.mainProxies.length + this.fileProxies.length} IPs`);
    }
    this.proxies = [...this.mainProxies, ...this.fileProxies];
    this.bots = [];
    this.running = false;
    this.gameUrl = null;
    this.origin = null;
    this.profile = cfg.profile && cfg.profile !== 'auto' ? cfg.profile : null;
    this.joinMode = cfg.joinMode === 'hold' ? 'hold' : (cfg.joinMode === 'auth' ? 'auth' : 'instant');
    this.transport = cfg.transport === 'tunnel' ? 'tunnel' : 'direct';
    this.tunnelHub = null; // wired by the hub (registerTunnel/tunnelSend)
    this.clientUa = cfg.clientUa || null; // real browser UA relayed by the userscript
    this.maxLive = null; // null = all (joinMode decides); number = spawn slider
    this.proxyCursor = 0;
    this.unhealthy = new Map(); // host:port -> cooldown-until ts
    this.respawnTimers = [];
    // ---- v3.4.0 IP pacing state ----
    this._lastDialAt = new Map();     // host:port -> reserved dial ts (schedule time)
    this._refusals = [];              // ts of recent pre-auth refusals (wave detector)
    this._fleetPausedUntil = 0;        // hold all new dials until this ts
    this._proxyFails = new Map();     // host:port -> consecutive pre-auth refusals
  }

  perIpJoinGapMs() {
    return this.cfg.perIpJoinGapMs != null ? this.cfg.perIpJoinGapMs : 3000;
  }

  /*
   * _scheduleDial(proxy, wantedDelay, act) — every NEW socket dial goes through
   * here. Two gates stack on top of the caller's delay:
   *   1. fleet pause (refusal wave — the edge is hot)
   *   2. per-IP join gap: dials through the same exit IP are pushed apart so
   *      the server's per-IP rate limit (observed: 2nd dial <~300ms after the
   *      1st → 1013; ≥1.1s → both in) can never fire. The slot is RESERVED at
   *      schedule time, so several pending dials queue up in order.
   * Returns the final delay used (callers log it).
   */
  _scheduleDial(proxy, wantedDelay, act) {
    let delay = Math.max(0, wantedDelay | 0);
    const pauseLeft = this._fleetPausedUntil - Date.now();
    if (pauseLeft > 0) delay += pauseLeft;
    const gap = this.perIpJoinGapMs();
    if (proxy && gap > 0) {
      const key = `${proxy.host}:${proxy.port}`;
      const push = (this._lastDialAt.get(key) || 0) + gap - Date.now();
      if (push > delay) delay = push;
      this._lastDialAt.set(key, Date.now() + delay); // reserve the slot
    }
    const t = setTimeout(() => {
      this.respawnTimers = this.respawnTimers.filter((x) => x !== t);
      act();
    }, delay);
    this.respawnTimers.push(t);
    return delay;
  }

  /* pre-auth refusals cluster → the edge has gone hot → hold ALL dials a bit.
   * The 09:53 rotation lesson: right after the kick wave even FRESH webshare
   * IPs were refused pre-auth — retrying instantly only burns the pool. */
  _noteRefusal() {
    const now = Date.now();
    const win = this.cfg.refusalWaveWindowMs != null ? this.cfg.refusalWaveWindowMs : 10000;
    this._refusals.push(now);
    this._refusals = this._refusals.filter((t) => now - t <= win);
    const thr = this.cfg.refusalWaveThreshold != null ? this.cfg.refusalWaveThreshold : 3;
    if (this._refusals.length >= thr && this._fleetPausedUntil <= now) {
      const pause = this.cfg.refusalWavePauseMs != null ? this.cfg.refusalWavePauseMs : 30000;
      this._fleetPausedUntil = now + pause;
      this.log(`[pool] fleet pause: ${this._refusals.length} pre-auth refusals in ${Math.round(win / 1000)}s — holding all new dials ${Math.round(pause / 1000)}s (the edge is hot; hammering deepens the flag)`);
    }
  }

  detectProfile(hostOrUrl) {
    const s = String(hostOrUrl || '');
    return /play\.gota\.io|^play$|std/.test(s) ? 'std' : 'camlan';
  }

  // ---------------------------------------------------------------- lifecycle
  setServer(url, origin, host) {
    const profile = this.profile || this.detectProfile(host || url);
    const nurl = normUrl(url);
    const changed = normUrl(this.gameUrl) !== nurl || !this.running;
    this.gameUrl = nurl;
    this.origin = origin || null;
    this.profile = profile;
    if (!this.running) {
      this.start();
    } else if (changed) {
      this.log(`game server changed → ${nurl} (${profile}), restarting bots`);
      this.stopBots(false);
      this.start();
    }
    return { url: nurl, profile };
  }

  start() {
    if (!this.gameUrl) { this.log('no game server yet — waiting for the userscript to report one'); return; }
    this.running = true;
    // tunnel: hold the dial until the browser finished ITS OWN login (its 7e
    // captured by the hub) — dialing while the browser is mid-handshake races
    // its connect and gets the 1013 "temporarily unavailable" refusal
    // (observed 2026-12-17 22:47:55: bot dialed 50ms after the browser's 7A,
    // instant 1013). 30s fallback so this can never hard-block.
    //
    // clone: ADDITIONALLY hold until the user LEAVES the game in the browser.
    // Both 2026-12-17 runs (23:22:12 and 23:23:55) dialed ~200ms after
    // "clone armed" while the browser was still playing — the server saw the
    // SAME fingerprint on two live sessions and 1008-kicked the duplicate
    // (the bot) ~28ms after its 7e. The hub watches the browser's 0x10
    // heartbeat (~35-40/s in game, silent at the menu) and sets
    // cfg._browserLeft once it goes quiet. No timeout here on purpose:
    // dialing into a still-live browser session is the very bug under test.
    const cloneHold = !!this.cfg.cloneFP && !this.cfg._browserLeft;
    if (cloneHold || (this.transport === 'tunnel' && !this.cfg._browserAuthed)) {
      const t0 = Date.now();
      let saidStep2 = false;
      this.log(this.cfg.cloneFP
        ? 'clone gate: 2 steps — (1) join a gota.io game in your browser once; (2) when the hub prints "clone armed", LEAVE via the MENU button (⚠ ESC only pauses — the socket stays open and the gate will not release; the hub watches your 0x10 heartbeat). KEEP THE TAB OPEN. The bot dials the moment you are actually out.'
        : 'tunnel: holding the dial until your browser finishes its own login (its 7e captured) — avoids racing its connect');
      const gate = setInterval(() => {
        if (!this.running) { clearInterval(gate); return; }
        if (this.cfg.cloneFP) {
          if (this.cfg._browserLeft) {
            clearInterval(gate);
            this._startBots();
            return;
          }
          // fingerprint armed but the browser still in game → say STEP 2 once
          if (!saidStep2 && this.cfg._browserAuthed && this.cfg._browserFP) {
            saidStep2 = true;
            this.log('clone gate: fingerprint armed ✓ — now LEAVE the game via the MENU button (ESC only pauses, the socket stays open; watch for "browser LEFT"). KEEP THE TAB OPEN, do not CTRL+F5.');
          }
          return; // hold indefinitely — leaving the game IS the procedure
        }
        if (this.cfg._browserAuthed || Date.now() - t0 > 30000) {
          clearInterval(gate);
          if (!this.cfg._browserAuthed) this.log('tunnel: no browser 7e within 30s — dialing anyway');
          this._startBots();
        }
      }, 250);
      this.respawnTimers.push(gate); // stopBots clears it (clearTimeout clears intervals too)
      return;
    }
    this._startBots();
  }

  _startBots() {
    const total = this.totalWanted();
    const tunnel = this.transport === 'tunnel';
    const nProxies = tunnel ? 0 : this.proxies.length;
    const [lo, hi] = this.cfg.connectStaggerMs || [1000, 2500];
    const gap = this.perIpJoinGapMs();
    const mode = this.joinMode === 'hold' ? 'CONNECT-ONLY (spectate — join them later with SPAWN / the slider)' : `join=${this.joinMode}`;
    this.log(`connecting ${total} bot(s) on ${this.gameUrl} [profile=${this.profile}, ${mode}${this.maxLive != null ? `, live<=${this.maxLive}` : ''}]${tunnel ? ' via BROWSER TUNNEL (all bots share your IP; proxies ignored)' : (nProxies ? ` via ${nProxies} proxy(ies)` : ' (direct)')} — staggered ${lo}-${hi}ms, min ${gap}ms per exit IP`);
    for (let i = 0; i < total; i++) {
      const proxy = nProxies ? this._pickProxy() : null;
      // first bot connects immediately, the rest trickle in one by one —
      // N logins in the same second from one farm is a server-side flag.
      // _scheduleDial additionally spaces same-IP dials (perIpJoinGapMs).
      const wanted = i === 0 ? 0 : randInt([lo, hi]);
      this._scheduleDial(proxy, wanted, () => {
        if (!this.running) return;
        this._spawnBot(i, proxy);
      });
    }
  }

  // default bot count = the MAIN proxies' capacity only — proxies.txt entries
  // widen the rotation pool, they never silently raise the farm size.
  totalWanted() {
    const c = this.cfg;
    if (c.count != null) return c.count;
    if (this.transport === 'tunnel') return 1;
    const base = this.mainProxies.length || this.proxies.length;
    if (base) return base * (c.botsPerProxy || 1);
    return 1;
  }

  _botJoinMode(index) {
    // maxLive slider wins over the config default: bots beyond the limit
    // stay connected as spectators until the slider moves
    if (this.maxLive != null && index >= this.maxLive) return 'hold';
    return this.joinMode;
  }

  // Slot-aware pick (v3.3.6): the server enforces ~2 sessions per IP, so a
  // proxy entry already holding botsPerProxy LIVE bots is full. Prefer healthy
  // proxies below the cap; else the least-loaded healthy one; else (all
  // cooling) round-robin — never silently stack a 3rd session on one IP.
  _pickProxy() {
    const now = Date.now();
    const cap = this.cfg.botsPerProxy || 1;
    const load = new Map();
    for (const b of this.bots) {
      if (!b.proxy || b.stopping) continue;
      if (b.state === 'dead' || b.state === 'idle') continue; // its slot is free
      const k = `${b.proxy.host}:${b.proxy.port}`;
      load.set(k, (load.get(k) || 0) + 1);
    }
    const free = [];
    for (let i = 0; i < this.proxies.length; i++) {
      const p = this.proxies[i];
      const key = `${p.host}:${p.port}`;
      if ((this.unhealthy.get(key) || 0) > now) continue;
      if ((load.get(key) || 0) < cap) free.push(p);
    }
    if (free.length) {
      // "ours" first: among proxies with free slots, the config.json mains
      // are preferred — txt extras only hand out an IP once every main is at
      // its bot cap. Within the preferred group: least-loaded first, cursor
      // round-robin as the tiebreak (so 18 bots fill 9 mains at 2 each
      // before a single extra IP is touched).
      const mains = free.filter((p) => p.origin !== 'file');
      const pool = mains.length ? mains : free;
      const loadOf = (p) => load.get(`${p.host}:${p.port}`) || 0;
      const minLoad = Math.min(...pool.map(loadOf));
      const least = pool.filter((p) => loadOf(p) === minLoad);
      return least[this.proxyCursor++ % least.length];
    }
    const healthy = this.proxies.filter((p) => (this.unhealthy.get(`${p.host}:${p.port}`) || 0) <= now);
    if (healthy.length) return healthy.sort((a, b) => (load.get(`${a.host}:${a.port}`) || 0) - (load.get(`${b.host}:${b.port}`) || 0))[0];
    return this.proxies[this.proxyCursor++ % this.proxies.length]; // all cooling — round-robin
  }

  _spawnBot(id, proxy) {
    const bot = new Bot({
      id,
      gameUrl: this.gameUrl,
      origin: this.origin || this.cfg.pageOrigin || null,
      userAgent: botUserAgent(id, this.clientUa),
      proxy,
      profile: this.profile || this.detectProfile(this.gameUrl),
      stdKeys: this.cfg.stdKeys || null,
      joinMode: this._botJoinMode(id),
      transport: this.transport,
      hubTransport: this.tunnelHub,
      cfg: this.cfg,
      log: (line) => { this.log(line); },
    });
    bot.on('dead', (b, reason) => this._onBotDead(b, reason));
    bot.on('log', (line) => this.emit('log', line));
    this.bots.push(bot);
    bot.start();
    return bot;
  }

  _onBotDead(bot, reason) {
    if (!this.running) return;
    // backoff: quick deaths (kick/rate-limit cycles) grow the respawn delay
    // exponentially — hammering a flagged IP every ~2s only deepens the cooldown.
    // A life that lasted >10s resets the streak (the bot CAN live there).
    const livedMs = bot.spawnedAt ? Date.now() - bot.spawnedAt : 0;
    if (livedMs > 10000) {
      bot.failStreak = 0;
      // a real life also forgives the proxy's refusal history
      if (bot.proxy) this._proxyFails.delete(`${bot.proxy.host}:${bot.proxy.port}`);
    } else {
      bot.failStreak = (bot.failStreak || 0) + 1;
    }
    const respawn = () => {
      if (!this.running) return;
      // pre-auth refusals are IP verdicts, not frame problems: the IP either
      // hit its session cap (1013) or is flagged (1008 no-challenge). Rotate
      // the bot to a different proxy and cool this one off — escalating,
      // because the same IP eating refusal after refusal is a burned IP:
      // 60s/120s → 2× → 4× … capped at 15min.
      if (/^no-challenge/.test(reason) && this.proxies.length > 1) {
        const key = bot.proxy ? `${bot.proxy.host}:${bot.proxy.port}` : '';
        if (key) {
          const fails = (this._proxyFails.get(key) || 0) + 1;
          this._proxyFails.set(key, fails);
          const cool = Math.min(900000, (/1013/.test(reason) ? 60000 : 120000) * Math.pow(2, fails - 1));
          this.unhealthy.set(key, Date.now() + cool);
          this._noteRefusal();
          this.log(`rotating ${bot.id === 0 ? 'B0' : `B${bot.id}`} to next proxy (pre-auth refusal #${fails} on ${key} — cooling ${Math.round(cool / 1000)}s)`);
        } else {
          this.log(`rotating ${bot.id === 0 ? 'B0' : `B${bot.id}`} to next proxy (pre-auth refusal)`);
        }
        bot.proxy = this._pickProxy();
      }
      if (reason === 'connect-failed' && this.proxies.length > 1) {
        const key = bot.proxy ? `${bot.proxy.host}:${bot.proxy.port}` : '';
        if (key) this.unhealthy.set(key, Date.now() + 60000);
        bot.proxy = this._pickProxy();
        this.log(`rotating ${bot.id === 0 ? 'B0' : `B${bot.id}`} to next proxy`);
      }
      // respawn in whatever join mode the slider says NOW (a bot that died
      // while over the live limit reconnects as a spectator)
      bot.joinMode = this._botJoinMode(bot.id);
      // a hold-mode bot that is UNDER the slider limit spawns itself right
      // after auth (so the slider keeps its promise across respawns)
      bot.autoSpawn = bot.joinMode === 'hold' && this.maxLive != null && bot.id < this.maxLive;
      // clone gate (v3.3.6: OFF by default — the dice are challenge-derived,
      // so a clone respawning while your browser plays is a legitimate second
      // tab). Set cloneHoldWhileBrowserInGame:true to restore the old
      // "dial only while the browser is out" experiment behavior.
      if (this.cfg.cloneHoldWhileBrowserInGame && this.cfg.cloneFP && Date.now() - (this.cfg._browserLastMouseTs || 0) < 4000) {
        if (!this._cloneHoldLogged) {
          this._cloneHoldLogged = true;
          this.log(`holding B${bot.id}'s respawn — your browser is in the game (leave via the MENU button for the cleanest test; ESC does not close the socket). It dials the moment you are out.`);
        }
        const hold = setInterval(() => {
          if (!this.running) { clearInterval(hold); return; }
          if (Date.now() - (this.cfg._browserLastMouseTs || 0) >= 4000) {
            clearInterval(hold);
            this.respawnTimers = this.respawnTimers.filter((x) => x !== hold);
            this._cloneHoldLogged = false;
            this.log(`respawning B${bot.id} (${bot.joinMode}${bot.autoSpawn ? ' +auto-spawn' : ''} — browser out of the game)`);
            bot.start();
          }
        }, 500);
        this.respawnTimers.push(hold);
        return;
      }
      // every reconnect is a fresh dial → per-IP gap + fleet pause apply
      const finalDelay = this._scheduleDial(bot.proxy, 0, () => {
        if (!this.running) return;
        this.log(`respawning B${bot.id} (${bot.joinMode}${bot.autoSpawn ? ' +auto-spawn' : ''})`);
        bot.start();
      });
      if (finalDelay > 500) this.log(`B${bot.id}'s dial held ${Math.round(finalDelay / 100) / 10}s by the IP-pacing gate (per-IP gap / fleet pause)`);
    };
    const base = this.cfg.respawnDelayMs || [1000, 3000];
    const k = Math.min(bot.failStreak, 10);
    const f = Math.pow(1.8, k);
    let delay = Math.min(60000, randInt([Math.round(base[0] * f), Math.round(base[1] * f)]));
    // a 1008 fingerprint kick puts the IP in a connect-refusal cooldown
    // (observed 2026-12-17 22:47:59→22:48:13: 1013 refusals for >14s after
    // each kick, browser session unaffected) — retrying sooner just hammers
    // the flag and deepens it. Wait it out.
    if (/1008/.test(reason)) {
      // clone test runs: the fingerprint is the variable under test, not the
      // IP cooldown — a shorter floor (just past the observed ~14s refusal
      // window) keeps the debug loop fast. Real farms keep the 50s+ floor.
      const floor = this.cfg.cloneFP
        ? 20000
        : 50000 + 5000 * Math.min(bot.failStreak || 1, 8);
      delay = Math.min(90000, Math.max(delay, floor));
    }
    // 1013 "Connection temporarily unavailable" = the IP is at/near its
    // session cap or rate limit — retrying every 2-5s (the old default) is
    // what burned the whole pool in the 2026-12-17 09:02 run. Breathe.
    if (/no-challenge.*1013/.test(reason)) delay = Math.max(delay, 15000);
    const t = setTimeout(() => {
      this.respawnTimers = this.respawnTimers.filter((x) => x !== t); // no unbounded id array
      respawn();
    }, delay);
    this.respawnTimers.push(t);
    this.emit('log', `[B${bot.id}] died after ${livedMs}ms alive (${reason}) — respawn in ${delay}ms${bot.failStreak ? ` (fail streak ${bot.failStreak})` : ''}`);
  }

  stopBots(clearUrl = true) {
    for (const t of this.respawnTimers) clearTimeout(t);
    this.respawnTimers = [];
    for (const b of this.bots) b.destroy();
    this.bots = [];
    this.running = false;
    if (clearUrl) this.gameUrl = null;
    this.emit('log', 'bots stopped');
  }

  // ---------------------------------------------------------------- live-count control (hold mode / slider)
  /*
   * The slider — what it actually does (asked & answered):
   *   · moving it UP spawns bots — GRADUALLY (spawnStaggerMs apart), one by one
   *   · moving it DOWN despawns the excess bots back to SPECTATE — they do NOT
   *     disconnect (sockets stay, ready to re-spawn instantly), and the
   *     despawns are staggered too (despawnStaggerMs) — N bots freezing in the
   *     same millisecond is its own herd tell
   *   · bots that are socket-dead when you move up get a full reconnect —
   *     routed through the per-IP gate so a slider wiggle can never burst dials
   */
  setMaxLive(n) {
    const total = this.bots.length || this.totalWanted();
    const v = Math.max(0, Math.min(total, n | 0));
    if (v === this.maxLive) return v;
    this.maxLive = v;
    this.log(`live-bot target set to ${v}`);
    const [slo, shi] = this.cfg.spawnStaggerMs != null ? this.cfg.spawnStaggerMs : [800, 1600];
    const [dlo, dhi] = this.cfg.despawnStaggerMs != null ? this.cfg.despawnStaggerMs : [300, 800];
    let up = 0; let down = 0;
    for (let i = 0; i < this.bots.length; i++) {
      const b = this.bots[i];
      if (i < v) {
        if (b.state === 'spawned') continue;
        const k = up++;
        if (b.state === 'dead') {
          // reconnect + spawn once authed — a fresh dial, respect the gates
          this._scheduleDial(b.proxy, k === 0 ? 0 : randInt([slo, shi]), () => {
            if (!this.running) return;
            b.failStreak = 0;
            b.joinMode = this._botJoinMode(b.id);
            b.autoSpawn = b.joinMode !== 'instant';
            b.start();
          });
        } else {
          setTimeout(() => { if (b.state !== 'spawned') b.spawn(); }, k === 0 ? 0 : randInt([slo, shi]));
        }
      } else if (b.state === 'spawned' || b.state === 'respawning') {
        const k = down++;
        setTimeout(() => { if (b.state === 'spawned' || b.state === 'respawning') b.despawn(); }, k === 0 ? 0 : randInt([dlo, dhi]));
      }
    }
    if (up || down) this.log(`slider: ${up} bot(s) spawning over ~${Math.round(((up > 1 ? up - 1 : 0) * (slo + shi)) / 2 / 100) / 10}s, ${down} despawning (staying connected as spectators)`);
    return v;
  }

  spawnAll() {
    // SPAWN button (v3.4.0): same semantics as v3.3.6 — alive stay, spectating
    // bots late-join, cell-dead bots rejoin on their socket, socket-dead bots
    // reconnect — but the actions are STAGGERED (spawnStaggerMs): spawning a
    // whole farm in one millisecond is a herd tell, exactly like connect
    // bursts. Reconnects additionally respect the per-IP dial gate.
    for (const t of [...this.respawnTimers]) clearTimeout(t);
    this.respawnTimers = [];
    this.maxLive = this.bots.length;
    const [lo, hi] = this.cfg.spawnStaggerMs != null ? this.cfg.spawnStaggerMs : [800, 1600];
    let alive = 0; let pending = 0;
    for (const b of this.bots) {
      if (b.state === 'spawned') { alive++; continue; }
      const k = pending++;
      const wanted = k === 0 ? 0 : randInt([lo, hi]);
      if (b.state === 'dead') {
        this._scheduleDial(b.proxy, wanted, () => {
          if (b.state !== 'dead') return; // something already brought it back
          b.failStreak = 0;
          b.joinMode = this._botJoinMode(b.id);
          b.autoSpawn = b.joinMode !== 'instant'; // reconnect AND spawn once authed
          b.start();
        });
      } else {
        setTimeout(() => { if (b.state !== 'spawned') b.spawn(); }, wanted);
      }
    }
    const sum = `${alive} alive, ${pending} joining over ~${Math.round(((pending > 1 ? pending - 1 : 0) * (lo + hi)) / 2 / 100) / 10}s`;
    this.log(`spawn all → ${sum}`);
    return sum;
  }

  despawnAll() {
    // staggered too — the whole farm dropping to spectate in one tick is a tell
    const [lo, hi] = this.cfg.despawnStaggerMs != null ? this.cfg.despawnStaggerMs : [300, 800];
    let n = 0;
    for (const b of this.bots) {
      if (b.state === 'spawned' || b.state === 'respawning') {
        const k = n++;
        setTimeout(() => { if (b.state === 'spawned' || b.state === 'respawning') b.despawn(); }, k === 0 ? 0 : randInt([lo, hi]));
      }
    }
    this.maxLive = 0;
    this.log(`despawn all → ${n} bot(s) back to spectate (staggered ${lo}-${hi}ms — sockets stay open)`);
    return n;
  }

  // ---------------------------------------------------------------- control
  setMouse(x, y) { for (const b of this.bots) b.setMouse(x, y); }

  splitAll() {
    const [lo, hi] = this.cfg.splitStaggerMs || [45, 70];
    for (const b of this.bots) setTimeout(() => b.split(), randInt([lo, hi]));
    this.emit('log', `split command → ${this.aliveCount()} bot(s)`);
  }

  feed(down) {
    for (const b of this.bots) setTimeout(() => (down ? b.feedDown() : b.feedUp()), randInt([0, 25]));
    this.emit('log', `feed ${down ? 'start' : 'stop'} → ${this.aliveCount()} bot(s)`);
  }

  aliveCount() { return this.bots.filter((b) => b.state === 'spawned').length; }
  observingCount() { return this.bots.filter((b) => b.state === 'observing').length; }

  status() {
    return {
      running: this.running,
      gameUrl: this.gameUrl,
      profile: this.profile,
      joinMode: this.joinMode,
      maxLive: this.maxLive,
      total: this.bots.length,
      alive: this.aliveCount(),
      observing: this.observingCount(),
      connected: this.bots.filter((b) => b.state !== 'idle' && b.state !== 'dead' && b.state !== 'connecting').length,
      proxies: this.proxies.length,
      proxyPool: { main: this.mainProxies.length, extra: this.fileProxies.length },
      fleetPausedMs: Math.max(0, this._fleetPausedUntil - Date.now()),
      bots: this.bots.map((b) => ({ id: b.id, name: b.name, state: b.state, via: b.proxy ? `${b.proxy.host}:${b.proxy.port}` : 'direct', frames: b.stats.framesRx, world: b.stats.worldRx, deaths: b.stats.deaths, streak: b.failStreak || 0 })),
    };
  }
}

module.exports = { BotManager, parseProxy, parseProxies, loadProxyFile };
