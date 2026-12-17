// ==UserScript==
// @name         Gota Bots Controller
// @namespace    gota-bots
// @version      2.9.2
// @description  Gota.io bot controller: relays your mouse (0x10) to the local bot hub. E = split bots, hold R = feed bots. v2.6 realm-bridge hook (nested-iframe WS chain, companion-proven) + v2.7 TX census + v2.8 spawn controls: a live-bots slider and SPAWN/DESPAWN buttons (joinMode "hold" — bots connect as spectators first, you spawn them on demand via maxlive).
// @author       you
// @match        *://gota.io/*
// @match        *://play.gota.io/*
// @match        *://www.gota.io/*
// @run-at       document-start
// @grant        GM_xmlhttpRequest
// @connect      127.0.0.1
// @connect      localhost
// ==/UserScript==

/* v2.6 — derived from the DECODED game bundle (upload/Pasted Content_1797384449357.txt):
 *
 *   The game's init (line 3188, deobfuscated):
 *     g = document.createElement("iframe");
 *     (document.querySelector(".popup-container") ?? document.body).append(g);   // <-- TOP .append
 *     y = g.contentWindow;
 *     x = y.Reflect.apply;  m = y.Object.getOwnPropertyDescriptor;
 *     b = y.Document.prototype.createElement;        // y-realm natives
 *     k = y.Node.prototype.appendChild;
 *     w = m(y.Document.prototype, <getter>).get;     // documentElement getter
 *     T = m(y.HTMLIFrameElement.prototype, "contentWindow").get;
 *     O = y.document;
 *     P = x(b, O, ["iframe"]);                      // nested iframe INSIDE y's document
 *     x(k, x(w, O, []), [P]);                       // y-realm appendChild — inserts P
 *     C = x(T, P, []);                              // C = P.contentWindow  (the GRANDCHILD)
 *     j = C.WebSocket;  E = C.Object;  I = E.defineProperty;  S = E.freeze;
 *     D = C.Reflect.apply;  _ = C.Function.prototype.toString;   // "pristine" toString
 *     q = C.RegExp.prototype.test;  A = new C.RegExp("[native code]");
 *     L = (e, t=A, n=_) => ...;                     // the integrity checker
 *     ...
 *     U = (E !== y.Object && y.Object !== window ? 1 : 0) * J(_, M) * J(q,...) * J(D,...)
 *         * J(I,...) * J(S,...) * J(H,...) * J(x,...) * J(m,...) * J(b,...) * J(k,...)
 *         * J(w,...) * J(T,...);                                   // line 3294
 *     Y = C.Object !== window ? 1 : 0;  K = <TOP HTMLIFrameElement contentWindow getter>;  // 3432
 *     fe = Y * L(K) * X * U * ce();               // line 3714 — the tamper product
 *     ... De = class extends j ... (the frozen-own-method WS wrapper, line 3847)
 *
 *   v2.5 died because L(K) checked the TOP contentWindow getter (my L5 wrap)
 *   using the REAL pristine toString (C was never patched in time — the
 *   nested iframe was invisible to top-level DOM hooks).
 *
 *   v2.6 rides the game's OWN sequence:
 *     .append(g)            -> our TOP wrap  -> patchRealm(y) [FULL set incl. DOM wraps]
 *     k = y.Node.prototype.appendChild  -> now OUR wrap in y
 *     x(k, docElem, [P])    -> our Y wrap   -> patchRealm(C) BEFORE C = x(T, P, [])
 *     j = C.WebSocket       -> OUR constructor observer (URL at connect!)
 *     _ = C.Function.prototype.toString -> OUR spoof  (every J/L check passes)
 *
 *   SURFACE (deliberately companion-aligned, nothing more):
 *     every realm: toString spoof + Element.prototype.append + Node.prototype.appendChild
 *     nested realms additionally: WebSocket.prototype.send sniff + WebSocket ctor observer
 *   REMOVED vs v2.5: contentWindow/contentDocument getter wraps, innerHTML/outerHTML/
 *     insertAdjacentHTML setter wraps, prepend/before/after/replaceWith/insertAdjacentElement/
 *     insertBefore/replaceChild wraps, top-realm send sniff. (MutationObserver + 1s scanner
 *     remain as backstops; they sweep and patch only unmarked realms.)
 *
 * Ladder (localStorage 'gotaBotsLvl', click pill to cycle):
 *   L0 nothing · L1 top toString · L2 +top append/appendChild wraps & patchRealm chain
 *   (nested toString) · L3 +nested send sniff · L4 +nested ctor observer · L5 +nested DOM
 *   wraps (the full top->y->C chain) · L6 +MutationObserver · L7 +1s scanner
 *
 * v2.7 (census): onGameSend now counts every game TX opcode (TXOPS) and
 *   forwards each non-mouse opcode's first/changed frame to the hub as hex
 *   ({t:'tx'}) — capturing the REAL 7d fingerprint, e2, join frame, pings.
 *   onGameConnect normalizes URLs (trailing-slash cosmetic forms deduped).
 */

(function () {
  'use strict';

  const IS_TOP = (() => { try { return window.top === window.self; } catch (e) { return false; } })();

  // ------------------------- settings (sandbox side) -------------------------
  const HUB_WS = (() => {
    try { return localStorage.getItem('gotaBotsHub') || 'ws://127.0.0.1:5000'; }
    catch (e) { return 'ws://127.0.0.1:5000'; }
  })();
  const HUB_HTTP = 'http://127.0.0.1:5000';
  const KEY_SPLIT = 'KeyE';
  const KEY_FEED = 'KeyR';
  const LVL_KEY = 'gotaBotsLvl';

  function curLevel() {
    try {
      const v = parseInt(localStorage.getItem(LVL_KEY), 10);
      return (v >= 0 && v <= 7) ? v : 0;
    } catch (e) { return 0; }
  }
  try { if (localStorage.getItem(LVL_KEY) === null) localStorage.setItem(LVL_KEY, '0'); } catch (e) { /* ignore */ }

  // ===================================================================
  // 1) PAGE-WORLD ENGINE — injected into EVERY gota frame. ES5-ish, no
  //    backticks, no ${ (it lives inside a String.raw literal).
  // ===================================================================
  const PAGE_PAYLOAD = String.raw`
'use strict';
(function () {
  // Only hook gota frames and blank frames — never ads / challenge frames.
  var HOST_OK = false;
  try {
    var hh = String(location.hostname || '');
    var hr = String(location.href || '');
    HOST_OK = /gota\.io$|gota\.mobi$/i.test(hh) || hr === 'about:blank' || hr.indexOf('about:srcdoc') === 0;
  } catch (e) { HOST_OK = false; }
  if (!HOST_OK) return;

  var VERSION = '2.9.1';
  var IS_BLANK = false;
  try {
    var hr2 = String(location.href || '');
    IS_BLANK = hr2 === 'about:blank' || hr2.indexOf('about:srcdoc') === 0;
  } catch (e) {}

  // ---- the ladder ----
  var LEVEL = 0;
  try {
    var __lv = parseInt(localStorage.getItem('gotaBotsLvl'), 10);
    if (__lv >= 0 && __lv <= 7) LEVEL = __lv;
  } catch (e) {}

  // ground-truth toString, captured BEFORE any patch (ours or the game's).
  var REAL_TOSTRING = Function.prototype.toString;

  // cross-engine coordination marker (any engine instance can detect
  // realms/functions already handled by another engine instance and skip).
  var GB = Symbol.for('gotaBotsMark');

  var FOLLOW_MASTER_ACTIONS = true;
  var GAME_URL_RE = /gota\.io|gota\.mobi|\.gota\.|-ip\./i;
  var HUB_URL_RE = /127\.0\.0\.1|localhost/i;

  // ---------------- stealth toString registry ----------------
  // ONE WeakMap shared by every spoof (any realm, any engine); a FRESH
  // spoof function object per realm (cross-realm identity checks see
  // distinct functions, like real natives).
  var NATIVE = new WeakMap();
  function makeSpoof() {
    var spoof = function toString() {
      var src = NATIVE.get(this);
      if (src !== undefined) return src;
      return REAL_TOSTRING.call(this);
    };
    try { Object.defineProperty(spoof, 'name', { value: 'toString' }); } catch (e) {}
    try { Object.defineProperty(spoof, 'length', { value: 0 }); } catch (e) {}
    try { spoof[GB] = 1; } catch (e) {}
    try { NATIVE.set(spoof, REAL_TOSTRING.call(REAL_TOSTRING)); } catch (e) {}
    return spoof;
  }
  function fakeify(fn, original) {
    try { NATIVE.set(fn, REAL_TOSTRING.call(original)); } catch (e) {}
    try {
      var d = Object.getOwnPropertyDescriptor(fn, 'name');
      if (d && d.configurable) Object.defineProperty(fn, 'name', { value: String(original.name || '') });
    } catch (e) {}
    try {
      var dl = Object.getOwnPropertyDescriptor(fn, 'length');
      if (dl && dl.configurable) Object.defineProperty(fn, 'length', { value: original.length | 0 });
    } catch (e) {}
    return fn;
  }
  function defineWrappedValue(obj, name, wrapped) {
    try {
      var d = Object.getOwnPropertyDescriptor(obj, name);
      Object.defineProperty(obj, name, {
        value: wrapped,
        writable: d ? d.writable : true,
        enumerable: d ? d.enumerable : false,
        configurable: d ? d.configurable : true
      });
      return true;
    } catch (e) {
      try { obj[name] = wrapped; return true; } catch (e2) { return false; }
    }
  }
  function patchToStringRealm(win) {
    try {
      var cur = win.Function.prototype.toString;
      if (cur && cur[GB]) return false;          // already spoofed (any engine)
      var spoof = makeSpoof();
      win.Function.prototype.toString = spoof;
      return true;
    } catch (e) { return false; }
  }

  // ---------------- telemetry ----------------
  var T = { realms: 1, iframes: 0, consts: 0, frames: 0, lastUrl: null, otherUrls: 0, lastErr: '', census: [] };
  var statsTimer = 0;

  function post(m) {
    try { window.top.postMessage({ __gotaBots: 1, m: m }, '*'); }
    catch (e) { try { window.postMessage({ __gotaBots: 1, m: m }, '*'); } catch (e2) {} }
  }
  function snap() {
    return {
      lvl: LEVEL, realms: T.realms, iframes: T.iframes, consts: T.consts, frames: T.frames,
      txOps: TXOPS,
      lastUrl: T.lastUrl, otherUrls: T.otherUrls, lastErr: T.lastErr, census: T.census
    };
  }
  function postStats() { try { post({ t: 'stats', s: snap() }); } catch (e) {} }
  function scheduleStats() {
    if (statsTimer) return;
    statsTimer = setTimeout(function () { statsTimer = 0; postStats(); }, 500);
  }
  try {
    window.addEventListener('error', function (ev) {
      try { T.lastErr = String((ev && ev.message) || '').slice(0, 120); scheduleStats(); } catch (e) {}
    });
  } catch (e) {}

  // ---------------- game frame interception ----------------
  var lastGameUrl = null;
  var otherUrls = [];
  var TXOPS = {};   // opcode -> count of game TX frames seen (census)
  var TXHEXED = {}; // opcode -> last hex forwarded to the hub

  function isHubUrl(u) { return HUB_URL_RE.test(u); }
  function isGameUrl(u) { return !isHubUrl(u) && GAME_URL_RE.test(u); }

  function toU8(data) {
    // STRUCTURAL, not instanceof: the game builds frames with the C realm's
    // own constructors (it captured C.String.fromCharCode etc.), so buffers
    // can be foreign-realm objects where instanceof fails.
    try {
      if (data && data.constructor && String(data.constructor.name) === 'ArrayBuffer') {
        return new Uint8Array(data);
      }
      if (data && typeof data.byteOffset === 'number' && typeof data.byteLength === 'number'
          && data.buffer && String(data.buffer.constructor && data.buffer.constructor.name) === 'ArrayBuffer') {
        return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      }
    } catch (e) {}
    return null;
  }

  function hexPreview(u8, n) {
    var s = '';
    for (var i = 0; i < Math.min(u8.length, n); i++) s += u8[i].toString(16).padStart(2, '0') + ' ';
    return s;
  }

  function onGameConnect(url) {
    // normalize: the ctor observer sees the raw ctor arg ("wss://h:1504"),
    // the send sniffer sees the browser-normalized ws.url ("wss://h:1504/") —
    // same server, one string. Without this the hub re-restarts the farm on
    // every join (it did, in the 2026-12-16 live log).
    var u = String(url || '').replace(/\/+$/, '');
    if (!u) return;
    if (isHubUrl(u)) return;
    if (!isGameUrl(u)) {
      if (otherUrls.indexOf(u) < 0) { otherUrls.push(u); T.otherUrls = otherUrls.length; }
      return;
    }
    if (u === lastGameUrl) return; // same server — not a change
    lastGameUrl = u;
    T.lastUrl = u;
    TXOPS = {}; TXHEXED = {};     // fresh connection — fresh census
    // relay the real browser identity so the bots' WS upgrades and
    // fingerprints match the environment a real client on this machine has
    var ua = '';
    try { ua = navigator.userAgent || ''; } catch (e) { ua = ''; }
    post({
      t: 'server', url: u, origin: location.origin, host: location.hostname,
      ua: ua,
      lang: (navigator.language || 'en-US'),
      platform: (navigator.platform || 'Win32'),
    });
  }

  function onGameSend(ws, data) {
    var game = false;
    try {
      var u = String(ws && ws.url || '').replace(/\/+$/, '');
      if (!u || isHubUrl(u)) return;
      if (!isGameUrl(u)) return;
      game = true;
      if (u !== lastGameUrl) onGameConnect(u);
    } catch (e) { return; }

    var u8 = toU8(data);
    if (!u8 || !u8.length) return;
    T.frames++;
    scheduleStats(); // debounced 500ms — bursts coalesce, HUD stays live
    if (window.__gotaBots && window.__gotaBots.logFrames) {
      console.log('[gota-bots] frame ' + u8.length + 'B  ' + hexPreview(u8, 12));
    }
    if (!game) return;

    var op = u8[0];

    // TX census — count every game opcode, and forward the first (or any
    // CHANGED) frame of each non-mouse opcode to the hub as hex. That is the
    // real client's own join sequence — its genuine 7d fingerprint, e2,
    // join frame, pings — ground truth for what the bots must imitate.
    // Mouse (0x10) is high-frequency and relayed live below instead.
    TXOPS[op] = (TXOPS[op] || 0) + 1;
    if (op !== 0x10 && u8.length <= 1400) {
      var hx = '';
      for (var hi = 0; hi < u8.length; hi++) hx += (u8[hi] < 16 ? '0' : '') + u8[hi].toString(16);
      if (TXHEXED[op] !== hx) {
        TXHEXED[op] = hx;
        post({ t: 'tx', op: op, n: u8.length, hx: hx });
      }
    }

    if (op === 0x10 && u8.length >= 9) {
      var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
      post({ t: 'mouse', x: dv.getInt32(1, true), y: dv.getInt32(5, true) });
    } else if (op === 0xcb && FOLLOW_MASTER_ACTIONS) {
      post({ t: 'split' });
    } else if (op === 0xd7 && FOLLOW_MASTER_ACTIONS) {
      post({ t: 'feed', down: true });
    } else if (op === 0xd8 && FOLLOW_MASTER_ACTIONS) {
      post({ t: 'feed', down: false });
    }
  }

  // ---------------- RX sniff: the browser's own 7A challenge ----------------
  // Attached as an extra passive 'message' listener on the instance the game
  // constructs (HookedWS below) — the game's own handlers are untouched, and
  // listener lists are not page-introspectable. Only 0x7a frames (the
  // challenge) are forwarded; the hub then verifies our solver against what
  // the CURRENT server build expects — a live crypto self-test on every join.
  function onGameRx(ws, data) {
    try {
      var u = String(ws && ws.url || '');
      if (!isGameUrl(u)) return;
      var u8 = toU8(data);
      if (u8) { postRx7a(u8); return; }
      if (data && typeof data.arrayBuffer === 'function' && data.size >= 2 && data.size < 600) {
        data.arrayBuffer().then(function (ab) { try { var b = toU8(ab); if (b) postRx7a(b); } catch (e) {} });
      }
    } catch (e) {}
  }
  function postRx7a(u8) {
    if (!u8 || !u8.length || u8[0] !== 0x7a) return;
    var hx = '';
    for (var i = 0; i < u8.length; i++) hx += (u8[i] < 16 ? '0' : '') + u8[i].toString(16);
    post({ t: 'rx7a', hx: hx });
  }

  // ---------------- WS send sniff (nested realms; marker-guarded) ----------------
  function installSendSniff(win) {
    var RealWS;
    try { RealWS = win.WebSocket; } catch (e) { return false; }
    if (!RealWS || !RealWS.prototype) return false;
    var origSend = RealWS.prototype.send;
    if (typeof origSend !== 'function') return false;
    try { if (origSend[GB]) return true; } catch (e) { return false; } // already sniffed
    var wrappedSend = function send(data) {
      try { onGameSend(this, data); } catch (e) {}
      return Reflect.apply(origSend, this, arguments);
    };
    fakeify(wrappedSend, origSend);
    try { wrappedSend[GB] = 1; } catch (e) {}
    if (!defineWrappedValue(RealWS.prototype, 'send', wrappedSend)) return false;
    return true;
  }

  // ---------------- WS constructor observer (nested realms) ----------------
  // The game does C = P.contentWindow then j = C.WebSocket then class De extends j.
  // If patchRealm(C) ran BEFORE that capture, j is THIS observer and every
  // construction reports the game server URL at connect time.
  function installConstructorObserver(win) {
    var RealWS;
    try { RealWS = win.WebSocket; } catch (e) { return false; }
    if (typeof RealWS !== 'function') return false;
    try { if (RealWS[GB]) return true; } catch (e) { return false; } // already observed
    function HookedWS(url, protocols) {
      var nt = new.target || HookedWS;
      var inst = Reflect.construct(RealWS, arguments, nt);
      try { T.consts++; onGameConnect(url); scheduleStats(); } catch (e) {}
      try { inst.addEventListener('message', function (ev) { onGameRx(inst, ev.data); }); } catch (e) {}
      return inst;
    }
    HookedWS.prototype = RealWS.prototype;
    fakeify(HookedWS, RealWS);
    try { HookedWS[GB] = 1; } catch (e) {}
    if (!defineWrappedValue(win, 'WebSocket', HookedWS)) return false;
    return true;
  }

  // ---------------- DOM insertion wraps (append + appendChild ONLY) ----------------
  // These two are the game's actual insertion path (top .append(g) at 3188;
  // y-realm appendChild for the nested P). Wrapping them sweeps iframes
  // synchronously. Everything else (innerHTML setters, contentWindow getters,
  // insertBefore/replaceChild/...) is deliberately NOT touched: those are the
  // surfaces the game's integrity product checks (L(K) checks the TOP
  // contentWindow getter).
  function wrapInsertMethods(win) {
    var did = 0;
    try {
      var Ep = win.Element.prototype;
      var origAppend = Ep.append;
      if (typeof origAppend === 'function') {
        try { if (origAppend[GB]) { did |= 1; } else {
          var wrapAppend = function append() {
            var r = Reflect.apply(origAppend, this, arguments);
            try { sweepArgs(arguments, null); } catch (e) {}
            return r;
          };
          fakeify(wrapAppend, origAppend);
          wrapAppend[GB] = 1;
          if (defineWrappedValue(Ep, 'append', wrapAppend)) did |= 2;
        } } catch (e) {}
      }
    } catch (e) {}
    try {
      var Np = win.Node.prototype;
      var origAC = Np.appendChild;
      if (typeof origAC === 'function') {
        try { if (origAC[GB]) { did |= 4; } else {
          var wrapAC = function appendChild() {
            var r = Reflect.apply(origAC, this, arguments);
            try { sweepArgs(arguments, null); } catch (e) {}
            return r;
          };
          fakeify(wrapAC, origAC);
          wrapAC[GB] = 1;
          if (defineWrappedValue(Np, 'appendChild', wrapAC)) did |= 8;
        } } catch (e) {}
      }
    } catch (e) {}
    return did;
  }

  // ---------------- realm patcher — THE CHAIN ----------------
  // Full treatment per realm, level-gated. Called synchronously from the
  // DOM-insert sweeps, so a realm is patched BEFORE the game reads the next
  // level's natives out of it.
  var patchedRealms = new WeakSet();
  function patchRealm(win) {
    if (!win) return;
    try { if (win === window) return; } catch (e) { return; }
    try { if (patchedRealms.has(win)) return; } catch (e) { return; }
    try { patchedRealms.add(win); } catch (e) { return; }
    try {
      var fresh = patchToStringRealm(win);        // L2+ — BEFORE anything captures toString
      if (LEVEL >= 3) installSendSniff(win);       // L3+ — frames
      if (LEVEL >= 4) installConstructorObserver(win); // L4+ — URL at connect
      if (LEVEL >= 5) wrapInsertMethods(win);      // L5+ — chain continuation (y -> C)
      if (fresh) T.realms++;
      scheduleStats();
    } catch (e) {
      try { T.lastErr = 'patchRealm:' + String(e && e.message).slice(0, 100); } catch (e2) {}
    }
  }

  // ---------------- sweeps ----------------
  function iframeWindowOf(el) {
    try { return el.contentWindow; } catch (e) { return null; }
  }
  function sweepNode(node) {
    if (!node || node.nodeType !== 1) return;
    try { if (node.tagName === 'IFRAME') patchRealm(iframeWindowOf(node)); } catch (e) {}
  }
  function sweepSubtree(root) {
    sweepNode(root);
    try {
      if (root && root.nodeType === 1 && typeof root.querySelectorAll === 'function') {
        var fr = root.querySelectorAll('iframe');
        for (var i = 0; i < fr.length; i++) sweepNode(fr[i]);
      }
    } catch (e) {}
  }
  function sweepArgs(args, onlyPos) {
    for (var i = 0; i < args.length; i++) {
      if (onlyPos != null && i !== onlyPos) continue;
      sweepSubtree(args[i]);
    }
  }

  function armObserver() {
    var boot = function () {
      try {
        var mo = new MutationObserver(function (muts) {
          for (var i = 0; i < muts.length; i++) {
            var added = muts[i].addedNodes;
            for (var j = 0; j < added.length; j++) sweepSubtree(added[j]);
          }
        });
        mo.observe(document.documentElement || document, { childList: true, subtree: true });
      } catch (e) {}
    };
    if (document.documentElement) boot(); else setTimeout(armObserver, 50);
  }

  function scanRealms(doc, depth) {
    if (!doc || depth > 4) return;
    try {
      var fr = doc.querySelectorAll('iframe');
      if (depth === 0) T.iframes = fr.length;
      for (var i = 0; i < fr.length; i++) {
        var w = iframeWindowOf(fr[i]);
        patchRealm(w);
        var d = null;
        try { d = w && w.document; } catch (e) {}
        if (d) scanRealms(d, depth + 1);
      }
    } catch (e) {}
  }

  // ---------------- census (read-only, ALL levels) ----------------
  var CENSUS = [];
  function realmFlags(win) {
    try {
      var u = '(cross-origin)';
      try { u = String(win.location.href); } catch (e1) {}
      var sN = -1, tN = -1, wsName = '', ours = 0;
      try {
        var WSx = win.WebSocket;
        wsName = String(WSx && WSx.name || '');
        if (WSx && WSx[GB]) ours |= 4;
        var send = WSx && WSx.prototype && WSx.prototype.send;
        if (typeof send === 'function') {
          if (send[GB]) ours |= 1;
          sN = REAL_TOSTRING.call(send).indexOf('[native code]') >= 0 ? 1 : 0;
        }
      } catch (e2) {}
      try {
        var tsF = win.Function.prototype.toString;
        if (typeof tsF === 'function') {
          if (tsF[GB]) ours |= 2;
          tN = REAL_TOSTRING.call(tsF).indexOf('[native code]') >= 0 ? 1 : 0;
        }
      } catch (e3) {}
      var pr = 0;
      try { if (patchedRealms.has(win)) pr = 1; } catch (e4) {}
      if (u.length > 48) u = u.slice(0, 48);
      return { u: u, s: sN, t: tN, o: ours, p: pr, n: wsName };
    } catch (e) { return { u: '(err)', s: -1, t: -1, o: 0, p: 0, n: '' }; }
  }
  function visitRealm(win, depth, out) {
    if (!win || depth > 3 || out.length >= 10) return;
    out.push(realmFlags(win));
    try {
      var n = win.frames.length;
      for (var i = 0; i < n; i++) visitRealm(win.frames[i], depth + 1, out);
    } catch (e) {}
  }
  function censusTick() {
    var out = [];
    try { visitRealm(window, 0, out); } catch (e) {}
    CENSUS = out;
    T.census = out;
    scheduleStats();
  }

  // ---------------- boot (this realm) ----------------
  // TOP gota realm: toString spoof + append/appendChild wraps ONLY
  // (companion-proven surface — the game's L(K)/X/ce checks see natives).
  // BLANK realms (the hidden iframes): additionally send sniff + ctor
  // observer (backstop if the top engine's chain somehow missed them —
  // all installs are marker-guarded, so they no-op when already handled).
  if (LEVEL >= 1) patchToStringRealm(window);
  if (LEVEL >= 2) wrapInsertMethods(window);
  if (IS_BLANK) {
    if (LEVEL >= 3) installSendSniff(window);
    if (LEVEL >= 4) installConstructorObserver(window);
  }
  if (LEVEL >= 6) armObserver();
  censusTick();
  setInterval(function () { try { censusTick(); } catch (e) {} }, 2000);
  if (LEVEL >= 7) {
    setInterval(function () { try { scanRealms(document, 0); scheduleStats(); } catch (e) {} }, 1000);
  }

  // page-console debug handle (page world — this is the one you can call!)
  window.__gotaBots = {
    version: VERSION,
    logFrames: false,
    get level() { return LEVEL; },
    get gameUrl() { return lastGameUrl; },
    get frames() { return T.frames; },
    txOps: function () { return TXOPS; },
    otherUrls: otherUrls,
    stats: function () { return snap(); },
    census: function () { return CENSUS.slice(); },
    rescan: function () { scanRealms(document, 0); },
    patchRealm: patchRealm
  };

  window.addEventListener('message', function (ev) {
    try {
      var d = ev.data;
      if (d && d.__gotaBotsAsk === 1) {
        if (lastGameUrl) {
          post({ t: 'server', url: lastGameUrl, origin: location.origin, host: location.hostname });
        }
        postStats();
      }
    } catch (e) {}
  });

  post({ t: '__ping', v: VERSION, url: location.href });
})();
`;

  // ===================================================================
  // 2) INJECT the engine into THIS frame's page world (document-start)
  // ===================================================================
  let pageEngine = false;
  let injectFail = false;
  let lastStats = null;

  function injectPage() {
    try {
      const s = document.createElement('script');
      s.textContent = PAGE_PAYLOAD;
      const root = document.documentElement || document.head;
      if (!root) return false;
      root.appendChild(s);
      s.remove();
      return true;
    } catch (e) { return false; }
  }
  (function bootInject() {
    if (document.documentElement || document.head) {
      injectPage();
    } else {
      setTimeout(bootInject, 5);
    }
  })();

  // Frames: engine only — no UI, no hub.
  if (!IS_TOP) return;

  setTimeout(() => { if (!pageEngine) { injectFail = true; setHud(); } }, 2500);

  // ===================================================================
  // 3) BRIDGE — engines (page worlds) → sandbox (top) → hub
  // ===================================================================
  let lastGameUrl = null;
  const frameStats = new Map();

  function mergedStats() {
    const out = { lvl: -1, realms: 0, iframes: 0, consts: 0, frames: 0, census: null, lastUrl: null, lastErr: '', engines: 0, txOps: null };
    const tx = {};
    for (const s of frameStats.values()) {
      out.lvl = Math.max(out.lvl, s.lvl != null ? s.lvl : -1);
      out.realms = Math.max(out.realms, s.realms || 0);
      out.iframes = Math.max(out.iframes, s.iframes || 0);
      out.consts += s.consts || 0;
      out.frames += s.frames || 0;
      if (s.txOps) for (const k in s.txOps) tx[k] = (tx[k] || 0) + s.txOps[k];
      if (s.lastUrl) out.lastUrl = s.lastUrl;
      if (s.lastErr) out.lastErr = s.lastErr;
      if (!out.census && s.census && s.census.length) out.census = s.census;
      out.engines++;
    }
    out.txOps = tx;
    return out;
  }

  window.addEventListener('message', (ev) => {
    let d;
    try { d = ev.data; } catch (e) { return; }
    if (!d || typeof d !== 'object' || d.__gotaBots !== 1) return;
    const m = d.m;
    if (!m || typeof m !== 'object') return;
    if (m.t === '__ping') { pageEngine = true; injectFail = false; setHud(); return; }
    if (m.t === 'stats') {
      try { frameStats.set(ev.source, m.s); } catch (e) { /* keep going */ }
      lastStats = mergedStats();
      setHud();
      return;
    }
    if (m.t === 'server') { lastGameUrl = m.url; deliver(m); return; }
    deliver(m);
  });

  const askEngine = () => {
    try { window.postMessage({ __gotaBotsAsk: 1 }, '*'); } catch (e) {}
    try {
      for (let i = 0; i < window.frames.length; i++) {
        try { window.frames[i].postMessage({ __gotaBotsAsk: 1 }, '*'); } catch (e) { /* cross-origin */ }
      }
    } catch (e) {}
  };
  setInterval(askEngine, 7000);

  // TX census → hub: every 15s push the per-opcode TX counts of the REAL
  // client (what it actually sends post-join — cadence ground truth).
  setInterval(() => {
    try {
      if (!lastStats || !lastStats.txOps) return;
      const ops = lastStats.txOps;
      let n = 0;
      for (const k in ops) n++;
      if (!n) return;
      deliver({ t: 'txcensus', ops, frames: lastStats.frames || 0 });
    } catch (e) { /* ignore */ }
  }, 15000);

  // ===================================================================
  // 4) HUB TRANSPORT (ws + GM_xmlhttpRequest fallback)
  // ===================================================================
  let hubWs = null;
  let hubOk = false;
  let httpOk = false;
  let lastStatus = null;

  function deliver(obj) {
    if (hubWs && hubWs.readyState === 1) {
      try { hubWs.send(JSON.stringify(obj)); return; } catch (e) { /* fall through */ }
    }
    httpPost(obj);
  }

  function connectHub() {
    try {
      hubWs = new WebSocket(HUB_WS);
    } catch (e) { setTimeout(connectHub, 3000); return; }
    hubWs.binaryType = 'arraybuffer';
    hubWs.onopen = () => { hubOk = true; setHud(); deliver({ t: 'status' }); askEngine(); };
    hubWs.onclose = () => { hubOk = false; setHud(); setTimeout(connectHub, 3000); };
    hubWs.onerror = () => { hubOk = false; setHud(); };
    hubWs.onmessage = (ev) => {
      let m = null;
      try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (!m || typeof m.t !== 'string') return;
      // ---- bot tunnels: the hub asks THIS browser to open the bots' game
      // sockets (real Chrome TLS + upgrade headers + cookies by construction).
      // The engine's WS hooks are nested-realm only, so these top-realm
      // sockets never pollute the census.
      if (m.t === 'tn-open') return tunOpen(m);
      if (m.t === 'tn-send') return tunSend(m);
      if (m.t === 'tn-close') return tunClose(m);
      if (m.t === 'status') { lastStatus = m; setHud(); }
    };
  }

  // ===================================================================
  // 4b) BOT TUNNELS — browser-owned sockets for the hub's bots
  // ===================================================================
  let tunnels = {}; // id -> { ws, lim }

  function tunRelay(m) {
    if (hubWs && hubWs.readyState === 1) { try { hubWs.send(JSON.stringify(m)); } catch (e) {} }
  }

  function tunOpen(m) {
    const id = m.id;
    try {
      const s = new WebSocket(String(m.url || ''));
      s.binaryType = 'arraybuffer';
      tunnels[id] = { ws: s, lim: {} };
      s.onopen = () => tunRelay({ t: 'tn-opened', id, ok: 1 });
      s.onclose = (ev) => { delete tunnels[id]; tunRelay({ t: 'tn-closed', id, code: ev.code || 0, reason: String(ev.reason || '') }); };
      s.onerror = () => {}; // onclose follows
      s.onmessage = (ev) => tunRx(id, ev.data);
    } catch (e) {
      tunRelay({ t: 'tn-opened', id, ok: 0, err: String((e && e.message) || e) });
    }
  }

  function tunRx(id, data) {
    try {
      const tn = tunnels[id]; if (!tn) return;
      if (!(data instanceof ArrayBuffer)) {
        // Blob from some servers — convert, then retry once
        if (data && typeof data.arrayBuffer === 'function') {
          data.arrayBuffer().then((ab) => tunRx(id, ab)).catch(() => {});
        }
        return;
      }
      const u8 = new Uint8Array(data);
      if (!u8.length) return;
      const op = u8[0];
      // firehose ops (world 0x02 / stream 0xF0 / board 0x31): 2/s is plenty —
      // the hub's watchdog only needs a heartbeat, full world state stays here
      if (op === 0x02 || op === 0xf0 || op === 0x31) {
        const now = Date.now();
        if (tn.lim[op] && now - tn.lim[op] < 500) return;
        tn.lim[op] = now;
      }
      let hx = '';
      for (let i = 0; i < u8.length; i++) hx += (u8[i] < 16 ? '0' : '') + u8[i].toString(16);
      tunRelay({ t: 'tn-rx', id, hx });
    } catch (e) {}
  }

  function tunSend(m) {
    const tn = tunnels[m.id]; if (!tn) return;
    try {
      const hx = String(m.hx || '').replace(/[^0-9a-fA-F]/g, '');
      if (!hx || hx.length % 2) return;
      const u8 = new Uint8Array(hx.length / 2);
      for (let i = 0; i < u8.length; i++) u8[i] = parseInt(hx.substr(i * 2, 2), 16);
      tn.ws.send(u8);
    } catch (e) {}
  }

  function tunClose(m) {
    const tn = tunnels[m.id]; if (!tn) return;
    delete tunnels[m.id];
    try { tn.ws.close(); } catch (e) {}
  }

  function httpPost(obj) {
    const body = JSON.stringify(obj);
    if (typeof GM_xmlhttpRequest === 'function') {
      GM_xmlhttpRequest({
        method: 'POST', url: HUB_HTTP + '/msg', data: body,
        headers: { 'Content-Type': 'application/json' }, timeout: 2000,
        onload: () => { httpOk = true; },
        onerror: () => { httpOk = false; },
        ontimeout: () => { httpOk = false; },
      });
    } else {
      fetch(HUB_HTTP + '/msg', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body })
        .then(() => { httpOk = true; })
        .catch(() => { httpOk = false; });
    }
  }

  function pollStatus() {
    const grab = (cb) => {
      if (typeof GM_xmlhttpRequest === 'function') {
        GM_xmlhttpRequest({
          method: 'GET', url: HUB_HTTP + '/status', timeout: 2000,
          onload: (r) => { try { cb(JSON.parse(r.responseText)); } catch (e) { /* bad json */ } },
          onerror: () => { httpOk = false; }, ontimeout: () => { httpOk = false; },
        });
      } else {
        fetch(HUB_HTTP + '/status').then((r) => r.json()).then(cb).catch(() => { httpOk = false; });
      }
    };
    grab((st) => { httpOk = true; if (!hubOk) { lastStatus = st; setHud(); } });
  }

  // ===================================================================
  // 5) KEYBINDS — sandbox world is fine for these
  // ===================================================================
  function inEditable(el) {
    if (!el) return false;
    const tag = String(el.tagName || '').toUpperCase();
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
  }

  window.addEventListener('keydown', (e) => {
    if (e.repeat || e.altKey || e.ctrlKey || e.metaKey || inEditable(e.target)) return;
    if (e.code === KEY_SPLIT) { deliver({ t: 'split' }); flash('split'); }
    if (e.code === KEY_FEED) { deliver({ t: 'feed', down: true }); flash('feed ON'); }
  }, true);

  window.addEventListener('keyup', (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey || inEditable(e.target)) return;
    if (e.code === KEY_FEED) { deliver({ t: 'feed', down: false }); flash('feed OFF'); }
  }, true);

  // ===================================================================
  // 6) HUD — telemetry: c=realms census saw, r=realms patched,
  //    i=iframes, n=WS constructions observed, f=frames sniffed.
  //    CLICK THE PILL = level +1 (0..7 then wraps), page reloads.
  //    CONTROLS (below the pill, when the hub is up): live-bots slider
  //    (maxlive) + Spawn all / Despawn — the "connect first, spawn later"
  //    workflow for joinMode hold.
  // ===================================================================
  let hudEl = null;
  let hudCtl = null;
  let sliderEl = null;
  let liveLabel = null;
  let specLabel = null;
  let lastTotal = 0;
  let sliderTimer = 0;

  function ensureHud() {
    const boot = () => {
      if (!document.body) { setTimeout(boot, 300); return; }
      if (hudEl) return;
      hudEl = document.createElement('div');
      hudEl.id = 'gota-bots-hud';
      hudEl.style.cssText = [
        'position:fixed', 'top:6px', 'left:50%', 'transform:translateX(-50%)',
        'z-index:2147483647', 'pointer-events:auto', 'cursor:pointer',
        'background:rgba(22,22,26,0.82)', 'color:#eee',
        'font:12px/1.4 monospace', 'padding:5px 12px', 'border-radius:8px',
        'border:1px solid rgba(255,255,255,0.18)', 'white-space:nowrap',
      ].join(';');
      hudEl.title = 'click: raise test level (L0..L7), page reloads';
      hudEl.textContent = 'bots: connecting to hub…';
      hudEl.addEventListener('click', () => {
        const nl = (curLevel() + 1) % 8;
        try { localStorage.setItem(LVL_KEY, String(nl)); } catch (e) { /* ignore */ }
        flash(`L${nl} — reloading…`);
        setTimeout(() => { try { location.reload(); } catch (e) { /* ignore */ } }, 450);
      });
      document.body.appendChild(hudEl);

      // ---- controls row: [−] slider [+] live/total · SPEC · SPAWN · DESPAWN ----
      hudCtl = document.createElement('div');
      hudCtl.style.cssText = [
        'position:fixed', 'top:36px', 'left:50%', 'transform:translateX(-50%)',
        'z-index:2147483647', 'pointer-events:auto',
        'background:rgba(22,22,26,0.82)', 'color:#eee',
        'font:12px/1.4 monospace', 'padding:5px 10px', 'border-radius:8px',
        'border:1px solid rgba(255,255,255,0.18)', 'white-space:nowrap',
        'display:none', 'align-items:center', 'gap:8px',
      ].join(';');
      const mkBtn = (label, title, fn) => {
        const b = document.createElement('span');
        b.textContent = label;
        b.title = title;
        b.style.cssText = 'cursor:pointer;padding:2px 8px;border-radius:6px;' +
          'border:1px solid rgba(255,255,255,0.25);user-select:none';
        b.addEventListener('mouseenter', () => { b.style.background = 'rgba(255,255,255,0.15)'; });
        b.addEventListener('mouseleave', () => { b.style.background = 'transparent'; });
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          // visible press feedback — the v2.8 buttons did nothing visible,
          // which read as "unclickable" even when the click landed
          b.style.background = 'rgba(80,220,120,0.45)';
          setTimeout(() => { b.style.background = 'transparent'; }, 260);
          fn();
        });
        return b;
      };
      const minus = mkBtn('−', 'one fewer live bot', () => bumpSlider(-1));
      const plus = mkBtn('+', 'one more live bot', () => bumpSlider(1));
      sliderEl = document.createElement('input');
      sliderEl.type = 'range';
      sliderEl.min = '0'; sliderEl.max = '18'; sliderEl.value = '18';
      sliderEl.title = 'how many bots are spawned (live)';
      sliderEl.style.cssText = 'width:140px;vertical-align:middle;accent-color:#50dc78;cursor:pointer';
      sliderEl.addEventListener('input', () => {
        liveLabel.textContent = `${sliderEl.value}/${sliderEl.max}`;
        if (sliderTimer) clearTimeout(sliderTimer);
        sliderTimer = setTimeout(() => {
          sliderTimer = 0;
          deliver({ t: 'maxlive', n: parseInt(sliderEl.value, 10) });
        }, 250);
      });
      sliderEl.addEventListener('click', (e) => e.stopPropagation());
      liveLabel = document.createElement('span');
      liveLabel.textContent = '18/18';
      liveLabel.style.cssText = 'min-width:46px;text-align:center';
      specLabel = document.createElement('span');
      specLabel.style.cssText = 'color:#9fd0ff;min-width:58px';
      hudCtl.appendChild(minus);
      hudCtl.appendChild(sliderEl);
      hudCtl.appendChild(plus);
      hudCtl.appendChild(liveLabel);
      hudCtl.appendChild(specLabel);
      hudCtl.appendChild(mkBtn('SPAWN', 'spawn every bot (dead cells rejoin the same socket; dead sockets reconnect now)', () => { flash('SPAWN sent'); deliver({ t: 'spawnall' }); }));
      hudCtl.appendChild(mkBtn('DESPAWN', 'send every bot back to spectate', () => { flash('DESPAWN sent'); deliver({ t: 'despawnall' }); }));
      document.body.appendChild(hudCtl);
    };
    boot();
  }

  function bumpSlider(d) {
    const v = Math.max(0, Math.min(parseInt(sliderEl.max, 10), parseInt(sliderEl.value, 10) + d));
    sliderEl.value = String(v);
    sliderEl.dispatchEvent(new Event('input'));
  }

  function setHud() {
    ensureHud();
    if (!hudEl) return;
    let text;
    let color = '#fff';
    const lvl = curLevel();
    if (!hubOk && !httpOk) {
      text = `L${lvl} · hub offline — run "node server.js"  (E split · hold R feed)`;
      color = '#ff7b72';
      if (hudCtl) hudCtl.style.display = 'none';
    } else {
      const st = lastStatus || {};
      const alive = st.alive != null ? st.alive : 0;
      const total = st.total != null ? st.total : 0;
      const observing = st.observing != null ? st.observing : 0;
      const engine = pageEngine ? 'eng ok' : (injectFail ? 'eng BLOCKED (CSP?)' : 'eng…');
      const tele = lastStats
        ? `c${(lastStats.census || []).length}·r${lastStats.realms}·i${lastStats.iframes}·n${lastStats.consts}·f${lastStats.frames}`
        : '';
      const hooked = lastGameUrl || (lastStats && lastStats.lastUrl);
      const hook = hooked ? 'hooked' : 'no game';
      text = `L${lvl} · ${engine} · ${tele} · ${hook} · bots ${alive}/${total} · E split · hold R feed`;
      color = alive > 0 ? 'rgb(80,220,120)' : (injectFail ? '#ff7b72' : '#fff');
      if (hudCtl) {
        hudCtl.style.display = 'flex';
        if (sliderEl && !sliderTimer && document.activeElement !== sliderEl) {
          const mx = total || 18;
          if (mx !== lastTotal) {
            lastTotal = mx;
            sliderEl.max = String(mx);
            sliderEl.value = st.maxLive != null ? String(st.maxLive) : String(mx);
          } else if (st.maxLive != null) sliderEl.value = String(st.maxLive);
          else sliderEl.value = String(mx);
          liveLabel.textContent = `${sliderEl.value}/${mx}`;
        } else if (sliderEl) {
          liveLabel.textContent = `${sliderEl.value}/${sliderEl.max}`;
        }
        specLabel.textContent = observing ? `spec ${observing}` : '';
      }
    }
    hudEl.textContent = text;
    hudEl.style.color = color;
  }

  let flashUntil = 0;
  function flash(msg) {
    ensureHud();
    if (!hudEl) return;
    flashUntil = Date.now() + 600;
    hudEl.textContent = `>> ${msg} <<`;
    setTimeout(() => { if (Date.now() >= flashUntil) setHud(); }, 650);
  }

  // ===================================================================
  // 7) BOOT (top frame only from here)
  // ===================================================================
  connectHub();
  setInterval(() => { setHud(); if (!hubOk) pollStatus(); }, 1500);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ensureHud);
  ensureHud();

  try {
    window.__gotaBotsSandbox = {
      version: '2.9.2',
      get level() { return curLevel(); },
      setLevel: (n) => { try { localStorage.setItem(LVL_KEY, String(n)); } catch (e) { /* ignore */ } },
      get gameUrl() { return lastGameUrl; },
      stats: () => ({ pageEngine, injectFail, hubOk, httpOk, lastStatus, lastGameUrl, lastStats }),
    };
  } catch (e) { /* ignore */ }
})();