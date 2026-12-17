'use strict';
const { EventEmitter } = require('events');

/*
 * lib/tunnel.js — TunnelSocket: a ws-library-compatible socket whose bytes
 * flow through the user's REAL BROWSER.
 *
 * Why: the 2026-12-16 v3.1 live test proved the game server decides the
 * bot's fate AT CONNECT — the bot's 0x44 pid frame is all-zero (session
 * denied) BEFORE the 7A challenge even arrives, while the same packets
 * from the real browser get pid 1 + a session id after its 7d. Fingerprint
 * content is already byte-faithful, so the remaining difference is the
 * transport layer: TLS ClientHello (JA3), HTTP upgrade details, cookies.
 * A browser-owned WebSocket has all of them, by construction.
 *
 * Topology:  Bot (hub, full protocol brain)  ⇄  userscript (page realm,
 * pristine WebSocket)  ⇄  game server. The userscript relay protocol
 * (JSON over the existing hub WS):
 *   hub→page  {t:'tn-open',  id, url}
 *   page→hub  {t:'tn-opened', id, ok, err?}
 *   page→hub  {t:'tn-rx',     id, hx}          (server frame, hex)
 *   hub→page  {t:'tn-send',   id, hx}
 *   hub→page  {t:'tn-close',  id}
 *   page→hub  {t:'tn-closed', id, code, reason}
 *
 * The page throttles firehose ops (0x02 world / 0xF0 stream / 0x31 board)
 * to ~2/s — the bot's watchdog only needs a heartbeat, and full world
 * state lives in the browser, not the hub.
 */
class TunnelSocket extends EventEmitter {
  constructor(id, url, hub) {
    super();
    this.id = id;
    this.url = url;
    this.hub = hub; // {registerTunnel, tunnelSend}
    this.readyState = TunnelSocket.CONNECTING;
    this._queued = [];
    hub.registerTunnel(this);
    hub.tunnelSend({ t: 'tn-open', id, url });
  }

  send(buf) {
    if (this.readyState !== TunnelSocket.OPEN) { this._queued.push(Buffer.from(buf)); return; }
    this.hub.tunnelSend({ t: 'tn-send', id: this.id, hx: Buffer.from(buf).toString('hex') });
  }

  close() {
    if (this.readyState < TunnelSocket.CLOSING) {
      this.readyState = TunnelSocket.CLOSING;
      this.hub.tunnelSend({ t: 'tn-close', id: this.id });
    }
  }
  terminate() { this.close(); }

  // ---- called by the hub when the userscript relays events ----
  _onOpened() {
    if (this.readyState === TunnelSocket.OPEN) return;
    this.readyState = TunnelSocket.OPEN;
    this.emit('open');
    while (this._queued.length && this.readyState === TunnelSocket.OPEN) this.send(this._queued.shift());
  }
  _onMessage(hx) {
    if (this.readyState === TunnelSocket.OPEN) this.emit('message', Buffer.from(hx, 'hex'));
  }
  _onClosed(code, reason) {
    if (this.readyState === TunnelSocket.CLOSED) return;
    this.readyState = TunnelSocket.CLOSED;
    try { this.hub.unregisterTunnel(this.id); } catch { /* ignore */ }
    this.emit('close', code | 0, String(reason || ''));
  }
}
TunnelSocket.CONNECTING = 0;
TunnelSocket.OPEN = 1;
TunnelSocket.CLOSING = 2;
TunnelSocket.CLOSED = 3;

module.exports = { TunnelSocket };
