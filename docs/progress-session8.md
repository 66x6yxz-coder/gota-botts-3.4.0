# Session 8 — 2026-12-17: the 09:53 post-mortem, connect-only flow (v3.4.0)

## What the 09:53 run actually showed (the log, re-read)

Two separate failure modes, often confused for one:

**Wall A — pre-auth 1013 refusals are a per-IP rate limit, not bad IPs.**
Pairing the round-robin proxy assignment with dial timestamps:

| same exit IP | 2nd dial after the 1st | result |
| --- | --- | --- |
| B13 → B4 | +93ms  | 1013 refused |
| B11 → B2 | +257ms | 1013 refused |
| B3 → B12 | +112ms | 1013 refused |
| B6 → B15 | +162ms | 1013 refused |
| B17 → B8 | +200ms | 1013 refused |
| B1 → B10 | +1.10s | both in |
| B5 → B14 | +1.08s | both in |

The global 700–2200ms stagger put same-IP pairs <300ms apart half the
time. Fix: `perIpJoinGapMs` (default 3s) — dials through one exit IP are
spaced by construction, reserved at schedule time.

The rotation retries at 09:53:34–37 then hit pre-auth refusals on FRESH
webshare IPs: right after a kick wave the edge is hot — hammering burns
the whole ASN. Fix: refusal-wave pause (≥3 pre-auth refusals / 10s → all
new dials hold 30s) + escalating per-IP cooldown (60/120s doubling to a
15min cap; forgiven after any life >10s).

**Wall B — the uniform ~1.1s 1008 "Invalid session" kick.**
Every bot that passed pre-auth ALSO passed the full crypto (7c confirmed),
spawned, and was kicked at 1088–1322ms alive — same age on every proxy.
The browser, on the home IP, stayed.

Correction to the first read of that log: the run did NOT use the donor
library (no `--clone`) — each of the 18 bots had its own unique synthetic
identity (identities.json: 18/18 unique mx). So "1 identity shared by 18
bots" was NOT the cause of this run's kicks. Remaining suspects:

1. IP reputation checked async ~1s after join (datacenter ASN — the one
   thing all 13 kicked bots shared and the browser didn't; "premium"
   webshare is still datacenter class)
2. something in the session shape we haven't isolated
3. 18 joins inside ~4s as a pattern (not rate — a join-pattern flag)

## The v3.4.0 answer: connect-only, then spawn on demand

- `joinMode: "hold"` default: bots connect one by one (1–2.5s global,
  ≥3s per IP), complete the handshake, and sit as spectators — the state
  of a real client at the menu. SPAWN / slider joins them gradually
  (spawnStaggerMs 800–1600ms).
- This doubles as the decisive experiment for Wall B: kicked while
  SPECTATING → IP/session-level flag; holds in spectate and only dies on
  SPAWN → the spawn path. One run, one variable.
- Next E1 if needed: 1 bot direct on the home IP (browser open) — if it
  survives >5s where proxies didn't, it's the IP class, full stop, and the
  fix is residential IPs (or fewer bots on DC), not more code.

## Also in v3.4.0

- `proxies.txt`: any-protocol extra pool (socks5/socks4/socks4a/http/
  https/bare, with/without auth). The config.json 9 stay "ours" — filled
  first, 2 per IP; extras are overflow + rotation, never the bot count.
- `botsPerDonor: 1` — one donor identity backs exactly one `--clone` bot.
- Slider semantics fixed in prose + behavior: down = despawn to spectate
  (sockets stay), staggered; up = staggered spawn; dead-socket reconnects
  go through the per-IP dial gate.
- hold-mode bug: a spectate stream starting with 0xF0 (no 0x02 preview)
  left the bot in 'authed' forever without its 7e — now it observes and
  completes the login.
- DESPAWN/SPAWN and slider actions staggered — synchronized herd-wide
  actions are their own tell.
