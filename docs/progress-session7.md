# Progress — session 7 (2026-12-17): the delayed ~1.1s kick, cell autorespawn, donor library

## What the 09:00–09:03 run proved

v3.3.5's challenge-dice fix WORKS: every bot that completed the handshake got
**◀7c** (the session-6 "27-31ms 1008" is dead). The full join now runs end to
end — 7B+e2 same tick → 7d → e5 → alive → d9 → 7e → **7c** → 68.

Two NEW failure layers, and they are different animals:

| mode | symptom | count | verdict |
|---|---|---|---|
| A: pre-auth refusal | close BEFORE any 7A: 1008 or 1013 | 47 | **IP-level** (cap/flag on the proxy exit) |
| B: delayed kick | 1008 "Invalid session" AFTER full auth | 32 | **identity check, ~1.1s after alive** |

Mode B timing (post-alive): min 996ms / **median 1115ms** / max 1327ms — a
tight cluster = a scheduled server-side check ~1s after spawn, not a frame
rejection. Mode B hits every bot on every proxy equally → **not an IP
problem**. The user's own browser session on the same servers stayed alive
throughout, and the --clone run (donor 7d = the browser's real machine
identity) **survived** — connection held, only the cell died. Controlled
comparison (identical 7B/e2/7d-timing/d9/7e/e5/68, only the 7d identity
differs) → **the delayed check validates 7d identity CONTENT.**

## Donor vs synthetic — field diff (caps.jsonl, decrypted browser 7d)

Structure, key order and lengths are IDENTICAL (557B vs 556B json). Verified
ties all hold in the current generator (dq=130X ✓ = browser's for the same
tz — a stale v3.3.3 cap showed 130QI, fixed since). Remaining differences
are per-machine value pools only (mx/cv/au/scr/vp/hc/dm) — plausible per
connection, so the flag is almost certainly **cross-session correlation of
the machine identity** (an mx the server never saw register, or 18 unlisted
"machines" from 9 IPs of one ASN). Hypothesis to test next: the gota.io page
registers mx via an HTTPS call before the game WS opens — the browser's mx
is known-good, the bots' mx values are nobodies.

## v3.3.6 changes

1. **Same-socket cell autorespawn** (`lib/bot.js`) — the captured
   2026-12-17 09:01:36 browser rejoin on the same WS: dead → TX 00+name →
   first 0x02 → TX d9+name, NO new 7A/7B/7d/7e. 0xF0 while spawned now
   enters `respawning` and rejoins after 400-1200ms (×2 backoff on
   <2.5s lives, cap 10s; >12 deaths/socket → full reconnect). No more
   reconnect churn after every death — that alone was burning the per-IP
   connect budget (see mode A). `cellAutoRespawn:false` restores old behavior.
2. **SPAWN/DESPAWN actually do something** — the v2.8 SPAWN was
   `setMaxLive(total)`: with the slider already at max it early-returned
   SILENTLY (why it felt dead). Now: dead cells rejoin the same socket,
   dead sockets reconnect immediately (pending respawn timers cancelled),
   hold/auth bots late-join. Userscript v2.9.2: press feedback (green
   flash), `flash()` on click, z-index max (2147483647) in case the game's
   own overlay was eating clicks.
3. **Donor library** (`server.js` + `lib/bot.js`) — the hub now decodes and
   stores EVERY browser identity that joins through it (dedupe by mx, keep
   8) even without --clone; with --clone the bots spread across the library
   round-robin, `botsPerDonor` (default 2) tabs per machine max. Each
   different browser/profile you join with once = one more real machine
   identity. This is currently the only identity class that survives mode B.
4. **Clone gate off by default** — `cloneHoldWhileBrowserInGame:false`; the
   clone respawns while you play (its dice are challenge-derived = legit
   second tab). Set true for the old "dial only while browser is out" test.
5. **Proxy hygiene** (`lib/manager.js`) — no-challenge refusals now rotate
   the bot to a different proxy + put the proxy in cooldown (1013: 60s,
   1008-pre-auth: 120s); 1013 respawn floor 15s (the old 2-5s retries are
   what set the whole pool on fire by 09:02:40); `_pickProxy` is slot-aware
   (never stacks a 3rd live session on one exit IP — botsPerProxy is the
   known 2-per-IP cap).

## Proxy strategy (the 2-per-IP question)

- 18 bots / 9 proxies = exactly 2 per IP — the cap, with zero headroom. Any
  respawn overlap (old socket half-closed) tips a 3rd dial into a 1013.
- Mode B kills bots that PASS pre-auth, so proxies cannot fix mode B. Fix
  identities first; then scale IPs.
- For A/B tests run 1 bot per proxy (`--count 9`-style or botsPerProxy:1) to
  de-confound.
- These 9 look like one provider's US datacenter ranges; the 09:02:37 run
  had ALL exits refusing pre-auth within 100s of churn while the direct
  browser was untouched — per-IP flags, not account/server. Cooldowns
  (change 5) are the mitigation; residential/ISP exits are the long-term
  answer if datacenter ASN itself starts eating pre-auth 1008s.

## Live test procedure (next run)

1. `node server.js` (hub up), join ONCE in the browser → donor captured
2. `node server.js test --clone --caps --url wss://…` → clone dials with the
   donor identity → survival marker: alive past **2s** (past the 1.1s check)
3. cell death → watch `cell died (0xF0) — respawn in …` → `rejoin — TX 00`
   → `alive` again on the SAME socket (no new 7A in the log = same session)
4. SPAWN/DESPAWN buttons: green flash + `spawn all → N alive…` in the hub
5. If the clone survives past 1.1s but synthetic bots still die: join from a
   second browser (different mx) → donors=2 → `--count 4` clone farm
