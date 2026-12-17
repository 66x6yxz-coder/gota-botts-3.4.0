# Progress — session 6 (2026-12-17): the 1008 "Invalid session" is cracked

## The finding

The "session dice" are not client-random values. **The server issues them
inside the 7A challenge and recomputes every one.** The wasm probe saw the
7E builder's inputs, guessed "random u32 / uptime", and that misreading is
what every bot version since v3.0 died on: 27-31ms after the 7e, 1008
"Invalid session", deterministically, on every dial.

Derivations (all verified **byte-exact** on 4 independent live browser joins
— the full 7e string plus the 7d's b2/checksumRef/salt — see
`tools/verify-dice.js`):

| die        | derivation                  |
|------------|-----------------------------|
| `t`        | **answerInt** (the 7B answer integer!) |
| `pRaw`     | `roomPad ^ nonce`           |
| `qRaw`     | `t0 ^ t1`                   |
| `rRaw`     | `randmagic ^ t3`            |
| `B`        | `t4`                        |
| `checksumRef` | `base36(t4 & 0xff)`      |
| `salt`     | `t3 | 0` (already known)     |
| `s`        | `base36(fnv1a32(mx))` (already known) |

Notes:
- `t = answerInt` means the client had the session token in hand all along —
  it is the very same value it echoes as the 7B answer.
- The old `rRaw ≈ performance.now() µs` reading was a range coincidence:
  `randmagic ^ 0xBCCD0CA2` lands around ~1.0e9 and merely looks like uptime.
- Dice rotate per connection because each 7A rotates — NOT because of a
  page-session TTL. Same page session, different joins → different h
  (live-observed: 6UQ6CK → NL1V1I on one page session). The "page-session
  dice, reused across reconnects" model was wrong.

## Why every version was kicked

- **v3.3.3 verbatim clone** replayed dice issued to the browser's challenge —
  another connection's tokens.
- **v3.3.4 donor + fresh dice** rolled tokens no challenge ever issued.
- Both fail the server's recomputation of h/p/q/r/b2/checksumRef with equal
  certainty. The identity donor design was fine — the dice were the whole
  problem.

## The fix (v3.3.5)

`lib/fp.js`: `freshDice(frame7a)` now derives all dice from the current 7A
(`solve7B` + `parse7A`). Donor mode = browser's entire 7d blob verbatim
(mx/fp/ti/dq/salt…) with only b2/checksumRef re-derived from the bot's own
challenge, and the 7e built from the same dice + the browser's s. The bot is
now cryptographically indistinguishable from a genuine second tab: every
field is either the browser's machine identity or forced by its own
challenge.

The old TTL cache (`getSessionDice`) is a pass-through — challenge dice are
never cacheable.

## Verification

- `node tools/verify-dice.js` — the 4 live vectors (full browser 7e from the
  7A alone). CLI: `node tools/verify-dice.js <7aHex> <mx>` prints the dice
  and the exact 7e the bot must send for that challenge.
- `node tools/check-7e.js` — all checks incl. "donor path reproduces the
  browser's actual 7e byte-exact" on the 4 live joins.
- `node lib/crypto.js selftest` — 29/29.

## Live test procedure

1. `node server.js test --tunnel --clone --caps`
2. join once in the browser → wait for "clone armed"
3. leave via the MENU button (ESC only pauses)
4. the bot dials; **survival marker = ◀7c ~100ms after the 7e**, then ▶68,
   then the leaderboard (0x31). If the 27-31ms 1008 is gone, it's through.
