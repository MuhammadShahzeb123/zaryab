# Reverse-engineering assets (for the request-based path, "Method B")

These are the Akamai Bot Manager scripts the site serves, saved for offline analysis. They are the
target if you want to build a **fully request-based** `_abck` sensor generator (no browser), which
would cut proxy bandwidth to ~60 GB/mo (see `docs/PROXY_USAGE.md`) and is the long-term efficiency
goal. The production method today uses a real browser to mint the cookie (see `docs/BRIEF.md` §5).

| file | what it is | size |
|---|---|---|
| `akamai_sensor_engine.js` | the main Bot Manager sensor engine (obfuscated) — builds and POSTs the `sensor_data` blob that validates `_abck` | ~620 KB |
| `akamai_sbsd.js` | the SBSD channel script (obfuscated) — posts JSON, sets `bm_so` | ~455 KB |
| `fp.js` | the device fingerprint script; its `getFingerprint()` output is the `deviceDetails` field in the `/login` body | ~1 KB |
| `akamai_bootstrap_inline_0.js`, `_1.js` | the inline `AKSB` bootstrap snippets from the page | ~1 KB, ~13 KB |

## What to know before diving in
- **Paths rotate.** The engine and SBSD are served at randomized paths
  (`/<randBase>/<seg>/<seg>/<seg>/<seg>`). The saved copies are one capture; re-capture the current
  ones against the live site before trusting the bytes (the obfuscation layout is stable, the exact
  file is not).
- **The scored data is encrypted.** The `sensor_data` body is
  `3;0;1;<flags>;<ver>;<32-byte b64 hash>;<counts>;<encrypted tail>`. The header is cleartext; the
  **tail is encrypted** and is where the bot score lives. Decoding it means: deobfuscate the
  hex-escaped, XOR-decoded string array in the engine, find the crypto, and reproduce it. Not done.
- **A Node/jsdom spike was tried** (see `docs/BRIEF.md` §6, item 15): the captured engine runs
  locally with a `window.matchMedia` stub; feeding synthetic interaction advances it through
  multiple sensor POSTs; replacing the first N native sensor positions with locally-generated ones
  yielded 201s and `_abck` field2 `0`. **But `/login` still returned 403** — so merely reproducing a
  *well-formed* sensor is not sufficient; the score inside the encrypted tail must actually clear the
  `/login` threshold. That threshold is the open problem (see `docs/BRIEF.md` §0 and §7).

## Interface the generator must satisfy
If/when you build the request-based generator, wire it into `core/solvers/request_based_solver.py`
(currently a stub) so it returns a `Session` with a validated cookie jar; the rest of the flow
(`core/pcid_http.py`) is already byte-exact and reused unchanged.
