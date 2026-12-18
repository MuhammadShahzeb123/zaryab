# PC Optimum (PC id / Akamai) member-data collector — developer brief

A technical handoff for an engineer picking this up. It records **what the site does, what the
code does, what was tried, and what was measured**. Re-run anything before you trust it; the
anti-bot posture changes week to week.

---

## 0. Current status (the headline)

The pipeline logs a member in and pulls their data over HTTP. Everything works **except the one
step that matters right now**: the `POST /login` request is being refused by Akamai at the edge.

- Latest measurement (2026-12-17): fresh dummy-credential `/login` attempts = **0 cleared** across
  both delivery methods (production browser-mint path and a full-render behavioral path). Every
  attempt: cookie mint OK → `_abck` validates (~3 s) → `POST /httponly` → **200** → `POST /login` →
  **403 Access Denied**.
- This is a **durable step-down**, not a transient dip. It first appeared ~2026-12-07 and has held
  since (a long-running watcher logged 20 interleaved rounds, both methods, 0 clears, and exited
  `EXHAUSTED`). The 2026-12-17 run reproduced it 10 days later.
- Earlier (≤ 2026-12-05) the same fresh-dummy test cleared ~15–57% depending on the day. The clear
  rate fell across **every** configuration over ~48 h to 0. See §2 and §6.

**What this means for whoever continues:** the problem is no longer "wire up the login" — that is
done and byte-exact. The problem is **raising the Akamai `/login` score** so the POST is accepted.
That score is computed inside an encrypted sensor payload (see §3.3) and is currently rejecting our
sessions regardless of behavior, fingerprint, or request shape. The highest-value next steps are
the controls in §7 that have **not** been run yet (a real enrolled account; a non-datacentre exit
from a different provider), not more variations of what is already measured at 0.

---

## 1. Goal / scope

Collect member data from behind **PC id** (Loblaw's single sign-on for PC Optimum) at roughly
**10,000 logins/day**. Each account is logged in **once** (no persistent sessions kept). The
intended shape is a worker service plus a small operator UI; the data path is request-based once a
session is authenticated.

**Hard constraint, above everything else: no account lockouts and no password-reset events.** The
rules in `core/safety.py` and `core/checkpoint.py` encode this (see §8). Treat it as inviolable.

Validation is done with **dummy credentials only** — never wrong-password a real account (that is
exactly what triggers a lockout). See `docs/TESTING.md`.

---

## 2. How it got here (chronology; events + measurements, no cause asserted)

- **Login stack built and validated end-to-end.** `core/pcid_http.py` is a byte-exact port of the
  genuine PC id web client's OAuth: authorize → `/httponly` → `/login` → token → member pulls. The
  full flow was confirmed working against the live site.
- **B_TRIMMED refined.** The browser's job was trimmed to *only* minting a validated Akamai cookie
  jar, then firing `/httponly`+`/login` from **inside** the live page via an in-page `fetch()`
  (instead of a cold HTTP replay). In good windows this in-browser login cleared most attempts
  (~4/5) where a cold replay cleared ~0/5.
- **`/login` block characterized with fake emails (≤ 12-05).** It behaved **per-identifier**: a fresh
  fake email cleared repeatedly inside a hot window (e.g. 4/4), while *reusing* one email throttled
  that identifier to 403. So early 403s tracked identifier reuse, not obviously the exit.
- **Clear rate collapsed (12-06 → 12-07).** Across every configuration tried, the measured clear rate
  fell 23.5% → 15% → 0 → 0 → 0 over ~48 h and has stayed at 0. Throughout, `_abck` kept validating in
  ~3 s; the 403 is at the `/login` POST after that. The experiments in §6 were run during and after
  this decline.

Measured clear-rate timeline (fresh dummy creds):

| when (2026) | path | n | cleared |
|---|---|---|---|
| 12-05 | trimmed, concurrency 10 | 200 | 23.5% |
| 12-06 | trimmed, concurrency 1 | 40 | 15% |
| 12-06 | full browser | 15 | 0 |
| 12-06 | trimmed, 1 login/min (paced) | 15 | 0 |
| 12-07 | trimmed | 17 | 0 |
| 12-07 | clean instrumented browser session | 1 | 403 |
| 12-08 | watcher, both methods interleaved | 40 | 0 (`EXHAUSTED`) |
| 12-17 | both methods, fresh dummy | 6 | 0 |

---

## 3. Observed site mechanics

### 3.1 Login flow (the genuine web client uses axios → XMLHttpRequest)
1. `GET https://www.pcoptimum.ca/` → "Sign in" → OAuth authorize at
   `https://accounts.pcid.ca/oauth2/v1/authorize` with `client_id`, `response_type=code`,
   `redirect_uri=https://pcoptimum.ca/login`, a PKCE `code_challenge` (S256), `scope`, `state`
   (base64 JSON), `nonce`.
2. authorize redirects to a Next.js SPA that routes client-side to `/login`. The `/login` HTML
   embeds `__NEXT_DATA__` JSON containing **`loginCtx`** — a **session-bound** login context (a ctx
   minted in one session is rejected in another), plus `csrf`, `state`.
3. `POST https://accounts.pcid.ca/httponly` with body `{"loginCtx":"..."}`.
4. `POST https://accounts.pcid.ca/login` — JSON body, exact field order in
   `core/pcid_http.py:login_payload`: `{email, password, loginCtx, rememberMe:false, sso:false,`
   `mandatory2fa:true, trustToken:null, deviceDetails:<fp.js output>, keepMeSignedIn:true,`
   `hashedEmail, encodedEmail}`. Responses seen: 200 JSON with `redirectUri?code=` or 302 with
   `?code=` (success); **403 `Access Denied`** (`AkamaiGHost`, "Reference #18 … errors.edgesuite.net");
   `AUTH-3001` / "incorrect user name or password" (reached the auth server); MFA / locked; 428
   (`sec-cpt` interstitial).
5. `POST https://accounts.pcid.ca/oauth2/v1/token` — `authorization_code` + PKCE
   (`code_verifier` is ours) → `{access_token, refresh_token, id_token}`.
6. Member pulls (Bearer) — see `core/pcid_http.py:member_pulls`: `members-api/v2/member?pcid=<sub>`,
   then `.../member/profile|sitrep|card`, `identities-api/.../identities`, and household points /
   dashboard. `pcid` = the id_token `sub` claim.

### 3.2 Client field algorithms (`core/pcid_http.py`)
- `pcid_hash`: djb2a iterated in **reverse** with per-step ToInt32. `hashedEmail =
  f"{pcid_hash(local)}@{domain}"`; `encodedEmail = base64(email)`.
- `deviceDetails`: the output of the site's `/js/fp.js` `getFingerprint()` — 12 keys, fixed order
  (see `re_assets/fp.js`). The in-browser path reads these live from the real browser; the HTTP
  path synthesizes them.

### 3.3 Anti-bot (observed)
- **Akamai Bot Manager v3** plus an **SBSD** channel; edge is `AkamaiGHost` on `accounts.pcid.ca`.
- Bootstrap: an inline `AKSB` script + `/akam/13/<hash>` + `/js/fp.js`.
- **Sensor engine**: a ~620 KB obfuscated script served at a **rotating** path
  (`/<randBase>/<seg>/<seg>/<seg>/<seg>`). It POSTs
  `{"sensor_data":"3;0;1;<flags>;<ver>;<32-byte b64 hash>;<counts>;<encrypted tail>"}` as
  `text/plain` to that path; after it runs, the `_abck` cookie's field2 flips `-1`→`0`. The header
  of `sensor_data` is cleartext; **the tail is encrypted** (this is where the score lives).
- **SBSD**: a ~455 KB obfuscated script, posts `application/json` → sets `bm_so`.
- Cookies seen: `_abck` (`UUID~status~…~…`), `bm_sz`, `ak_bmsc`, `bm_so`.
- Engine obfuscation: hex-escaped string array (XOR-decoded at runtime), short random function
  names, wrapped in a closure IIFE (the usual `bmak` symbol is closure-local; `window.bmak` is
  `undefined`).
- Saved copies for RE are in `re_assets/` (engine, SBSD, fp.js, the two inline bootstraps).

---

## 4. The code (module map)

Solvers register via `@register("name")`; `config/settings.json:"solver"` selects the active one
(currently `btrimmed`), `"fallback_solver"` is tried on an infrastructure failure. Each implements
`authenticate(account) -> Session`.

- `core/solver.py` — the swappable `ChallengeSolver` interface + the `Session` result (tokens,
  harvested payloads, flags, failure) + the verdict taxonomy. **Read this first.**
- `core/pcid_http.py` — the HTTP half: `authorize_url` (our PKCE), `reach_login_page`, `do_httponly`,
  `login_payload`, `do_login`, **`classify_login`** (the success/403 decision — see `docs/TESTING.md`),
  `extract_code`, `exchange_token`, `member_pulls`. `DEFAULT_JA3`/`DEFAULT_AKAMAI` clone the minting
  browser's TLS/H2 fingerprint (plain HTTP presets get 403 at `/login`; the clone is required).
- `core/solvers/btrimmed_solver.py` — **the production method** (see §5). Browser mints the validated
  jar; with `inbrowser_login=true` it fires `/httponly`+`/login` via in-page `fetch()`, then
  `curl_cffi` runs only the (un-gated) token exchange + member pulls.
- `core/solvers/camoufox_solver.py` — full in-browser login fallback (types creds, clicks Sign In,
  harvests member JSON in-session).
- `core/solvers/request_based_solver.py` — **stub** for the fully request-based path (Path B); returns
  `challenge_blocked` until a request-based sensor generator exists.
- `core/solvers/thirdparty_solver.py` — adapter slot for a paid external Akamai solver; **not wired**
  (endpoint/key read from config, both null).
- `core/collector.py` — rate limit → circuit breaker → solver with a fresh identity per account;
  bounded worker pool draining a queue (10k accounts never spawn 10k tasks); retries only
  infrastructure failures, never credential verdicts.
- `core/safety.py` — `RateLimiter`, `CircuitBreaker`, `new_identity_session()` (fresh exit per
  account), `should_retry` (credential verdicts are final).
- `core/models.py` — `Account`, `MemberRecord`, and `assemble_record` (matches the client's fields by
  name across whatever JSON payloads the session produced). See `docs/OUTPUT_FORMAT.md`.
- `core/checkpoint.py` — crash-safe progress + resume; a terminal verdict (ok / wrong-password / mfa /
  locked) is never retried. Account safety by construction.
- `core/output.py` — writes the MAIN + DETAILS JSONL and the run summary; optional webhook push.
- `core/member_api.py` — token-only member fetch (for a request-based solver that returns a token but
  no payloads).
- `run.py` — entry point / CLI (`--accounts --solver --concurrency --max-attempts --limit --label
  --no-resume --dry-run --no-headless`).
- `testing/pco_probe.py`, `testing/baseline_watch.py` — the validation harness (§6, `docs/TESTING.md`).

---

## 5. The two delivery methods

### Method A — B_TRIMMED browser-mint + HTTP finish (`btrimmed`, production; worked, now blocked)
This is the "latest working program that stopped working." The browser does the *minimum*: navigate
the authorize URL, run **only** the Akamai sensor scripts (the React SPA, images, CSS, fonts and all
cross-origin traffic are aborted), feed synthetic pointer movement, and poll `_abck` until field2
leaves `-1`. Then `/httponly`+`/login` fire from inside the live page via `fetch()` (so the request
carries the page's own native session signal and its own session-bound `loginCtx`), and `curl_cffi`
— cloning the browser's exact TLS/H2 fingerprint and egressing the **same** exit — runs only the
token exchange + member pulls. ~0.8 MB per mint (the floor; caching the Akamai scripts breaks
validation — do not re-add it). This cleared ~4/5 in good windows and is what the measurements in §2
track. It is currently 403 at `/login` like everything else.

### Method B — fully request-based (`request_based`, future target, not built)
No browser at all: generate the `sensor_data` payload in code, drive the whole flow over HTTP.
~100–300 KB/account. Blocked on the hard RE piece — a request-based Akamai `_abck` sensor generator
(decode the encrypted tail of the engine in `re_assets/akamai_sensor_engine.js`). See `re_assets/`.

---

## 6. Experiments run and what was observed (no conclusions drawn for you)

1. **Host/OS:** the trimmed path on Windows and on a Linux box both measured low the same day.
2. **Mint type:** full-browser path, n=15 → 0, the same day the trimmed path was also 0.
3. **Concurrency:** trimmed at 1 vs 10 concurrent (15% vs 23.5% on 12-06).
4. **Pacing:** trimmed at 1 login/min, fresh email + exit each, breaker off, n=15 → 0. (So burst rate
   is not the whole story.)
5. **Exit / device / email:** confirmed a fresh exit per attempt, a fresh browser fingerprint per
   launch, and unique dummy emails — still 0.
6. **Telemetry header:** no `Akamai-BM-Telemetry` header is present on `/login`, `/httponly`, or the
   sensor POSTs — not on our requests and not in a capture of the genuine client. (So its absence is
   not the cause.)
7. **Timezone:** with a CA exit, `Intl` timezone resolved to the exit's zone (e.g. America/Toronto),
   locale en-CA, offsets matching.
8–10. **WebGL:** static masked vs unmasked renderer analyzed; the sensor was observed (main-world
   hook on `getParameter`) reading only the **unmasked** vendor/renderer (enums 37445/37446). An A/B
   pinning a host-matching GPU vs a random one: 0 vs 0 (but the baseline was 0 in that window, so the
   A/B is inconclusive — see the caution below).
11. **Static fingerprint snapshot** on a live `/login` (main world): `navigator.webdriver=false`,
    `window.chrome=undefined`, Firefox-shaped `plugins`/`mimeTypes`, `oscpu` Windows, en-CA
    languages, 1920×1080 — i.e. a coherent Firefox-on-Windows identity with no obvious automation
    tell.
12. **`/httponly` vs `/login` split:** in a clean instrumented session the sensor POST returned 201
    and `/httponly` returned 200, while `/login` (dummy creds) returned 403. **The `/login` endpoint
    is scored on a stricter threshold than `/httponly`.**
13. **Behavioral path:** a full-render probe that types into the real form, clicks the site's own
    Sign In button (its axios fires `/login`), with curved mouse movement, variable-cadence typing,
    scroll, and pre-submit dwell → still 403. (So behavioral richness is not the missing piece.)
14. **Sensor payload form:** current `sensor_data` is the encrypted blob
    (`3;0;1;…;<hash>;<counts>;<enc>`); the `<counts>` segment changes with mouse activity, the tail
    is encrypted.
15. **Sensor replay in Node/jsdom (Path B spike):** the captured engine was run locally; a
    `window.matchMedia` stub let it advance through multiple sensor POSTs; fresh device/session
    values were generated and bound to the live build key; replacing the first N native sensor
    positions produced 201s and `_abck` 0 — but `/login` still returned 403. Several request-shape
    variants (cookie ordering, SBSD tracing, referer, a `pur` URL rebind) each preserved every other
    byte and still 403'd.

> **Measurement caution:** when the baseline (current path) measures 0, an A/B cannot tell you
> whether a change helps — both arms read 0. Only compare a change against a **non-zero** baseline.
> `testing/baseline_watch.py` exists to detect a non-zero window.

---

## 7. Open directions (for you to pick from — not ranked, not endorsed)

Controls **not yet run** (highest value — they separate "it's us" from "the site tightened globally"):
- **A real, enrolled member account through the behavioral path.** A fake-account 403 is partly an
  artifact; a real account is the authoritative health signal. Note: a 403 at `/login` is refused at
  the edge *before* backend auth, so a correct-password login that 403s does **not** touch the
  account's failed-login counter — i.e. this control carries no lockout risk. (Blocked only by
  enrolment, which needs a Canadian mobile for the SMS OTP.)
- **A clean, non-datacentre CA exit from a different provider.** The whole measurement used one
  residential pool; pool reputation vs the sensor score was never separated. Compare the same code on
  a different exit.

Other untried ideas:
- A coherent `os="linux"` browser identity on a Linux host (instead of Windows-on-software-GL).
- Launch without auto-granting geolocation / without pinning `hardwareConcurrency`.
- A real (non-anti-detect) browser through the same CA exit, as a control.
- Decode the encrypted `sensor_data` tail (string-array deobfuscation of the engine, then the crypto)
  — the enabling work for Method B.

---

## 8. Operational constraints (must follow)

- **Never submit a wrong password to a real account, and never lock one.** Validate only with dummy
  creds. For a non-existent account, an `AUTH-3001` / wrong-password response means the request
  reached the auth server (passed Akamai) without touching any real account — that is the signal you
  want. See `docs/TESTING.md`.
- `AUTH-3001` (wrong password), MFA, and locked are **terminal** — never retried. Only infrastructure
  failures (403 / network) are retried, and only on a fresh identity, never by resubmitting the same
  credentials in a loop.
- One login attempt per account per run; a fresh exit per account; a circuit breaker pauses after a
  run of consecutive blocks (hammering a flagged space makes it worse).
- Do not keep real passwords, proxy credentials, API keys, or member data in anything that leaves the
  machine. `config/proxies.json`, real `accounts/*.jsonl`, and any `output/`/`deliverables/` member
  data are private.
- Verify outcomes from the authoritative signal (the `/login` status), not from proxy/analytics
  fields.

## 9. Glossary
- **#18 / Access Denied** — the Akamai edge 403 (`errors.edgesuite.net/18…`) seen at `/login`.
- **`_abck` field2** — index 1 of the `~`-split `_abck` cookie; `-1` = not yet validated, a number =
  touched/validated by a sensor POST. Necessary but **not sufficient** for `/login`.
- **B_TRIMMED** — the trimmed browser-mint + HTTP-finish path (production, Method A).
- **loginCtx** — session-bound login context scraped from `__NEXT_DATA__`.
- **clear / block** — a `/login` that reached the auth server (wrong-password / success) vs one that
  returned 403.
