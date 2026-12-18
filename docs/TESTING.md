# How to tell whether a login request succeeded — and how to test safely

This is the single most important thing to understand before you touch the login. The whole
project is gated on **one** request: `POST https://accounts.pcid.ca/login`. Everything is judged
by that response.

## The authoritative signal is the `/login` response

There are two separate questions, and they must not be confused:

1. **Did we get past Akamai's bot defense?** (the hard part)
2. **Were the credentials correct?** (only matters once you're past Akamai)

A single response answers both. The decision logic lives in `core/pcid_http.py:classify_login` and
returns one of these verdicts:

| `/login` response | verdict | meaning |
|---|---|---|
| HTTP **403** `Access Denied` (`AkamaiGHost`, "Reference #18") | `challenge_blocked` | **Akamai blocked us.** The request never reached the auth server. This is the wall we are fighting. |
| HTTP **428** (`sec-cpt`) | `sec_cpt` | Akamai interstitial challenge — also a block; retry on a fresh exit. |
| **`AUTH-3001`** / "incorrect user name or password" | `wrong_password` | **We PASSED Akamai.** The auth server received the request and rejected the credentials. |
| **200** with `redirectUri?code=` **or 302** with `?code=` | `past_akamai` (success) | Passed Akamai **and** credentials correct → an OAuth auth code was issued. |
| genuine MFA / "verification code" / `"mandatory2fa":true` | `mfa_required` | Passed Akamai; account needs a second factor. |
| "locked" / "too many" | `account_locked` | Passed Akamai; account is locked. |

**Key insight:** from the bot-defense point of view, `wrong_password` (AUTH-3001) is a **SUCCESS**.
It proves the request cleared Akamai and reached the real authentication backend. The only
difference between `wrong_password` and a full `success` is whether the password happened to be
right — which is irrelevant when you're measuring whether the bypass works.

So the clear-rate metric is simply:

```
cleared  = verdict in {wrong_password, past_akamai}   # reached the auth server
blocked  = verdict in {challenge_blocked, sec_cpt}    # Akamai 403 / 428
```

Do **not** judge success from proxy dashboards, analytics, HTTP 200 on *other* requests, or whether
`_abck` validated. `_abck` validating (field2 `-1`→`0`) and `/httponly` returning 200 are necessary
but **not sufficient** — we see both of those succeed and `/login` still 403. Only the `/login`
status is authoritative.

## Why a WRONG password is the correct way to test

Because of the table above, you can measure the bypass **without ever risking a real account**:

- Use a **fresh, unique, non-existent** dummy email each attempt, e.g.
  `probe-<random>@example.com`, with any throwaway password.
- If Akamai blocks you, you get **403** — and because the request was refused at the edge *before*
  the auth backend, **no account anywhere is touched** (no failed-login counter moves, no lockout).
- If you get past Akamai, the non-existent account yields **AUTH-3001 / wrong_password** — which is
  exactly the "we cleared the bot wall" signal — again without touching any real account.

In other words: a wrong/dummy credential turns the dangerous "did the login work" test into a safe
"did we clear Akamai" test. You never need a real password to measure the bypass. You only need a
real (correct) credential to actually *pull data*, and that is done sparingly, once per account, by
the production run — never in a test loop.

### Rules that keep testing safe (non-negotiable)
- **Never** send a wrong password to a **real** account — repeated wrong-password attempts are what
  lock an account.
- Use **fresh unique** dummy emails. Reusing one dummy email throttles that identifier (historically
  it would 403 after a few tries) and pollutes the measurement.
- Keep volume **low** and paced. Firing many `/login` POSTs from one egress space in a short window
  can throttle the whole space temporarily. A handful of probes answers "is it open today"; if they
  all 403, stop — don't escalate.
- `AUTH-3001`, MFA, and locked are **terminal** — never retried (the collector and checkpoint
  enforce this).

## The validation harness

`testing/pco_probe.py` runs one probe with fresh dummy creds and prints a verdict:

```
# from the package root, after filling config/proxies.json (see config/proxies.example.json)
python testing/pco_probe.py current      # production browser-mint + in-page fetch path
python testing/pco_probe.py behavioral   # full render, human interaction, site's own Sign In button
```

Each prints a JSON line: `{"mode", "verdict", "bucket", "login_status", ...}` where
`bucket ∈ {clear, block, other}`.

`testing/baseline_watch.py` interleaves both modes on an interval, logs `baseline_watch.jsonl`, and
exits the moment one clears (`WINDOW_OPEN`, telling you which mode) or after N rounds with none
(`EXHAUSTED`, i.e. a durable zero):

```
python testing/baseline_watch.py 1500 20 2   # every 25 min, 20 rounds (~10 h), 2 probes per mode
```

Both scripts need a **Canadian residential/mobile** exit in `config/proxies.json` and a camoufox
browser (`python -m camoufox fetch`). `current` mode is quick; `behavioral` mode does a full render
and is slower.

A tiny driver to run a small batch and tally clear-vs-block:

```python
import asyncio
from collections import Counter
from testing.pco_probe import probe   # or add testing/ to sys.path

async def main(n=3):
    res = [await probe(m) for _ in range(n) for m in ("current", "behavioral")]
    for mode in ("current", "behavioral"):
        c = Counter(r["bucket"] for r in res if r["mode"] == mode)
        print(mode, dict(c))

asyncio.run(main())
```
