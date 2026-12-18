# PC Optimum (PC id) member-data collector — handoff package

A request-based pipeline that logs an authorized PC Optimum member in (through Akamai Bot Manager +
PC id OAuth) and pulls their member data (card number, points, dollar value, profile, household).
Built to run ~10,000 logins/day, one login per account, with account safety as the top priority.

## ⚠️ Read this first
The login flow is complete and byte-exact, but it is **currently blocked at `POST /login`**: Akamai
returns 403 on that request across every method tried, as of 2026-12-17. The cookie mint and
`/httponly` succeed; only `/login` is refused, on a stricter score threshold. This is the problem to
solve. The full story, what was tried, and the untried controls are in **`docs/BRIEF.md`** — start
there.

## Where to start reading
1. **`docs/BRIEF.md`** — the master brief: status, site mechanics, the code map, both delivery
   methods, every experiment and what it measured, and the open directions. (Start here.)
2. **`docs/TESTING.md`** — how to tell success from a 403, and why a **wrong/dummy password is the
   correct, safe way to test** the bypass without risking any account.
3. **`docs/OUTPUT_FORMAT.md`** — exactly what data is collected and the files a run writes.
4. **`docs/PROXY_USAGE.md`** — residential-proxy bandwidth in GB (max ~900 GB/mo; current method
   ~270–300 GB/mo).
5. **`re_assets/README.md`** — the Akamai scripts and the request-based (Method B) RE frontier.

Then read the code in this order: `core/solver.py` → `core/pcid_http.py` →
`core/solvers/btrimmed_solver.py` → `core/collector.py` → `core/safety.py` → `core/models.py`.

## Layout
```
run.py                      entry point / CLI
server.py                   operator service: worker runner + REST API + UI (BRIEF §1)
web/                        operator dashboard (vanilla JS, served by server.py)
core/                       the engine
  solver.py                 swappable solver interface + Session + verdicts
  pcid_http.py              byte-exact PC id OAuth (authorize→httponly→login→token→member) + classify_login
  collector.py              rate limit → circuit breaker → solver, bounded worker pool
  safety.py                 rate limiter, circuit breaker, fresh-exit-per-account, retry policy, browser identity knobs
  models.py                 Account, MemberRecord, assemble_record (the output fields)
  checkpoint.py             crash-safe progress + resume (terminal verdicts never retried)
  output.py                 MAIN/DETAILS JSONL + summary + optional webhook push
  member_api.py             token-only member fetch (for a request-based solver)
  solvers/
    btrimmed_solver.py      PRODUCTION method: browser-mint jar + in-page /login + HTTP finish
    camoufox_solver.py      full in-browser login (fallback)
    mock_solver.py          deterministic mock (tests, pipeline validation, UI simulate mode)
    request_based_solver.py stub for the fully request-based path (Method B)
    thirdparty_solver.py    adapter slot for a paid external solver (not wired)
config/
  settings.json             runtime config (active solver = btrimmed; browser_os / geoip / mock / server keys)
  proxies.example.json      copy to proxies.json and fill in a Canadian residential proxy
accounts/
  accounts.sample.jsonl     account file format ({"email","password"} per line)
testing/
  pco_probe.py              single dummy-cred probe: `current` vs `behavioral`
  baseline_watch.py         interleaves both, logs clear rate, exits on first clear / EXHAUSTED
tests/                      pytest suite (unit + subprocess e2e + operator-service API)
deploy/                     systemd unit, logrotate, install script
re_assets/                  saved Akamai scripts + notes (request-based RE target)
docs/                       BRIEF, TESTING, OUTPUT_FORMAT, PROXY_USAGE
requirements.txt
```

## Setup
```
python -m venv .venv && . .venv/bin/activate        # (already done on this machine: .venv)
python -m pip install -r requirements.txt
python -m camoufox fetch                            # one-time: ~1.3 GB browser build
cp config/proxies.example.json config/proxies.json  # then fill in a CA residential proxy
```

## Run (CLI)
```
# validate the bypass safely with dummy creds (see docs/TESTING.md):
python testing/pco_probe.py current
python testing/pco_probe.py behavioral

# a real collection run (needs accounts/<file>.jsonl with real authorized credentials):
python run.py --accounts accounts/accounts.jsonl --solver btrimmed --label daily
python run.py --dry-run                             # parse config + accounts only, no logins
python run.py --solver mock --mock-verdict success  # pipeline validation without the site
```
Re-running with the same `--label` **resumes** and never re-logs an account that already got a
terminal verdict — critical for account safety.

## Operator service (worker + UI)
```
python server.py            # http://127.0.0.1:8300 (local-only by design)
```
The dashboard starts collection runs (which are just `run.py` subprocesses with a control file —
every CLI safety rule applies unchanged), shows live progress from the durable
`output/<label>.status.json` / progress files, and offers pause / resume / stop, per-run records,
logs, file downloads, dummy-cred probes and the baseline watcher.

A/B levers for the `/login` 403 wall (BRIEF §7) are config keys in `config/settings.json`:
`browser_os` (`windows` default / `linux`), `geoip` (default `true`), and
`PCO_PROXY_URL=none` (or `"ca": "none"` in proxies.json) for a direct no-proxy baseline.

## Tests
```
python -m pytest tests/ -q        # unit + subprocess e2e + operator-service API (~2-3 min)
```
The suite is hermetic: state dirs are redirected to a session tmp dir via
`ZARYAB_OUT_DIR` / `ZARYAB_DATA_DIR`, and every browser-less test uses the mock solver.

## Deploy
```
bash deploy/install.sh            # systemd user service: zaryab-operator on 127.0.0.1:8300
journalctl --user -u zaryab-operator -f
sudo cp deploy/zaryab.logrotate /etc/logrotate.d/zaryab
```
See **`docs/DEPLOY.md`** for the full deployment and operations runbook.

## Account-safety rules (must follow)
- Never send a wrong password to a real account; validate only with fresh dummy emails.
- `wrong_password` (AUTH-3001), MFA, and locked are terminal — never retried.
- One login per account; a fresh exit per account; the circuit breaker pauses after consecutive
  blocks.
- Never commit or transmit real passwords, proxy credentials, or collected member data.
