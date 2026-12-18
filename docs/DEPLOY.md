# Deployment & operations

This is the runbook for the Zaryab collector as a deployed worker service + operator UI.
The design (BRIEF §1): one `server.py` process supervises `run.py` worker subprocesses, so every
account-safety rule the CLI enforces (fresh exit per account, rate limit, circuit breaker,
terminal-verdict resume) applies to service-driven runs without any code path differences.

## What is deployed

| Component | What it is | State it owns |
|---|---|---|
| `zaryab-operator` (systemd user unit) | `server.py` on `127.0.0.1:8300`: dashboard + REST API + run supervisor | `data/runs.json`, `data/controls/*.ctl`, `data/runs/*.log`, `data/probes.jsonl`, `data/watch.log` |
| `run.py` subprocesses | one per collection run, spawned by the service with a control file | `output/<label>.progress.jsonl`, `output/<label>_MAIN_*.jsonl`, `output/<label>_DETAILS_*.jsonl`, `output/<label>.status.json` |
| `pco_probe.py` (in-process) | dummy-cred validation probes (fresh `probe-<rand>@example.com` each time) | appended to `data/probes.jsonl` |
| `baseline_watch.py` (subprocess, on demand) | interleaved current/behavioral watch over hours | stdout → `data/watch.log` (server capture); structured records → `testing/baseline_watch.jsonl` (the script's own log) |

No database, no extra services. Restarting the operator service re-derives run states from the
process table + `data/runs.json` (anything that was `running` becomes `interrupted`).

## Install (this machine)

```
cd /home/shahzeb/Desktop/Code/Zaryab
bash deploy/install.sh            # copies unit to ~/.config/systemd/user, enables, starts
systemctl --user status zaryab-operator
journalctl --user -u zaryab-operator -n 50
```

The unit runs with the project `.venv`, `WorkingDirectory=Zaryab`, and hardening limited to
`NoNewPrivileges` + `PrivateTmp` + `ProtectSystem=full` (the browser writes under `$HOME`, so
`ProtectHome` is intentionally not set).

Log rotation: `sudo cp deploy/zaryab.logrotate /etc/logrotate.d/zaryab` (run logs cap at 14 × 50 MB).

## First-run checklist before a real 10k run

1. **Browser installed:** `GET /api/health` → `browser_fetched: true` (the build lives in
   `~/.cache/camoucat/browsers/`). If not: `python -m camoufox fetch` (~1.3 GB).
2. **Proxy in place:** `config/proxies.json` with a Canadian residential exit (see
   `docs/PROXY_USAGE.md` for the ~270–300 GB/month budget at 10k/day). `GET /api/config` masks
   the password. The proxy is the single most important stealth control — do not run a real
   volume against the site from a datacenter IP.
3. **Dummy-cred probe passes:** start a `current` probe from the UI (or
   `python testing/pco_probe.py current`). You need a verdict of `past_akamai` (a 200/302 with an
   OAuth `code=`, or an AUTH-3001 wrong-password — both prove `/login` was reached). A 403 means
   `challenge_blocked` — do NOT start volume; flip the A/B levers below instead.
4. **Simulate end-to-end:** start a run with solver `mock`, verdict `success`, a few accounts.
   Check records show full 16-digit APP cards, points, dollars; check MAIN/DETAILS files land.
5. **Small real run:** 10–20 real accounts, concurrency 1–2, watch the operator UI live. Verify:
   clear rate, no lockouts/MFA on accounts that should be clean, output files match the probe
   verdicts.
6. **Then scale:** concurrency 3–5 (each worker is a full Firefox profile; 10k/day ≈ 40k logins
   headroom at concurrency 4 with ~6–10 s/account → comfortably under the rate limit in
   `settings.json`).

## A/B levers (the /login 403 wall, BRIEF §7)

Set in `config/settings.json` (read per run, no service restart needed), or per single launch
via env (precedence: env > per-solver section > top-level setting — set on the server process
or on the probe command line):

| Control | Key | env override | Default | Try |
|---|---|---|---|---|
| Browser OS identity | `browser_os` | `PCO_BROWSER_OS` | `windows` | `linux` (coherent identity on a linux host) |
| GeoIP consistency | `geoip` | `PCO_GEOIP` | `true` | `false` |
| Proxy egress | `config/proxies.json` `ca` | `PCO_PROXY_URL` | CA residential | `"none"` = direct baseline (diagnostic only, not for volume) |

Method: change ONE lever at a time, run 5–10 dummy probes per setting, compare `/login` status.
Record everything in `data/probes.jsonl`. The verdict rule (TESTING.md): only the `/login`
response is authoritative — 403 = blocked (retry fresh), AUTH-3001 / code= = the wall is down.
`no_form` (form never renders) and `mint_fail_f2` (F2 sensor never validates) both mean the
wall is up *before* `/login`.

Evidence so far (2026-12-18, this datacenter IP, direct egress — full log in `data/probes.jsonl`):

| os | geoip | mode | verdict |
|---|---|---|---|
| windows | true | current | `mint_fail_f2` |
| windows | true | behavioral | `no_form` |
| linux | true | behavioral | `no_form` |
| windows | false | behavioral | `no_form` |

All free identity levers exhausted — OS identity and geoip make no difference from this IP.
Conclusion: **egress-IP reputation is the deciding factor**. Before volume, put the CA
residential proxy in `config/proxies.json` (replace `"ca": "none"`) and re-probe.

## Operating the runs

- **Start:** UI → New run (label, accounts file, solver, concurrency, limit) or
  `POST /api/runs`. `dry_run` validates config + accounts without logging anyone in.
- **Pause / resume / stop:** one-word control file `data/controls/<label>.ctl`
  (`run` | `pause` | `stop`). Pause holds in-flight accounts until they settle; stop lets
  in-flight accounts finish, then the run exits. Both are safe for accounts because the retry
  budget is per-run and resume never re-submits terminal verdicts.
- **Crash / service restart:** re-start the same label with `resume` (default) — the durable
  `output/<label>.progress.jsonl` is the source of truth. Terminal outcomes (ok / wrong_password /
  mfa / locked) are skipped; infra outcomes (challenge_blocked / network) are re-attempted with a
  fresh exit.
- **Circuit breaker:** after `breaker_threshold` consecutive blocks the pool pauses for
  `breaker_cooloff_s` (default 30 min) — that pause is deliberate (the site's rate state needs
  time to settle). The UI shows `paused` state while it holds.

## Failure modes

| Symptom | Meaning | Action |
|---|---|---|
| All accounts `challenge_blocked` (403) | Akamai wall up | Stop the run, probe the A/B levers, resume later |
| Breaker trips repeatedly | sustained 403s | Do not resume until a probe clears |
| `wrong_password` on known-good credentials | rare site anomaly or a stale account file | Never retried automatically; investigate that one account manually before re-adding |
| `mfa_required` / `account_locked` | account state, not our problem | Terminal by design; flag to the account owner |
| Run `interrupted` after service restart | process died mid-run | Re-start the label (resume) |
| Browser crash / `network_error` clusters | local resource issue (RAM: each Firefox ≈ 1 GB) | Lower concurrency; restart the service |

## Security posture

- Service binds `127.0.0.1:8300` only (it can read account files — never expose it directly).
  Remote access: an SSH tunnel or an auth proxy in front.
- Private files (do not commit/transmit): `config/proxies.json`, `accounts/*.jsonl` (except the
  sample), `output/`, `data/`.
- Probes use fresh dummy emails (`probe-<random>@example.com`) and never touch real accounts.
