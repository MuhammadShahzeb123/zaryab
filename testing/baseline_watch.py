"""Baseline watch: periodically probe PCO /login via BOTH paths (current vs behavioral),
dummy creds, fresh CA exit each time. Logs the clear rate over time and EXITS the moment
/login clears (window open) so it can be validated, or after MAX_ROUNDS (durable zero).

Answers two things at once:
  1. Is today's 0% transient (a window) or a durable step-down?  -> WINDOW_OPEN vs EXHAUSTED
  2. Does the behavioral path clear where current doesn't?        -> per-mode tallies in the log
"""
import asyncio, json, os, sys, time, collections
SCRATCH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRATCH)
from pco_probe import probe

LOG = os.path.join(SCRATCH, "baseline_watch.jsonl")

def _arg(i, default):
    """Positional-arg parsing that survives being IMPORTED (pytest sets sys.argv to file
    paths, which would break a bare int(sys.argv[1]))."""
    if len(sys.argv) > i:
        try:
            return int(sys.argv[i])
        except ValueError:
            return default
    return default

INTERVAL_S = _arg(1, 1500)   # 25 min between rounds
MAX_ROUNDS = _arg(2, 20)     # ~10h span
PER_MODE   = _arg(3, 2)      # probes per mode per round

def logrec(d):
    d["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG, "a", encoding="utf-8") as f: f.write(json.dumps(d) + "\n")

async def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    logrec({"event": "watch_start", "interval_s": INTERVAL_S, "max_rounds": MAX_ROUNDS, "per_mode": PER_MODE})
    print(f"baseline_watch start: interval={INTERVAL_S}s rounds={MAX_ROUNDS} per_mode={PER_MODE}", flush=True)
    totals = collections.Counter()
    for rnd in range(1, MAX_ROUNDS + 1):
        round_cnt = {"current": collections.Counter(), "behavioral": collections.Counter()}
        cleared_mode = None
        for mode in ("current", "behavioral"):
            for _ in range(PER_MODE):
                r = await probe(mode)
                bucket = r.get("bucket")
                round_cnt[mode][bucket] += 1
                totals[f"{mode}:{bucket}"] += 1
                logrec({"event": "probe", "round": rnd, "mode": mode, "verdict": r.get("verdict"),
                        "bucket": bucket, "login_status": r.get("login_status")})
                if bucket == "clear":
                    cleared_mode = mode
        summary = (f"[round {rnd}/{MAX_ROUNDS} {time.strftime('%H:%M:%S')}] "
                   f"current={dict(round_cnt['current'])} behavioral={dict(round_cnt['behavioral'])}")
        print(summary, flush=True)
        logrec({"event": "round_summary", "round": rnd,
                "current": dict(round_cnt["current"]), "behavioral": dict(round_cnt["behavioral"])})
        if cleared_mode:
            print(f"=== WINDOW_OPEN at round {rnd} via mode={cleared_mode} === totals={dict(totals)}", flush=True)
            logrec({"event": "WINDOW_OPEN", "round": rnd, "mode": cleared_mode, "totals": dict(totals)})
            return
        if rnd < MAX_ROUNDS:
            await asyncio.sleep(INTERVAL_S)
    print(f"=== EXHAUSTED {MAX_ROUNDS} rounds, no clear (durable zero) === totals={dict(totals)}", flush=True)
    logrec({"event": "EXHAUSTED", "rounds": MAX_ROUNDS, "totals": dict(totals)})

if __name__ == "__main__":
    # module-level asyncio.run would start the whole watch on mere IMPORT (tests,
    # the operator service's `from pco_probe import ...` chains) - guard it.
    asyncio.run(main())
