"""Entry point: collect PC Optimum member data for a list of authorized accounts.

    python run.py                                  # all accounts in accounts/accounts.jsonl
    python run.py --accounts path.jsonl --limit 50
    python run.py --solver camoufox --no-headless  # watch it run
    python run.py --dry-run                        # parse + config check, no logins

accounts.jsonl is one JSON object per line: {"email": "...", "password": "..."} (any extra
keys ride along in .extra). Output is a timestamped JSONL under output/ plus a run summary.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from core import output  # noqa: E402
from core.checkpoint import Checkpoint  # noqa: E402
from core.collector import Collector, FileControl  # noqa: E402
from core.models import Account  # noqa: E402
from core.solver import available  # noqa: E402


class Progress:
    """Live, crash-proof visibility for a long run: a compact stdout line every N accounts and
    a rolling output/<label>.status.json an operator (or the monitor box) can poll."""

    def __init__(self, label: str, total: int, already_done: int, every: int = 20):
        self.label = label
        self.total = total
        self.done = 0
        self.ok = 0
        self.already_done = already_done
        self.every = max(1, every)
        self.reasons: dict[str, int] = {}
        self.start = time.monotonic()
        self.status_path = output.OUT_DIR / f"{label}.status.json"

    def update(self, rec) -> None:
        self.done += 1
        d = rec if isinstance(rec, dict) else json.loads(rec.to_json())
        if d.get("ok"):
            self.ok += 1
        else:
            r = d.get("failure") or "unknown"
            self.reasons[r] = self.reasons.get(r, 0) + 1
        if self.done % self.every == 0 or self.done == self.total:
            self._emit()

    def _emit(self) -> None:
        elapsed = max(1e-6, time.monotonic() - self.start)
        rate = self.done / elapsed * 60.0
        remaining = max(0, self.total - self.done)
        eta_s = int(remaining / (self.done / elapsed)) if self.done else 0
        print(f"  [{self.done}/{self.total}] ok={self.ok} "
              f"fail={self.done - self.ok} {self.reasons} "
              f"| {rate:.1f}/min ETA {eta_s // 60}m{eta_s % 60:02d}s", flush=True)
        try:
            output.OUT_DIR.mkdir(exist_ok=True)
            self.status_path.write_text(json.dumps({
                "label": self.label,
                "total_this_run": self.total,
                "resumed_already_done": self.already_done,
                "done": self.done, "ok": self.ok, "failed": self.done - self.ok,
                "failure_reasons": self.reasons,
                "rate_per_min": round(rate, 1), "eta_seconds": eta_s,
                "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            }, indent=1), encoding="utf-8")
        except Exception:
            pass


def load_settings(cli: argparse.Namespace) -> dict:
    settings = json.loads((HERE / "config" / "settings.json").read_text(encoding="utf-8"))
    prox_path = HERE / "config" / "proxies.json"
    if prox_path.exists():
        settings["proxies"] = json.loads(prox_path.read_text(encoding="utf-8"))
    else:
        # No proxy configured: browser solvers need one, but the mock solver (pipeline
        # validation / tests) and dry-runs do not - fail loudly only if actually used.
        settings["proxies"] = {"ca": None, "_note": "config/proxies.json missing"}
    if cli.solver:
        settings["solver"] = cli.solver
    if cli.no_headless:
        settings["headless"] = False
    if cli.concurrency:
        settings["max_concurrent"] = cli.concurrency
    if cli.max_attempts:
        settings["max_attempts_per_account"] = cli.max_attempts
    if cli.no_resume:
        settings["resume"] = False
    if cli.mock_verdict:
        settings.setdefault("mock", {})["verdict"] = cli.mock_verdict
    return settings


def load_accounts(path: Path, limit: int | None) -> list[Account]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        d = json.loads(line)
        email = d.get("email") or (d.get("details") or {}).get("email")
        pwd = d.get("password")
        if email and pwd:
            extra = {k: v for k, v in d.items() if k not in ("email", "password", "details")}
            out.append(Account(email=email, password=pwd, extra=extra))
    return out[:limit] if limit else out


async def main_async(cli) -> int:
    settings = load_settings(cli)
    acc_path = Path(cli.accounts) if cli.accounts else HERE / "accounts" / "accounts.jsonl"
    accounts = load_accounts(acc_path, cli.limit)
    label = cli.label or acc_path.stem
    resume = settings.get("resume", True)

    # Open the checkpoint BEFORE any solver work: it remembers which accounts already got a
    # terminal verdict (collected, wrong-password, mfa, locked) in any prior run with this
    # label and skips them. CRITICAL for account safety - a wrong-password verdict is final
    # and must never be re-submitted.
    ckpt = Checkpoint(label, resume=resume)
    skip = set(ckpt._done_emails) if resume else set()
    todo = [a for a in accounts if a.email not in skip]

    print(f"accounts: {len(accounts)}  solver: {settings['solver']}"
          f"  fallback: {settings.get('fallback_solver')}  (available: {available()})")
    print(f"concurrency: {settings.get('max_concurrent')}  rate/min: {settings.get('rate_per_min')}"
          f"  headless: {settings.get('headless')}  "
          f"attempt_timeout: {settings.get('account_attempt_timeout_s', 180)}s")
    if resume and skip:
        print(f"resume: {len(skip)} already terminal in {ckpt.path.name} - skipping; "
              f"{len(todo)} to process")
    if cli.dry_run:
        print("dry run - config and accounts parsed OK, no logins performed.")
        ckpt.close()
        return 0
    if not todo:
        # Everything is already done (fully resumed). Emit the final output from the progress
        # file so a re-run always produces a current MAIN/DETAILS pair.
        ckpt.close()
        records = ckpt.final_records()
        if records:
            main_path, det_path = output.write_outputs(records, label=label)
            output.print_summary(records, main_path)
            print(f"  DETAILS: {det_path}  (from {ckpt.path.name})")
        else:
            print("no accounts to process.")
        return 0

    progress = Progress(label, total=len(todo), already_done=len(skip),
                        every=int(settings.get("progress_every", 20)))

    def on_record(rec):
        ckpt.record(rec)        # durable append first (crash-proof)
        progress.update(rec)    # then live stdout + status.json

    collector = Collector(settings)
    control = FileControl(cli.control_file) if getattr(cli, "control_file", None) else None
    try:
        await collector.run(todo, on_record=on_record, skip=skip, control=control)
    finally:
        await collector.close()
        ckpt.close()

    # Final output = authoritative read of the durable progress file (includes any accounts
    # completed by earlier segments of this label). A resumed run therefore always emits a
    # complete, latest-record-per-email set.
    records = ckpt.final_records()
    main_path, det_path = output.write_outputs(records, label=label)
    if settings.get("push_url"):
        pushed = await output.push(records, settings["push_url"])
        print(f"pushed {pushed}/{len(records)} records to {settings['push_url']}")
    output.print_summary(records, main_path)
    print(f"  DETAILS: {det_path}")
    print(f"  PROGRESS (crash-safe source): {ckpt.path}")
    return 0


def main():
    p = argparse.ArgumentParser(description="PC Optimum member-data collector")
    p.add_argument("--accounts", help="path to accounts jsonl (default accounts/accounts.jsonl)")
    p.add_argument("--solver", help="override the primary solver")
    p.add_argument("--limit", type=int, help="process only the first N accounts")
    p.add_argument("--concurrency", type=int, help="override max_concurrent")
    p.add_argument("--max-attempts", type=int, dest="max_attempts",
                   help="override max_attempts_per_account")
    p.add_argument("--no-headless", action="store_true", help="show the browser")
    p.add_argument("--label", help="run label (also the resume key). Defaults to the "
                                   "accounts file stem - re-running with the same label "
                                   "RESUMES, skipping accounts already terminal.")
    p.add_argument("--no-resume", action="store_true",
                   help="start a fresh progress log for this label (does NOT re-attempt "
                        "accounts with a wrong-password/mfa/locked verdict in a different "
                        "label - use a different --label if you really want that)")
    p.add_argument("--control-file", dest="control_file",
                   help="path to a one-word control file (run|pause|stop) a supervisor writes "
                        "to pause/resume/stop this run between accounts")
    p.add_argument("--dry-run", action="store_true", help="parse config/accounts only")
    p.add_argument("--mock-verdict", dest="mock_verdict",
                   help="only with --solver mock: force the mock verdict (success | "
                        "wrong_password | challenge_blocked | mfa_required | "
                        "account_locked | network_error) for this run")
    cli = p.parse_args()
    raise SystemExit(asyncio.run(main_async(cli)))


if __name__ == "__main__":
    main()
