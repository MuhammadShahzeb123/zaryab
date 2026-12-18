"""End-to-end CLI tests: run.py driven through a real subprocess, exactly as the operator
service and systemd will run it. Exercises the full path: config -> accounts -> checkpoint ->
collector (mock solver) -> progress file -> MAIN/DETAILS output -> summary, plus resume and
the pause/stop control file."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env() -> dict:
    # conftest set ZARYAB_OUT_DIR / ZARYAB_DATA_DIR before any core import; pass them down
    return dict(os.environ)


def _run_cli(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "run.py"), *args],
        capture_output=True, text=True, timeout=timeout, env=_env(), cwd=str(ROOT))


def _progress_lines(label: str) -> list[dict]:
    import core.output  # OUT_DIR already points at the scratch dir (env set in conftest)
    p = core.output.OUT_DIR / f"{label}.progress.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def _mk_accounts(tmp_path: Path, n: int = 3) -> Path:
    p = tmp_path / "acc.jsonl"
    p.write_text("\n".join(
        json.dumps({"email": f"u{i}@example.com", "password": f"P{i}!"}) for i in range(n)) + "\n")
    return p


def test_dry_run(tmp_path):
    label = f"e2e-dry-{int(time.time())}"
    r = _run_cli(["--accounts", str(_mk_accounts(tmp_path)), "--label", label,
                  "--solver", "mock", "--dry-run"])
    assert r.returncode == 0
    assert "dry run" in r.stdout
    assert "no logins performed" in r.stdout


def test_full_run_produces_progress_and_outputs(tmp_path):
    import core.output
    label = f"e2e-run-{int(time.time())}"
    r = _run_cli(["--accounts", str(_mk_accounts(tmp_path, 3)), "--label", label,
                  "--solver", "mock"])
    assert r.returncode == 0, r.stdout + r.stderr
    lines = _progress_lines(label)
    assert len(lines) == 3
    assert all(d["ok"] for d in lines)
    mains = list(core.output.OUT_DIR.glob(f"{label}_MAIN_*.jsonl"))
    dets = list(core.output.OUT_DIR.glob(f"{label}_DETAILS_*.jsonl"))
    assert mains and dets
    main_recs = [json.loads(l) for l in mains[0].read_text().splitlines()]
    assert len(main_recs) == 3
    assert "card" in main_recs[0] and "points" in main_recs[0]
    assert "run summary" in r.stdout
    assert "collected: 3" in r.stdout


def test_resume_never_reprocesses_terminal_accounts(tmp_path):
    import core.output
    label = f"e2e-res-{int(time.time())}"
    acc = _mk_accounts(tmp_path, 3)
    r1 = _run_cli(["--accounts", str(acc), "--label", label, "--solver", "mock",
                   "--mock-verdict", "wrong_password", "--max-attempts", "2"])
    assert r1.returncode == 0, r1.stdout + r1.stderr
    assert len(_progress_lines(label)) == 3
    # second run, same label: all three already terminal -> skipped, no new logins
    r2 = _run_cli(["--accounts", str(acc), "--label", label, "--solver", "mock",
                   "--mock-verdict", "success"])
    assert r2.returncode == 0
    assert len(_progress_lines(label)) == 3        # unchanged: nothing re-appended
    # the verdict stayed wrong_password (a later success verdict must not overwrite)
    assert all(d["failure"] == "wrong_password" for d in _progress_lines(label))
    # and the re-run re-emitted the output from the durable file with 0 fresh logins
    assert "collected: 0" in r2.stdout


def test_resume_retries_infra_failures(tmp_path):
    label = f"e2e-retry-{int(time.time())}"
    acc = _mk_accounts(tmp_path, 2)
    # --max-attempts 2 keeps the block count under the breaker threshold (8)
    # so the test doesn't sit in the 30-min cool-off the breaker is designed to impose
    r1 = _run_cli(["--accounts", str(acc), "--label", label, "--solver", "mock",
                   "--mock-verdict", "challenge_blocked", "--max-attempts", "2"])
    assert r1.returncode == 0, r1.stdout + r1.stderr
    assert len(_progress_lines(label)) == 2
    # infra verdict is NOT terminal: next run (different mock verdict) re-attempts them
    r2 = _run_cli(["--accounts", str(acc), "--label", label, "--solver", "mock",
                   "--mock-verdict", "success", "--max-attempts", "2"])
    assert r2.returncode == 0
    lines = _progress_lines(label)
    # 2 blocked + 2 retried-success = 4 lines, latest per email wins
    assert len(lines) == 4
    latest = {}
    for d in lines:
        latest[d["email"]] = d
    assert all(d["ok"] for d in latest.values())


def test_control_file_stop_before_start(tmp_path):
    import core.output
    label = f"e2e-stop-{int(time.time())}"
    core.output.OUT_DIR.mkdir(parents=True, exist_ok=True)
    ctl = tmp_path / "ctl.ctl"
    ctl.write_text("stop")
    r = _run_cli(["--accounts", str(_mk_accounts(tmp_path, 3)), "--label", label,
                  "--solver", "mock", "--control-file", str(ctl)])
    assert r.returncode == 0
    assert _progress_lines(label) == []            # nothing processed


def test_control_file_pause_resumes_and_finishes(tmp_path):
    import core.output
    label = f"e2e-pause2-{int(time.time())}"
    core.output.OUT_DIR.mkdir(parents=True, exist_ok=True)
    acc = _mk_accounts(tmp_path, 4)
    ctl = tmp_path / "ctl.ctl"
    ctl.write_text("pause")

    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "run.py"), "--accounts", str(acc), "--label", label,
         "--solver", "mock", "--concurrency", "1", "--control-file", str(ctl)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=_env(), cwd=str(ROOT))
    time.sleep(2.0)                      # workers are blocked in pause
    assert _progress_lines(label) == []  # nothing processed while paused
    ctl.write_text("run")
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 0, out
    assert len(_progress_lines(label)) == 4


def test_label_validation_and_missing_accounts(tmp_path):
    r = _run_cli(["--accounts", str(tmp_path / "nope.jsonl"), "--label", "x",
                  "--solver", "mock"])
    # missing accounts file -> load_accounts raises (FileNotFoundError) -> non-zero exit
    assert r.returncode != 0
