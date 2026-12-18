"""Tests for core.collector: the per-account pipeline (rate -> breaker -> solver -> record),
the never-retry credential rule, retries on infra failures, fallback failover, attempt
timeout, and the pause/stop controls (in-process and via the control file)."""
from __future__ import annotations

import asyncio
import time

import pytest

from core.collector import Collector, FileControl, RunControl
from core.models import Account
from core.solver import Session, register
from core.solvers.mock_solver import MockSolver


def _run(coro):
    return asyncio.run(coro)


def _settings(**over) -> dict:
    s = {
        "solver": "mock", "fallback_solver": None, "max_concurrent": 2,
        "rate_per_min": 10_000, "max_attempts_per_account": 3,
        "account_attempt_timeout_s": 10, "breaker_threshold": 100,
        "breaker_cooloff_s": 0.01, "proxies": {"ca": None},
        "mock": {"verdict": "success", "delay_s": 0.001},
    }
    s.update(over)
    return s


def _acct(i: int = 0) -> Account:
    return Account(email=f"user{i}@example.com", password=f"Pass{i}!x")


def test_success_collects_full_record():
    c = Collector(_settings())
    rec = _run(c.collect_one(_acct()))
    assert rec.ok is True
    assert rec.email == "user0@example.com"
    assert rec.memberId and rec.card and rec.points is not None
    assert rec.solver == "mock"


def test_wrong_password_is_terminal_single_attempt():
    c = Collector(_settings(mock={"verdict": "wrong_password", "delay_s": 0}))
    rec = _run(c.collect_one(_acct()))
    assert rec.ok is False
    assert rec.failure == Session.WRONG_PASSWORD
    assert c._solvers["mock"]._calls == 1      # NEVER retried


def test_mfa_and_locked_are_terminal_single_attempt():
    for v, want in (("mfa_required", Session.MFA_REQUIRED),
                    ("account_locked", Session.ACCOUNT_LOCKED)):
        c = Collector(_settings(mock={"verdict": v, "delay_s": 0}))
        rec = _run(c.collect_one(_acct()))
        assert rec.failure == want
        assert c._solvers["mock"]._calls == 1


def test_challenge_blocked_retries_full_budget_then_gives_up():
    s = _settings(mock={"verdict": "challenge_blocked", "delay_s": 0},
                  max_attempts_per_account=3)
    c = Collector(s)
    rec = _run(c.collect_one(_acct()))
    assert rec.failure == Session.CHALLENGE_BLOCKED
    assert c._solvers["mock"]._calls == 3      # retried on (fresh) attempts


def test_rotate_blocked_then_success():
    c = Collector(_settings(mock={"verdict": "rotate", "delay_s": 0}))
    rec = _run(c.collect_one(_acct()))
    assert rec.ok is True
    assert c._solvers["mock"]._calls == 2


@register("mock_fail")
class _MockFail(MockSolver):
    pass


@register("mock_ok")
class _MockOk(MockSolver):
    pass


def test_fallback_solver_used_after_primary_exhausts():
    s = _settings(solver="mock_fail", fallback_solver="mock_ok",
                  mock_fail={"verdict": "challenge_blocked", "delay_s": 0},
                  mock_ok={"verdict": "success", "delay_s": 0})
    c = Collector(s)
    rec = _run(c.collect_one(_acct()))
    assert rec.ok is True
    assert rec.solver == "mock_ok"
    assert c._solvers["mock_fail"]._calls == 3   # primary budget exhausted first
    assert c._solvers["mock_ok"]._calls == 1


def test_fallback_not_tried_for_credential_verdict():
    s = _settings(solver="mock_fail", fallback_solver="mock_ok",
                  mock_fail={"verdict": "wrong_password", "delay_s": 0},
                  mock_ok={"verdict": "success", "delay_s": 0})
    c = Collector(s)
    rec = _run(c.collect_one(_acct()))
    assert rec.failure == Session.WRONG_PASSWORD
    assert rec.solver == "mock_fail"
    assert c._solvers.get("mock_ok") is None     # fallback never even constructed


def test_attempt_timeout_abandons_wedged_solver():
    s = _settings(mock={"verdict": "success", "delay_s": 0.4},
                  account_attempt_timeout_s=0.1, max_attempts_per_account=1)
    c = Collector(s)
    rec = _run(c.collect_one(_acct()))
    assert rec.failure == Session.NETWORK
    assert "timeout" in rec.raw.get("detail", "")


def test_solver_exception_is_caught_as_network_error():
    s = _settings(mock={"verdict": "network_error", "delay_s": 0},
                  max_attempts_per_account=1)
    c = Collector(s)
    rec = _run(c.collect_one(_acct()))
    assert rec.failure == Session.NETWORK


def test_run_processes_all_and_reports_each():
    c = Collector(_settings())
    seen: list = []
    recs = _run(c.run([_acct(i) for i in range(5)], on_record=seen.append))
    assert len(recs) == 5 and len(seen) == 5
    assert all(r.ok for r in recs)


def test_run_honours_skip_set():
    c = Collector(_settings())
    skip = {"user2@example.com", "user3@example.com"}
    recs = _run(c.run([_acct(i) for i in range(5)], skip=skip))
    assert len(recs) == 3
    assert {r.email for r in recs} == {"user0@example.com", "user1@example.com",
                                       "user4@example.com"}


def test_run_control_pause_and_stop():
    async def t():
        rc = RunControl()
        assert rc.paused is False
        rc.pause()
        assert rc.paused is True
        task = asyncio.create_task(rc.wait_if_paused())
        await asyncio.sleep(0.05)
        assert not task.done()            # blocked while paused
        rc.resume()
        await asyncio.wait_for(task, 1.0)
        rc.stop()
        assert rc.stopped is True
    _run(t())


def test_run_stops_after_inflight_accounts_settle():
    s = _settings(mock={"verdict": "success", "delay_s": 0.05}, max_concurrent=1)
    c = Collector(s)

    async def t():
        rc = RunControl()
        task = asyncio.create_task(
            c.run([_acct(i) for i in range(6)], control=rc))
        await asyncio.sleep(0.12)         # ~2 accounts in flight/settled
        rc.stop()
        recs = await asyncio.wait_for(task, 5)
        return recs
    recs = _run(t())
    assert 1 <= len(recs) < 6             # stopped early; in-flight ones finished


def test_file_control_pause_stop(tmp_path):
    async def t():
        p = tmp_path / "ctl"
        p.write_text("pause")
        fc = FileControl(str(p))
        task = asyncio.create_task(fc.wait_if_paused())
        await asyncio.sleep(0.7)
        assert not task.done()            # holding in pause
        p.write_text("stop")
        await asyncio.wait_for(task, 2.0)  # stop releases the pause
        assert fc.stopped is True
    _run(t())


def test_file_control_missing_file_means_run(tmp_path):
    fc = FileControl(str(tmp_path / "absent.ctl"))
    assert fc.stopped is False
