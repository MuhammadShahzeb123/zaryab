"""Tests for the solver registry and the mock solver's config-driven verdicts."""
from __future__ import annotations

import asyncio

from core.models import Account
from core.solver import available, get_solver
from core.solvers.mock_solver import MockSolver, synthetic_payloads


def test_all_solvers_registered():
    reg = set(available())
    assert {"btrimmed", "camoufox", "thirdparty", "request_based", "mock"} <= reg


def test_get_solver_returns_registered_class():
    s = get_solver("mock", {"mock": {}})
    assert isinstance(s, MockSolver)
    assert s.name == "mock"


def test_get_solver_unknown_raises():
    try:
        get_solver("nope", {})
        assert False, "expected ValueError"
    except ValueError as e:
        assert "unknown solver" in str(e)


def test_browser_solvers_construct_without_a_browser():
    # constructing must not launch camoufox (that happens in authenticate)
    for name in ("btrimmed", "camoufox"):
        s = get_solver(name, {"proxies": {"ca": None}, "headless": True,
                              "btrimmed": {}, "mock": {}})
        assert s.name == name


def test_mock_verdict_success_payloads_are_shape_correct():
    s = get_solver("mock", {"mock": {"verdict": "success", "delay_s": 0}})
    sess = asyncio.run(s.authenticate(Account(email="j@x.com", password="p")))
    assert sess.ok is True and sess.failure is None
    assert sess.access_token and sess.refresh_token
    rec = __import__("core.models", fromlist=["assemble_record"]).assemble_record(
        "j@x.com", sess.payloads)
    assert rec.ok is True and rec.card and rec.points is not None
    # deterministic per email: same account -> same mock data
    p1 = synthetic_payloads("j@x.com")
    p2 = synthetic_payloads("j@x.com")
    assert p1 == p2


def test_mock_verdict_variants():
    for verdict, want in (("wrong_password", "wrong_password"),
                          ("challenge_blocked", "challenge_blocked"),
                          ("mfa_required", "mfa_required"),
                          ("account_locked", "account_locked"),
                          ("network_error", "network_error")):
        s = get_solver("mock", {"mock": {"verdict": verdict, "delay_s": 0}})
        sess = asyncio.run(s.authenticate(Account(email="j@x.com", password="p")))
        assert sess.ok is False
        assert sess.failure == want, (verdict, sess.failure)
