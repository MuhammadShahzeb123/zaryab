"""Tests for core.safety: the account-safety controls (never-retry rule, rate limit, breaker,
fresh identity per account) and the browser identity knobs (BRIEF §7 levers)."""
from __future__ import annotations

import asyncio
import re
import time

from core.safety import (CircuitBreaker, RateLimiter, browser_opts, new_identity_session,
                         proxy_url, should_retry)
from core.solver import Session


def _run(coro):
    return asyncio.run(coro)


def test_should_retry_only_infra_failures_within_budget():
    assert should_retry(Session.CHALLENGE_BLOCKED, 1, 3) is True
    assert should_retry(Session.NETWORK, 2, 3) is True
    assert should_retry(Session.CHALLENGE_BLOCKED, 3, 3) is False   # budget exhausted
    # credential verdicts are FINAL - never retried (lockout rule)
    assert should_retry(Session.WRONG_PASSWORD, 1, 3) is False
    assert should_retry(Session.MFA_REQUIRED, 1, 3) is False
    assert should_retry(Session.ACCOUNT_LOCKED, 1, 3) is False
    assert should_retry(None, 1, 3) is False


def test_rate_limiter_smooths_starts():
    async def t():
        rl = RateLimiter(rate_per_min=600, max_concurrent=4)   # 0.1s min interval
        ts = []
        async def hit():
            async with rl:
                ts.append(time.monotonic())
        await asyncio.gather(*(hit() for _ in range(5)))
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        assert min(gaps) >= 0.08, f"intervals too tight: {gaps}"
    _run(t())


def test_rate_limiter_caps_concurrency():
    async def t():
        rl = RateLimiter(rate_per_min=10_000, max_concurrent=2)
        cur = peak = 0
        async def hit():
            nonlocal cur, peak
            async with rl:
                cur += 1
                peak = max(peak, cur)
                await asyncio.sleep(0.02)
                cur -= 1
        await asyncio.gather(*(hit() for _ in range(6)))
        assert peak <= 2
    _run(t())


def test_circuit_breaker_trips_and_resets():
    cb = CircuitBreaker(threshold=3, cooloff_s=0.1)
    cb.record(True)
    cb.record(True)
    assert cb._open_until == 0.0          # not yet tripped
    cb.record(True)
    assert cb._open_until > time.monotonic()   # tripped
    # a success resets the streak
    cb2 = CircuitBreaker(threshold=3, cooloff_s=0.1)
    cb2.record(True)
    cb2.record(False)
    cb2.record(True)
    assert cb2._open_until == 0.0


def test_circuit_breaker_wait_if_open_sleeps():
    async def t():
        cb = CircuitBreaker(threshold=1, cooloff_s=0.15)
        cb.record(True)
        t0 = time.monotonic()
        await cb.wait_if_open()
        assert time.monotonic() - t0 >= 0.1
    _run(t())


def test_new_identity_session_shape_and_uniqueness():
    s = new_identity_session()
    assert re.fullmatch(r"[a-z0-9]{8}", s)
    assert len({new_identity_session() for _ in range(50)}) == 50


def test_proxy_url_fresh_session_each_call():
    cfg = {"ca": "http://user-ca-{life}-{sess}:pw@host:123"}
    a, b = proxy_url(cfg), proxy_url(cfg)
    assert a != b
    assert a.startswith("http://user-ca-10-") and a.endswith("@host:123")
    # {sess} is the last element of the username, followed by :password (see
    # proxies.example.json). So the fresh 8-char token sits right before :pw@host.
    m = re.search(r"-([a-z0-9]{8}):pw@host", a)
    assert m is not None   # the sticky session token is the fresh 8-char id


def test_proxy_url_none_baseline():
    # "none" / missing = direct egress (the BRIEF §7 no-proxy control)
    assert proxy_url({"ca": "none"}) == "none"
    assert proxy_url({}) == "none"
    assert proxy_url({"ca": None}) == "none"


def test_browser_opts_defaults_are_historical():
    opts = browser_opts({})
    assert opts == {"os": "windows", "geoip": True}


def test_browser_opts_respects_settings():
    assert browser_opts({"browser_os": "linux", "geoip": False}) == {"os": "linux", "geoip": False}
    # btrimmed section wins over top-level (per-solver overrides)
    assert browser_opts({"browser_os": "linux", "btrimmed": {"browser_os": "windows"}})["os"] == "windows"
    # string booleans
    assert browser_opts({"geoip": "false"})["geoip"] is False
    assert browser_opts({"geoip": "off"})["geoip"] is False
    assert browser_opts({"geoip": "1"})["geoip"] is True


def test_browser_opts_env_overrides(monkeypatch):
    # env (PCO_BROWSER_OS / PCO_GEOIP) beats settings: operator A/B for a single
    # launch (probe or run) without editing config/settings.json
    monkeypatch.setenv("PCO_BROWSER_OS", "linux")
    monkeypatch.setenv("PCO_GEOIP", "false")
    assert browser_opts({}) == {"os": "linux", "geoip": False}
    assert browser_opts({"browser_os": "windows", "geoip": True}) == {"os": "linux", "geoip": False}
    # unset -> settings win again
    monkeypatch.delenv("PCO_BROWSER_OS")
    monkeypatch.delenv("PCO_GEOIP")
    assert browser_opts({"browser_os": "linux"}) == {"os": "linux", "geoip": True}
    monkeypatch.setenv("PCO_GEOIP", "")  # empty env = unset (falls back to settings)
    assert browser_opts({})["geoip"] is True
