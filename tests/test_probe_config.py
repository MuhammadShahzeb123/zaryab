"""Tests for the probe tooling (testing/pco_probe.py) at its config seams - no browser
launched here. The live probe itself (current/behavioral modes) is exercised manually
against the site with fresh dummy credentials per TESTING.md."""
from __future__ import annotations

import os

import pytest


def test_probe_proxy_from_env_full_url(monkeypatch):
    from testing import pco_probe
    monkeypatch.setenv("PCO_PROXY_URL", "http://myuser:secretpw@proxy.host:8080")
    p = pco_probe._proxy()
    assert p == {"server": "http://proxy.host:8080", "username": "myuser",
                 "password": "secretpw"}


def test_probe_proxy_none_means_direct(monkeypatch):
    from testing import pco_probe
    monkeypatch.setenv("PCO_PROXY_URL", "none")
    assert pco_probe._proxy() is None


def test_probe_proxy_template_gets_fresh_session(monkeypatch):
    from testing import pco_probe
    monkeypatch.setenv("PCO_PROXY_URL",
                       "http://user-country-ca-lifetime-{life}-session-{sess}:pw@h:1")
    a = pco_probe._proxy()
    b = pco_probe._proxy()
    assert a is not None and "{" not in a["username"]
    assert a["username"] != b["username"]     # fresh sticky session per probe
    assert a["username"].endswith("-10-") or "-10-" in a["username"]


def test_probe_proxy_malformed_is_direct(monkeypatch):
    from testing import pco_probe
    monkeypatch.setenv("PCO_PROXY_URL", "not-a-proxy-url")
    assert pco_probe._proxy() is None


def test_probe_proxy_missing_env_falls_back_to_config(monkeypatch):
    from testing import pco_probe
    monkeypatch.delenv("PCO_PROXY_URL", raising=False)
    # the example config is a template -> formatted with a fresh session, or None
    p = pco_probe._proxy()
    if p is not None:
        assert "{" not in p["username"] and "{" not in p["server"]


def test_camo_kwargs_carry_identity_levers():
    from testing import pco_probe
    kw = pco_probe._camo_kwargs(True, None)
    assert kw["os"] == "windows" and kw["geoip"] is True   # historical defaults
    assert kw["headless"] is True and kw["locale"] == "en-CA"
    assert "proxy" not in kw


def test_probe_modes_exist():
    from testing import pco_probe
    assert callable(pco_probe.probe)
    import inspect
    sig = inspect.signature(pco_probe.probe)
    assert "mode" in sig.parameters


def test_baseline_watch_importable():
    from testing import baseline_watch  # noqa: F401
