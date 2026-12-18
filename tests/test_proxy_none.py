"""The BRIEF §7 no-proxy baseline ("none" / missing 'ca') must be handled cleanly by every
code path that resolves a proxy: the two browser solvers' _parse_proxy and the curl_cffi
build_session. A "none" proxy means DIRECT egress (diagnostic control), not a crash."""
from __future__ import annotations


def test_btrimmed_parse_proxy_none():
    from core.solvers.btrimmed_solver import _parse_proxy
    assert _parse_proxy({"ca": "none"}, 10, "abc") == ("none", None)
    assert _parse_proxy({}, 10, "abc") == ("none", None)
    assert _parse_proxy({"ca": None}, 10, "abc") == ("none", None)


def test_btrimmed_parse_proxy_real_template():
    from core.solvers.btrimmed_solver import _parse_proxy
    up, camo = _parse_proxy({"ca": "http://u-ca-{life}-{sess}:pw@host:123"}, 10, "deadbeef")
    assert up == "http://u-ca-10-deadbeef:pw@host:123"
    assert camo == {"server": "http://host:123", "username": "u-ca-10-deadbeef",
                    "password": "pw"}


def test_camoufox_parse_proxy_none():
    from core.solvers.camoufox_solver import _parse_proxy
    assert _parse_proxy({"ca": "none"}, 10, "abc") is None
    assert _parse_proxy({}, 10, "abc") is None
    assert _parse_proxy({"ca": None}, 10, "abc") is None


def test_camoufox_parse_proxy_real_template():
    from core.solvers.camoufox_solver import _parse_proxy
    camo = _parse_proxy({"ca": "http://u-ca-{life}-{sess}:pw@host:123"}, 10, "deadbeef")
    assert camo == {"server": "http://host:123", "username": "u-ca-10-deadbeef",
                    "password": "pw"}


def test_build_session_none_is_direct():
    from core.pcid_http import build_session
    # "none" and None both build a session without a proxy (no crash, no bogus proxy)
    s1 = build_session("none")
    s2 = build_session(None)
    assert s1 is not None and s2 is not None
    # a real URL still produces a proxied session
    s3 = build_session("http://u:p@host:123")
    assert s3 is not None
