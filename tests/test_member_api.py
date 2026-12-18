"""Tests for core.member_api: the Bearer-token member pull used by token-only solvers."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from core import member_api


def test_fetch_collects_json_payloads_with_bearer(http_server):
    base, srv = http_server
    srv.routes["/a"] = (200, json.dumps({"memberId": "m1", "householdId": "h1"}),
                        "application/json")
    srv.routes["/b"] = (200, json.dumps({"balance": 123, "dollarsRedeemable": 0.123}),
                        "application/json")
    # /missing -> 404 (tolerated)
    session = SimpleNamespace(access_token="tok123")
    settings = {"member_endpoints": [base + "/a", base + "/b", base + "/missing"]}
    payloads = asyncio.run(member_api.fetch(session, settings))
    assert len(payloads) == 2
    mids = [p["memberId"] for p in payloads if "memberId" in p]
    assert mids == ["m1"]
    assert any(p.get("balance") == 123 for p in payloads)
    # every request carried the Bearer token
    assert all(auth == "Bearer tok123" for (_, _, auth) in srv.requests)
    assert len(srv.requests) == 3
