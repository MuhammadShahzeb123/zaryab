"""Tests for the operator service (server.py): the worker-service + UI API surface.
Drives real run.py subprocesses (mock solver) and checks the run lifecycle, records,
logs, files, probes and watch endpoints. All state lands in the session scratch dirs."""
from __future__ import annotations

import asyncio
import json
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer

import server


@pytest.fixture
def client():
    # ONE event loop for the whole client lifetime: the aiohttp TestServer is bound to
    # the loop it was started on, and running requests on a different (fresh asyncio.run)
    # loop deadlocks. Keep the loop alive explicitly and drive everything through it.
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    app = server.build_app()

    async def _setup():
        c = TestClient(TestServer(app))
        await c.start_server()
        return c

    c = loop.run_until_complete(_setup())
    yield c
    loop.run_until_complete(c.close())
    loop.close()


def _get(client, path: str):
    # aiohttp's ClientResponse.text is an async METHOD (unlike requests' property);
    # resolve it here and hand back a plain (status, text) object.
    from types import SimpleNamespace
    async def go():
        r = await client.get(path)
        return SimpleNamespace(status=r.status, text=await r.text())
    return asyncio.get_event_loop().run_until_complete(go())


def _post(client, path: str, body: dict | None = None):
    from types import SimpleNamespace
    async def go():
        r = await client.post(path, json=body or {})
        return SimpleNamespace(status=r.status, text=await r.text())
    return asyncio.get_event_loop().run_until_complete(go())


def test_health(client):
    r = _get(client, "/api/health")
    assert r.status == 200
    d = json.loads(r.text)
    assert d["ok"] is True and d["version"] == server.VERSION
    assert "mock" in d["solvers"] and "btrimmed" in d["solvers"]
    assert d["runs_in_flight"] == 0


def test_config_masks_proxy_password(client, monkeypatch):
    # hermetic: control the proxies value so the test doesn't depend on the live
    # config/proxies.json (which is now a real "none" baseline, not the example template).
    monkeypatch.setattr(server, "load_proxies",
                        lambda: {"ca": "http://user-ca-{life}-{sess}:PROXY_PASSWORD@host:123"})
    r = _get(client, "/api/config")
    assert r.status == 200
    d = json.loads(r.text)
    assert d["settings"]["solver"] == "btrimmed"
    ca = d["proxies"].get("ca", "")
    assert "PROXY_PASSWORD" not in ca          # password is masked
    assert d["proxies"].get("ca_is_template") is True


def test_config_none_proxy_not_masked(client, monkeypatch):
    # a "none" (direct) baseline is passed through unmasked and is not a template
    monkeypatch.setattr(server, "load_proxies", lambda: {"ca": "none"})
    r = _get(client, "/api/config")
    d = json.loads(r.text)
    assert d["proxies"].get("ca") == "none"
    assert d["proxies"].get("ca_is_template") is None


def test_accounts_listing(client):
    r = _get(client, "/api/accounts")
    assert r.status == 200
    files = json.loads(r.text)["files"]
    names = {f["name"] for f in files}
    assert "accounts.sample.jsonl" in names
    sample = next(f for f in files if f["name"] == "accounts.sample.jsonl")
    assert sample["accounts"] == 2
    assert sample["emails"][0] == "example.one@example.com"


def test_run_lifecycle_full(client, out_dir):
    import uuid
    label = f"srv-{uuid.uuid4().hex[:10]}"
    r = _post(client, "/api/runs", {
        "label": label, "accounts": "accounts/accounts.sample.jsonl",
        "solver": "mock", "concurrency": 2})
    assert r.status == 202, r.text
    rec = json.loads(r.text)
    assert rec["label"] == label and rec["solver"] == "mock"

    # poll to completion
    done = None
    for _ in range(80):
        st = _get(client, f"/api/runs/{label}")
        d = json.loads(st.text)
        if d["state"] in ("finished", "failed", "stopped"):
            done = d
            break
        time.sleep(0.25)
    assert done is not None, "run did not finish in time"
    assert done["state"] == "finished", done
    assert done["exit_code"] == 0
    assert done["progress"]["done"] == 2 and done["progress"]["ok"] == 2

    # records endpoint reads the durable progress file
    rr = _get(client, f"/api/runs/{label}/records?limit=50")
    rd = json.loads(rr.text)
    assert rd["total"] == 2 and rd["ok"] == 2
    assert all(x["ok"] for x in rd["records"])
    assert "card" in rd["records"][0]

    # files + log endpoints
    fr = _get(client, f"/api/runs/{label}/files")
    fname = {f["name"] for f in json.loads(fr.text)["files"]}
    assert f"{label}.progress.jsonl" in fname
    assert any(n.startswith(f"{label}_MAIN_") for n in fname)
    assert any(n.startswith(f"{label}_DETAILS_") for n in fname)
    lg = _get(client, f"/api/runs/{label}/log?lines=100")
    assert lg.status == 200 and "run summary" in lg.text

    # download endpoint
    main = next(n for n in fname if n.startswith(f"{label}_MAIN_"))
    dl = _get(client, f"/api/runs/{label}/download/{main}")
    assert dl.status == 200 and len(json.loads(dl.text.splitlines()[0])) > 0


def test_run_validation_errors(client):
    r = _post(client, "/api/runs", {"label": "bad label!"})
    assert r.status == 400
    r = _post(client, "/api/runs", {"label": "oklabel", "accounts": "accounts/absent.jsonl"})
    assert r.status == 400
    r = _get(client, "/api/runs/never-existed")
    assert r.status == 404


def test_run_control_unknown_word(client):
    import uuid
    label = f"srv-ctl-{uuid.uuid4().hex[:8]}"
    _post(client, "/api/runs", {"label": label,
                                "accounts": "accounts/accounts.sample.jsonl",
                                "solver": "mock"})
    r = _post(client, f"/api/runs/{label}/bogus")
    assert r.status == 400
    r = _post(client, "/api/runs/never-existed/pause")
    assert r.status == 404


def test_probe_endpoints(client):
    r = _get(client, "/api/probes?limit=10")
    assert r.status == 200
    assert isinstance(json.loads(r.text)["probes"], list)
    r = _post(client, "/api/probes", {"mode": "bogus"})
    assert r.status == 400


def test_watch_endpoint(client):
    r = _get(client, "/api/watch")
    assert r.status == 200
    d = json.loads(r.text)
    assert d["running"] is False


def test_static_ui(client):
    r = _get(client, "/")
    assert r.status == 200 and "Zaryab" in r.text
    for name in ("app.js", "style.css"):
        r = _get(client, f"/{name}")
        assert r.status == 200
    r = _get(client, "/nope.css")
    assert r.status == 404
