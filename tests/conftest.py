"""Shared fixtures for the Zaryab test suite.

The whole suite is hermetic: it never touches the live site, a browser, or a proxy. The
browser solvers are exercised only at their config/registration seams; the real data path
(rate limit -> breaker -> collector -> checkpoint -> output) is driven with the network-free
mock solver. A couple of tests (member_api, output.push) stand up a throwaway HTTP server on
127.0.0.1 to verify the request half end-to-end.

Hermeticity mechanics:
  * ZARYAB_OUT_DIR / ZARYAB_DATA_DIR are set HERE, at conftest import time - i.e. BEFORE any
    core module import - so core.output.OUT_DIR, core.checkpoint.OUT_DIR and server.DATA/OUT
    all point at session scratch dirs instead of the real output/ and data/.
  * core modules read those env vars at import time, so they must be set once, up front;
    tests isolate themselves by using UNIQUE labels (uuid4) for checkpoint/run files.
  * End-to-end tests that shell out to run.py / server.py pass the same env vars down, so the
    subprocesses write into the same scratch dirs.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "testing") not in sys.path:
    sys.path.insert(0, str(ROOT / "testing"))

# --- relocate the on-disk state BEFORE any core import ---------------------
_SESSION_TMP = Path(tempfile.mkdtemp(prefix="zaryab_test_"))
os.environ.setdefault("ZARYAB_OUT_DIR", str(_SESSION_TMP / "output"))
os.environ.setdefault("ZARYAB_DATA_DIR", str(_SESSION_TMP / "data"))


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def unique_label(prefix: str = "t") -> str:
    """A fresh checkpoint/run label (labels must match ^[A-Za-z0-9._-]{1,64}$)."""
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


# --- fixtures --------------------------------------------------------------

@pytest.fixture
def root() -> Path:
    return ROOT


@pytest.fixture
def scratch() -> Path:
    """Session scratch dir holding the relocated output/ and data/."""
    return _SESSION_TMP


@pytest.fixture
def out_dir() -> Path:
    p = Path(os.environ["ZARYAB_OUT_DIR"])
    p.mkdir(parents=True, exist_ok=True)
    return p


@pytest.fixture
def data_dir() -> Path:
    p = Path(os.environ["ZARYAB_DATA_DIR"])
    p.mkdir(parents=True, exist_ok=True)
    return p


@pytest.fixture
def accounts_file(tmp_path: Path) -> Path:
    """A temp accounts.jsonl with 5 deterministic dummy accounts."""
    p = tmp_path / "accounts.jsonl"
    rows = []
    for i in range(5):
        rows.append(json.dumps({"email": f"user{i}@example.com",
                                "password": f"Pass{i}!x", "note": f"acct-{i}"}))
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return p


@pytest.fixture
def settings() -> dict:
    """A safe in-memory settings dict (mock solver default; no proxy needed)."""
    return {
        "solver": "mock",
        "fallback_solver": None,
        "headless": True,
        "max_concurrent": 2,
        "rate_per_min": 10_000,   # effectively unthrottled for tests
        "max_attempts_per_account": 3,
        "account_attempt_timeout_s": 10,
        "breaker_threshold": 100,
        "breaker_cooloff_s": 0.01,
        "resume": True,
        "progress_every": 1,
        "proxies": {"ca": None},
        "mock": {"verdict": "success", "delay_s": 0.001},
    }


# --- throwaway HTTP server ---------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    # routes are injected by the fixture via self.server.routes:
    #   {path: (status, body, ctype)}
    def log_message(self, *a):  # silence
        pass

    def _respond(self):
        self.server.requests.append(
            (self.command, self.path,
             self.headers.get("authorization") or self.headers.get("Authorization")))
        routes = getattr(self.server, "routes", {}) or {}
        key = self.path.split("?", 1)[0]
        if key in routes:
            status, body, ctype = routes[key]
            data = body.encode()
            ln = int(self.headers.get("Content-Length") or 0)
            if getattr(self.server, "record_bodies", False) and ln:
                self.server.post_bodies.append(
                    (self.path, self.rfile.read(ln),
                     self.headers.get("authorization") or self.headers.get("Authorization")))
            self.server.hits = getattr(self.server, "hits", 0) + 1
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    do_GET = _respond
    do_POST = _respond


@pytest.fixture
def http_server():
    """A throwaway HTTP server on 127.0.0.1. Yields (base_url, server).

    Set routes on server.routes = {path: (status, body, ctype)}; inspect server.hits and
    server.post_bodies = [(path, body_bytes, authorization_header), ...].
    """
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.routes = {}
    srv.requests = []      # (method, path, authorization_header)
    srv.post_bodies = []
    srv.record_bodies = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", srv
    srv.shutdown()
    srv.server_close()
    t.join(timeout=2)
