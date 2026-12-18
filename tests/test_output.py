"""Tests for core.output: MAIN/DETAILS writers (the client's required field set), the summary,
and the optional webhook push."""
from __future__ import annotations

import asyncio
import json

from core import output
from core.models import MemberRecord
from core.solvers.mock_solver import synthetic_payloads


def _recs(n: int = 3):
    out = []
    for i in range(n):
        email = f"user{i}@example.com"
        out.append(__import__("core.models", fromlist=["assemble_record"]).assemble_record(
            email, synthetic_payloads(email), solver="mock"))
    return out


def test_write_jsonl_one_line_per_record(out_dir):
    path = output.write_jsonl(_recs(3), label="tj")
    lines = path.read_text().splitlines()
    assert len(lines) == 3
    assert json.loads(lines[0])["email"] == "user0@example.com"


def test_write_outputs_main_and_details(out_dir):
    main_path, det_path = output.write_outputs(_recs(2), label="tw")
    main_lines = [json.loads(l) for l in main_path.read_text().splitlines()]
    det_lines = [json.loads(l) for l in det_path.read_text().splitlines()]
    assert len(main_lines) == len(det_lines) == 2
    # MAIN carries EXACTLY the client's required fields
    assert set(main_lines[0].keys()) == set(output.MAIN_FIELDS)
    for f in ("name", "email", "memberId", "householdId", "card", "permissions",
              "status", "points", "dollars", "lifetimeBalance", "province",
              "frozen", "mfaEnabled", "roles", "segments", "pcid"):
        assert f in main_lines[0]
    # DETAILS carries the audit trail
    assert "raw" in det_lines[0] and "collected_at" in det_lines[0]
    assert main_lines[0]["email"] == det_lines[0]["email"]


def test_summarize_counts_and_points():
    recs = _recs(2)
    recs.append(MemberRecord(email="bad@x.com", failure="wrong_password"))
    s = output.summarize(recs)
    assert s["total"] == 3 and s["ok"] == 2 and s["failed"] == 1
    assert s["failure_reasons"] == {"wrong_password": 1}
    assert s["points_total"] == sum(r.points for r in recs[:2])


def test_print_summary(capsys):
    output.print_summary(_recs(1))
    out = capsys.readouterr().out
    assert "run summary" in out and "collected: 1" in out


def test_push_posts_each_record(http_server):
    base, srv = http_server
    srv.routes["/"] = (200, '{"ok":true}', "application/json")
    n = asyncio.run(output.push(_recs(3), base + "/"))
    assert n == 3
    assert len(srv.post_bodies) == 3
    body = json.loads(srv.post_bodies[0][1])
    assert body["email"] == "user0@example.com"


def test_push_counts_only_accepted(http_server):
    base, srv = http_server
    srv.routes["/"] = (500, "err", "text/plain")
    assert asyncio.run(output.push(_recs(2), base + "/")) == 0


def test_push_mixed_accept(http_server):
    base, srv = http_server
    srv.routes["/"] = (200, "ok", "application/json")
    assert asyncio.run(output.push(_recs(1), base + "/")) == 1
