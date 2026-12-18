"""Tests for core.checkpoint: crash-safe progress + resume. The resume rule is the account-
safety heart of the system: terminal outcomes (ok / wrong_password / mfa / locked) are never
re-processed; infra outcomes (challenge_blocked / network) are retried on the next run."""
from __future__ import annotations

import json

from core.checkpoint import Checkpoint, is_terminal
from core.models import MemberRecord
from core.solver import Session


def _rec(email: str, ok: bool = False, failure: str | None = None) -> MemberRecord:
    return MemberRecord(email=email, ok=ok, failure=failure)


def test_is_terminal_rule():
    assert is_terminal(True, None) is True
    assert is_terminal(False, Session.WRONG_PASSWORD) is True
    assert is_terminal(False, Session.MFA_REQUIRED) is True
    assert is_terminal(False, Session.ACCOUNT_LOCKED) is True
    assert is_terminal(False, Session.CHALLENGE_BLOCKED) is False
    assert is_terminal(False, Session.NETWORK) is False
    assert is_terminal(False, None) is False


def test_record_appends_durable_lines(out_dir):
    label = "ckpt-app"
    ck = Checkpoint(label, resume=False)
    ck.record(_rec("a@x.com", ok=True))
    ck.record(_rec("b@x.com", failure=Session.WRONG_PASSWORD))
    ck.close()
    lines = [json.loads(l) for l in out_dir.joinpath(f"{label}.progress.jsonl").read_text().splitlines() if l.strip()]
    assert len(lines) == 2
    assert lines[0]["ok"] is True and lines[1]["failure"] == "wrong_password"


def test_resume_skips_terminal_only(out_dir):
    label = "ckpt-res"
    ck = Checkpoint(label, resume=False)
    ck.record(_rec("ok@x.com", ok=True))
    ck.record(_rec("wrong@x.com", failure=Session.WRONG_PASSWORD))
    ck.record(_rec("mfa@x.com", failure=Session.MFA_REQUIRED))
    ck.record(_rec("locked@x.com", failure=Session.ACCOUNT_LOCKED))
    ck.record(_rec("blocked@x.com", failure=Session.CHALLENGE_BLOCKED))
    ck.record(_rec("net@x.com", failure=Session.NETWORK))
    ck.close()

    ck2 = Checkpoint(label, resume=True)
    try:
        assert ck2.resumed_count == 4
        assert ck2.should_skip("ok@x.com") is True
        assert ck2.should_skip("wrong@x.com") is True
        assert ck2.should_skip("mfa@x.com") is True
        assert ck2.should_skip("locked@x.com") is True
        # infra outcomes are NOT terminal - retried next run (safe: no credential resubmit)
        assert ck2.should_skip("blocked@x.com") is False
        assert ck2.should_skip("net@x.com") is False
        # new accounts always processed
        assert ck2.should_skip("new@x.com") is False
    finally:
        ck2.close()


def test_resume_false_ignores_prior_state(out_dir):
    label = "ckpt-nores"
    ck = Checkpoint(label, resume=False)
    ck.record(_rec("a@x.com", ok=True))
    ck.close()
    ck2 = Checkpoint(label, resume=False)
    try:
        assert ck2.resumed_count == 0
        assert ck2.should_skip("a@x.com") is False
    finally:
        ck2.close()


def test_final_records_latest_wins(out_dir):
    label = "ckpt-final"
    ck = Checkpoint(label, resume=False)
    ck.record(_rec("c@x.com", failure=Session.CHALLENGE_BLOCKED))   # first segment: blocked
    ck.record(_rec("a@x.com", ok=True))
    ck.close()
    # resumed run: the blocked account now succeeds (latest line must win)
    ck2 = Checkpoint(label, resume=False)
    ck2.record(_rec("c@x.com", ok=True, failure=None))
    ck2.close()
    recs = {d["email"]: d for d in ck2.final_records()}
    assert set(recs) == {"a@x.com", "c@x.com"}
    assert recs["c@x.com"]["ok"] is True
    assert recs["a@x.com"]["ok"] is True


def test_malformed_lines_are_tolerated(out_dir):
    label = "ckpt-junk"
    p = out_dir / f"{label}.progress.jsonl"
    p.write_text('{"email":"a@x.com","ok":true}\n{not json}\n\n{"email":"b@x.com","failure":"wrong_password"}\n')
    ck = Checkpoint(label, resume=True)
    try:
        assert ck.resumed_count == 2
    finally:
        ck.close()
