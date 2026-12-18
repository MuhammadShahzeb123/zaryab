"""Crash-safe progress + resume for a collection run.

A run APPENDS every completed account's record to output/<label>.progress.jsonl as it
finishes (flushed per record), so a crash loses at most the handful of accounts in flight.
On restart the same label RESUMES: an account that already reached a TERMINAL outcome is
skipped and never logged in again.

  * ok (collected)                 -> skip  (don't re-pull, don't re-expose a done account)
  * wrong_password / mfa / locked  -> skip  (CRITICAL: re-submitting a password is exactly
                                      what locks an account; a credential verdict is FINAL)
  * challenge_blocked / network    -> NOT terminal: retried on the next run (infra, safe)
  * nothing logged yet             -> processed normally

Resume is therefore safe by construction: it can only ever REDUCE the number of logins, and
it never repeats a login against an account that already received a credential answer. The
same progress file is the authoritative output source at the end of the run (latest record
per email wins), so a resumed run's final output is complete across all its segments.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .models import MemberRecord
from .solver import Session

# Same output root as core.output (honours ZARYAB_OUT_DIR so tests and deployments
# can relocate it); keep the two in sync.
OUT_DIR = Path(os.environ.get("ZARYAB_OUT_DIR") or (Path(__file__).resolve().parent.parent / "output"))

# A credential verdict is final - re-attempting it risks the lockout the client must not hit.
TERMINAL_FAILURES = {Session.WRONG_PASSWORD, Session.MFA_REQUIRED, Session.ACCOUNT_LOCKED}


def is_terminal(ok: bool, failure: str | None) -> bool:
    """True if this outcome must never be retried (success, or a credential verdict)."""
    return bool(ok) or (failure in TERMINAL_FAILURES)


class Checkpoint:
    """Append-per-account progress log that doubles as the resume source and final output.

    Open it before the run, call `should_skip(email)` to honour resume, `record(rec)` as each
    account completes (durably flushed), then `close()` and `final_records()` at the end.
    """

    def __init__(self, label: str, resume: bool = True):
        OUT_DIR.mkdir(exist_ok=True)
        self.path = OUT_DIR / f"{label}.progress.jsonl"
        self.resume = resume
        self._done_emails: set[str] = set()   # emails that are already terminal (skip on resume)
        if resume and self.path.exists():
            self._load_done()
        # line-buffered append; every record() is flushed so a crash keeps what completed
        self._fh = self.path.open("a", encoding="utf-8")

    def _load_done(self) -> None:
        for line in self._read_lines():
            d = line
            email = d.get("email")
            if email and is_terminal(d.get("ok", False), d.get("failure")):
                self._done_emails.add(email)

    def _read_lines(self) -> list[dict]:
        out: list[dict] = []
        try:
            text = self.path.read_text(encoding="utf-8")
        except Exception:
            return out
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                continue
        return out

    @property
    def resumed_count(self) -> int:
        return len(self._done_emails)

    def should_skip(self, email: str) -> bool:
        return self.resume and email in self._done_emails

    def record(self, rec: MemberRecord) -> None:
        """Durably append one completed account's record."""
        try:
            self._fh.write(rec.to_json() + "\n")
            self._fh.flush()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass

    def final_records(self) -> list[dict]:
        """The authoritative set after the run: the latest record per email across the whole
        progress file (this run appended to any prior segments). Call AFTER close()."""
        latest: dict[str, dict] = {}
        for d in self._read_lines():
            email = d.get("email")
            if email:
                latest[email] = d          # last line for an email wins
        return list(latest.values())
