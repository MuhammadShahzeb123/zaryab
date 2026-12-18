"""The collector: run every account through a solver safely and emit the member records.

Flow per account (all governed by core.safety):
  rate-limit  ->  circuit-breaker gate  ->  solver.authenticate (fresh identity)
    * success                  -> assemble the record from the harvested payloads
                                  (or, for a token-only solver, fetch via member_api)
    * CHALLENGE_BLOCKED/network -> retry on a fresh identity, optionally the fallback solver
    * WRONG_PASSWORD/MFA/locked -> STOP for this account (never retried; lockout-safe)

Concurrency is capped and the request rate smoothed; a run of consecutive Akamai blocks trips
the breaker and pauses, because hammering a flagged proxy space is what got us blocked.
"""
from __future__ import annotations

import asyncio
from typing import Awaitable, Callable

from .models import Account, MemberRecord, assemble_record
from .safety import CircuitBreaker, RateLimiter, should_retry
from .solver import Session, get_solver

# Called with each account's finished record, as it finishes (for durable checkpointing /
# live progress). It must not raise; the collector swallows any error from it.
OnRecord = Callable[[MemberRecord], None]


class RunControl:
    """Cooperative pause/resume/stop for a run. Workers check it BETWEEN accounts, so an
    in-flight account always finishes to completion - a login is never interrupted mid-flight,
    which keeps it lockout-safe. `stop` ends the run after the in-flight accounts settle."""

    def __init__(self) -> None:
        self._resume = asyncio.Event()
        self._resume.set()          # set == running; cleared == paused
        self.stopped = False

    @property
    def paused(self) -> bool:
        return not self._resume.is_set()

    def pause(self) -> None:
        self._resume.clear()

    def resume(self) -> None:
        self._resume.set()

    def stop(self) -> None:
        self.stopped = True
        self._resume.set()          # release any paused workers so they see `stopped` and exit

    async def wait_if_paused(self) -> None:
        await self._resume.wait()


class FileControl:
    """Control a run from OUTSIDE the process via a one-word control file containing
    "run" | "pause" | "stop", so a supervisor (the API) that spawned run.py can pause /
    resume / stop it. Same between-accounts contract as RunControl - an in-flight account
    always finishes before the run pauses or stops (lockout-safe)."""

    def __init__(self, path: str) -> None:
        from pathlib import Path
        self._path = Path(path)

    def _state(self) -> str:
        try:
            return self._path.read_text(encoding="utf-8").strip() or "run"
        except Exception:
            return "run"

    @property
    def stopped(self) -> bool:
        return self._state() == "stop"

    async def wait_if_paused(self) -> None:
        while self._state() == "pause":
            await asyncio.sleep(0.4)
            if self._state() == "stop":
                return


class Collector:
    def __init__(self, settings: dict):
        self.settings = settings
        self.max_concurrent = max(1, int(settings.get("max_concurrent", 4)))
        self.rate = RateLimiter(settings.get("rate_per_min", 30), self.max_concurrent)
        self.breaker = CircuitBreaker(settings.get("breaker_threshold", 8),
                                      settings.get("breaker_cooloff_s", 1800))
        self.max_attempts = settings.get("max_attempts_per_account", 3)
        # Per-ATTEMPT wall-clock ceiling: a wedged browser / hung proxy is abandoned (as a
        # retryable network error) so it can never pin a worker slot for the whole run.
        self.attempt_timeout = float(settings.get("account_attempt_timeout_s", 180))
        self.primary = settings.get("solver", "camoufox")
        self.fallback = settings.get("fallback_solver")  # e.g. "thirdparty"; may be None
        # The mock solver is a self-contained validation tool (tests / pipeline checks).
        # It must not fall back to a REAL browser solver - that would launch camoufox
        # (a full browser, per attempt) in the middle of a mock run and blow the budget.
        if self.primary == "mock":
            self.fallback = None
        self._solvers: dict[str, object] = {}

    def _solver(self, name: str):
        if name not in self._solvers:
            self._solvers[name] = get_solver(name, self.settings)
        return self._solvers[name]

    async def _authenticate(self, account: Account) -> Session:
        """One account: try the primary solver with retries on infra failures, then the
        fallback once. Credential verdicts are returned immediately (no retry)."""
        order = [self.primary] + ([self.fallback] if self.fallback else [])
        last: Session | None = None
        for solver_name in order:
            solver = self._solver(solver_name)
            for attempt in range(1, self.max_attempts + 1):
                await self.breaker.wait_if_open()
                async with self.rate:
                    try:
                        session = await asyncio.wait_for(solver.authenticate(account),
                                                         self.attempt_timeout)
                    except asyncio.TimeoutError:
                        session = Session(account=account, solver=solver_name)
                        session.failure = Session.NETWORK
                        session.flags["detail"] = f"attempt timeout >{self.attempt_timeout:.0f}s"
                    except Exception as e:  # a solver must not raise, but never trust that at scale
                        session = Session(account=account, solver=solver_name)
                        session.failure = Session.NETWORK
                        session.flags["exception"] = f"{type(e).__name__}: {str(e)[:140]}"
                last = session
                self.breaker.record(session.failure == Session.CHALLENGE_BLOCKED)
                if session.ok:
                    return session
                if session.failure not in Session.RETRYABLE:
                    return session  # credential verdict - stop, do not try fallback either
                if not should_retry(session.failure, attempt, self.max_attempts):
                    break           # exhausted retries for this solver -> try fallback
        return last

    async def collect_one(self, account: Account) -> MemberRecord:
        try:
            session = await self._authenticate(account)
        except Exception as e:
            rec = MemberRecord(email=account.email)
            rec.failure = f"unhandled: {type(e).__name__}: {str(e)[:120]}"
            return rec

        if not session.ok:
            rec = MemberRecord(email=account.email, solver=session.solver)
            rec.failure = session.failure
            if session.flags.get("detail"):
                rec.raw["detail"] = session.flags["detail"]
            if session.flags:
                rec.frozen = session.flags.get("frozen")
                rec.mfaEnabled = session.flags.get("mfa")
            return rec

        payloads = session.payloads
        if not payloads and session.access_token:
            from . import member_api
            payloads = await member_api.fetch(session, self.settings)
        rec = assemble_record(account.email, payloads, solver=session.solver)
        return rec

    async def run(self, accounts: list[Account], on_record: OnRecord | None = None,
                  skip: set[str] | None = None,
                  control: "RunControl | None" = None) -> list[MemberRecord]:
        """Process `accounts` through a bounded pool of `max_concurrent` workers draining a
        queue (so 10k accounts never spawn 10k tasks at once, and memory stays flat).

        `skip` is a set of emails already terminal in a prior/resumed run - never re-processed.
        `on_record(rec)` fires as each account finishes, for durable checkpointing + progress;
        it runs inline on the event loop, so it must be quick and must not raise.
        """
        skip = skip or set()
        todo = [a for a in accounts if a.email not in skip]
        results: list[MemberRecord] = []
        if not todo:
            return results

        queue: asyncio.Queue[Account] = asyncio.Queue()
        for a in todo:
            queue.put_nowait(a)

        async def worker() -> None:
            while True:
                if control is not None:
                    if control.stopped:
                        return
                    await control.wait_if_paused()   # block here while paused
                    if control.stopped:
                        return
                try:
                    account = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    rec = await self.collect_one(account)   # collect_one never raises
                finally:
                    queue.task_done()
                results.append(rec)
                if on_record is not None:
                    try:
                        on_record(rec)
                    except Exception:
                        pass

        workers = [asyncio.create_task(worker()) for _ in range(self.max_concurrent)]
        await asyncio.gather(*workers)
        return results

    async def close(self):
        for s in self._solvers.values():
            try:
                await s.close()
            except Exception:
                pass
