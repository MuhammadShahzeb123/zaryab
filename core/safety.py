"""Account-safety and rate-limiting controls.

The client's stated priorities: stability, reliability, and - above all - NO account lockouts
or password-reset events. The rules here encode that:

  * ONE authentication attempt per account per run for a credential failure. AUTH-3001
    (wrong password) is NEVER retried - repeated wrong-password attempts are exactly what
    locks an account. Only INFRASTRUCTURE failures (Akamai block, network) are retried, and
    only on a fresh identity/IP, never by resubmitting the same credentials in a hot loop.
  * A global concurrency cap and a smoothed request rate, so we never spike PC id's edge.
  * A fresh egress identity (proxy session) per account, so one account's bad luck never
    tars the next and so no single IP shows a burst of logins.
  * A circuit breaker: if Akamai blocks many accounts in a row, PAUSE (the velocity flag we
    actually hit) instead of digging the hole deeper.
"""
from __future__ import annotations

import asyncio
import random
import string
import time


class RateLimiter:
    """Smooths starts to <= `rate_per_min` and caps concurrency at `max_concurrent`."""

    def __init__(self, rate_per_min: float, max_concurrent: int):
        self.min_interval = 60.0 / rate_per_min if rate_per_min > 0 else 0.0
        self.sem = asyncio.Semaphore(max_concurrent)
        self._last = 0.0
        self._lock = asyncio.Lock()

    async def __aenter__(self):
        await self.sem.acquire()
        async with self._lock:
            wait = self._last + self.min_interval - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()
        return self

    async def __aexit__(self, *exc):
        self.sem.release()


class CircuitBreaker:
    """Trips after `threshold` consecutive infrastructure (challenge) blocks, forcing a cool-off.

    This is the direct lesson from the velocity block we hit: hammering a flagged proxy space
    makes it worse. When too many logins are denied in a row, the breaker opens and the
    collector pauses for `cooloff_s` before trying again.
    """

    def __init__(self, threshold: int = 8, cooloff_s: int = 1800):
        self.threshold = threshold
        self.cooloff_s = cooloff_s
        self._fails = 0
        self._open_until = 0.0

    def record(self, blocked: bool):
        if blocked:
            self._fails += 1
            if self._fails >= self.threshold:
                self._open_until = time.monotonic() + self.cooloff_s
                self._fails = 0
        else:
            self._fails = 0

    async def wait_if_open(self):
        now = time.monotonic()
        if now < self._open_until:
            await asyncio.sleep(self._open_until - now)


def new_identity_session() -> str:
    """A fresh proxy session id -> a fresh residential exit IP per account."""
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def proxy_url(cfg: dict, life_minutes: int = 10) -> str:
    """Build a Canadian residential proxy URL with a brand-new sticky session (fresh IP).
    A "none"/missing 'ca' value = direct egress -> returns "none" (see build_session)."""
    raw = cfg.get("ca")
    if not raw or raw == "none":
        return "none"
    return raw.format(life=life_minutes, sess=new_identity_session())


def should_retry(failure: str | None, attempt: int, max_attempts: int) -> bool:
    """Only retry INFRASTRUCTURE failures, and only within the attempt budget. A credential
    verdict (wrong password / MFA / locked) is final - retrying risks a lockout."""
    from .solver import Session
    if failure is None:
        return False
    return failure in Session.RETRYABLE and attempt < max_attempts


def browser_opts(settings: dict) -> dict:
    """Browser identity knobs for every camoufox launch (settings-driven, so A/B is a
    config change, not a code change).

    Defaults preserve the historical production behaviour (Windows identity, geoip on).
    The two A/B levers come from BRIEF.md §7 untried controls:
      * browser_os="linux"  -> a COHERENT linux identity on a linux host instead of the
        Windows-on-software-GL tell (camoufox spoofs GL as native for the chosen os).
      * geoip=false         -> launch WITHOUT auto-granting geolocation from the exit IP.

    Precedence: env (PCO_BROWSER_OS / PCO_GEOIP) > per-solver section > top-level setting
    > default. The env overrides let the operator A/B a single launch (probe or run)
    without editing config/settings.json."""
    import os
    bt = settings.get("btrimmed", {}) or {}
    os_name = (os.environ.get("PCO_BROWSER_OS")
               or bt.get("browser_os") or settings.get("browser_os") or "windows")
    geoip = (os.environ.get("PCO_GEOIP")
             or bt.get("geoip", settings.get("geoip", True)))
    if isinstance(geoip, str):
        geoip = geoip.lower() not in ("0", "false", "no", "off")
    return {"os": str(os_name), "geoip": bool(geoip)}
