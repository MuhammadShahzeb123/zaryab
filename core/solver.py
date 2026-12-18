"""The swappable challenge-solver interface.

The client's explicit requirement: a MODULAR interface where the Akamai bypass is pluggable -
our own solve as the primary, a third-party solver as a drop-in fallback, and (later) a fully
request-based solver. Everything above this layer (the collector, the output, the scheduler)
is identical regardless of which solver runs; only the class registered here changes.

A solver's single job: for a given account, get past Akamai Bot Manager AND complete the
PC id OAuth login, returning an authenticated `Session`:
  - access_token / refresh_token        (for the request-based data path), and/or
  - payloads                            (member JSON the browser already fetched), and
  - flags                               (frozen / mfa / locked, so the collector can report
                                         without hammering a locked account).

Register new backends with @register("name"); select one in config/settings.json ->
"solver": "<name>", with "fallback_solver" for automatic failover.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field

from .models import Account


@dataclass
class Session:
    account: Account
    ok: bool = False
    access_token: str | None = None
    refresh_token: str | None = None
    cookies: dict = field(default_factory=dict)
    payloads: list[dict] = field(default_factory=list)   # member JSON harvested in-session
    flags: dict = field(default_factory=dict)            # frozen / mfa / locked / ...
    failure: str | None = None                           # None on success
    solver: str = ""

    # Common, non-retryable auth outcomes the collector must NOT retry (account safety):
    WRONG_PASSWORD = "wrong_password"      # AUTH-3001 - never retry (lockout risk)
    MFA_REQUIRED = "mfa_required"
    ACCOUNT_LOCKED = "account_locked"
    # Retryable (infrastructure) outcomes - safe to retry on a fresh identity/IP:
    CHALLENGE_BLOCKED = "challenge_blocked"   # Akamai Access Denied
    NETWORK = "network_error"

    RETRYABLE = {CHALLENGE_BLOCKED, NETWORK}


class ChallengeSolver(abc.ABC):
    """Base class for every Akamai-bypass + login backend."""

    name = "base"

    def __init__(self, settings: dict):
        self.settings = settings

    @abc.abstractmethod
    async def authenticate(self, account: Account) -> Session:
        """Pass Akamai + complete the OAuth login for one account. Must never raise for an
        ordinary auth failure - return a Session with .failure set instead."""
        raise NotImplementedError

    async def close(self) -> None:
        """Release any shared resources (browser pools, http clients)."""
        return None


_REGISTRY: dict[str, type[ChallengeSolver]] = {}


def register(name: str):
    def deco(cls: type[ChallengeSolver]):
        cls.name = name
        _REGISTRY[name] = cls
        return cls
    return deco


def get_solver(name: str, settings: dict) -> ChallengeSolver:
    # import solver modules lazily so the registry is populated without import cycles
    from . import solvers  # noqa: F401
    if name not in _REGISTRY:
        raise ValueError(f"unknown solver '{name}'; available: {sorted(_REGISTRY)}")
    return _REGISTRY[name](settings)


def available() -> list[str]:
    from . import solvers  # noqa: F401
    return sorted(_REGISTRY)
