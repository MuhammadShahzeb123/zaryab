"""Mock solver: a fully local, network-free stand-in for the real Akamai solvers.

It exists for three jobs:
  1. TESTING - the test suite and the end-to-end test drive the whole pipeline
     (rate limiter -> breaker -> collector -> checkpoint -> output files) with it,
     without a browser, a proxy, or the live site.
  2. VALIDATION - the operator UI offers a "simulate run" (solver=mock) so an operator
     can verify the pipeline, the output files, resume and the webhook before spending
     a residential-proxy window on real logins.
  3. FAILOVER DEMOS - settings["mock"]["verdict"] lets you inject any outcome, including
     the account-safety-critical ones (wrong_password / mfa / locked), to watch the
     collector honour the never-retry rule.

Behaviour is config-driven via settings["mock"] (all optional):
  verdict    "success" (default) | "wrong_password" | "challenge_blocked" |
             "mfa_required" | "account_locked" | "network_error" |
             "rotate" (cycles success -> challenge_blocked -> success -> ... per call,
             so a run exercises both the retry path and the success path)
  delay_s    per-account latency, default 0.02 (seconds)
  fail_every_nth_success  if set (int>0), every Nth SUCCESS instead returns
             challenge_blocked once, then succeeds on the retry (exercises retry)
  payloads   explicit list of member payloads for success (else a synthetic,
             shape-correct member set is generated from the account email)

The synthetic success payloads mirror the live capture's shapes exactly (member, profile,
sitrep, card, identities, household points/dashboard) so assemble_record() fills every
MAIN field - the same code path a real run exercises.
"""
from __future__ import annotations

import asyncio
import hashlib
import uuid

from ..models import Account
from ..solver import ChallengeSolver, Session, register


def _stable_int(seed: str, lo: int, hi: int) -> int:
    """Deterministic per-seed integer in [lo, hi] (same account -> same mock data)."""
    h = hashlib.sha256(seed.encode()).digest()
    return lo + int.from_bytes(h[:4], "big") % (hi - lo + 1)


def synthetic_payloads(email: str) -> list[dict]:
    """A shape-correct member payload set for a successful mock login.

    Values are deterministic per email (stable across resume) and match the field names
    assemble_record() matches by name. `card` uses the full APP-identity identifier while
    the physical identities carry masked last-4, exactly like the live API.
    """
    seed = email
    mid = str(_stable_int("mid" + seed, 1_000_000_000, 9_999_999_999))
    hid = "H-" + str(_stable_int("hid" + seed, 10_000_000, 99_999_999))
    full_card = "0601" + str(_stable_int("card" + seed, 100_000_000_000, 999_999_999_999))
    masked = "••••••••••••" + full_card[-4:]
    points = _stable_int("pts" + seed, 1_000, 999_999)
    local = email.split("@")[0].replace(".", " ").replace("_", " ").strip()
    name = (local[:1].upper() + local[1:]) if local else "Mock Member"
    sub = str(uuid.uuid5(uuid.NAMESPACE_URL, "pcid:" + seed))
    return [
        {"pcid": sub, "sub": sub},
        # members-api/v2/member
        {"memberId": mid, "householdId": hid, "preferredName": name,
         "memberSinceDate": "2021-06-14T00:00:00Z", "status": "ACTIVE",
         "segments": ["sdm_on"], "roles": []},
        # members-api/v1/member/profile
        {"memberId": mid, "givenName": name, "familyName": "Mock",
         "email": email, "mfaStatus": False,
         "address": {"province": "ON", "postalCode": "M5V 2T6", "city": "Toronto"}},
        # members-api/v1/member/sitrep
        {"memberId": mid, "status": "ACTIVE", "frozen": False},
        # members-api/v1/member/card
        {"memberId": mid, "type": "CARD", "status": "ACTIVE",
         "identifier": masked, "permissions": "EARNBURN"},
        # identities-api/v1/member/identities  (APP = full barcode; physical = masked)
        {"memberId": mid,
         "identities": [
             {"id": "i1", "memberId": mid, "type": "APP", "status": "ACTIVE",
              "nickname": name + "'s Phone", "identifier": full_card,
              "permissions": "EARNBURN"},
             {"id": "i2", "memberId": mid, "type": "CARD", "status": "ACTIVE",
              "identifier": masked, "permissions": "EARNBURN"},
             {"id": "i3", "memberId": mid, "type": "FOB", "status": "ACTIVE",
              "identifier": masked, "permissions": "EARN"},
         ]},
        # households-api points / dashboard
        {"balance": points, "dollarsRedeemable": round(points / 1000.0, 2),
         "lifetimeBalance": points * 3 + 12_345, "lifetimeDollarsRedeemable":
            round((points * 3 + 12_345) / 1000.0, 2)},
        {"householdId": hid, "members": 2},
    ]


@ register("mock")
class MockSolver(ChallengeSolver):
    """Config-driven stand-in. See the module docstring for the settings shape."""

    def __init__(self, settings: dict):
        super().__init__(settings)
        # config key = the registered name ("mock", or a test variant like "mock_blocked"),
        # falling back to "mock" - so each registered variant is independently configurable.
        m = settings.get(self.name) or settings.get("mock", {}) or {}
        self.verdict = m.get("verdict", "success")
        self.delay_s = float(m.get("delay_s", 0.02))
        self.payloads_override = m.get("payloads")
        self.fail_every_nth_success = int(m.get("fail_every_nth_success", 0) or 0)
        self._calls = 0
        self._successes = 0

    async def authenticate(self, account: Account) -> Session:
        self._calls += 1
        s = Session(account=account, solver=self.name)
        if self.delay_s:
            await asyncio.sleep(self.delay_s)

        verdict = self.verdict
        if verdict == "rotate":
            # alternate blocked / success so one run exercises retry + success paths
            verdict = "challenge_blocked" if self._calls % 2 else "success"
        if verdict == "success" and self.fail_every_nth_success > 0:
            if (self._successes + 1) % self.fail_every_nth_success == 0:
                verdict = "challenge_blocked"   # first try blocked; the retry succeeds

        s.flags["mock_calls"] = self._calls

        if verdict == "success":
            self._successes += 1
            s.ok = True
            s.access_token = "mock-access-" + uuid.uuid4().hex
            s.refresh_token = "mock-refresh-" + uuid.uuid4().hex
            s.payloads = (self.payloads_override if self.payloads_override
                          else synthetic_payloads(account.email))
            return s
        s.failure = {
            "wrong_password": Session.WRONG_PASSWORD,
            "challenge_blocked": Session.CHALLENGE_BLOCKED,
            "sec_cpt": Session.CHALLENGE_BLOCKED,
            "mfa_required": Session.MFA_REQUIRED,
            "account_locked": Session.ACCOUNT_LOCKED,
            "network_error": Session.NETWORK,
        }.get(verdict, Session.CHALLENGE_BLOCKED)
        if verdict == "mfa_required":
            s.flags["mfa"] = True
        return s
