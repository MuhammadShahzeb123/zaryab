"""Future solver: fully request-based OWN solve (no browser) - the cheap path for scale.

This is the cost-optimised endgame and the swap target once the Akamai sensor is generated in
code. It revives the prior working build (D:\\Python C\\PcOptimum_login\\bogdan_tls_dynamic_oauth.py)
but on a CURRENT browser TLS profile (it impersonated Chrome 110 - far too old now) and with a
real, validated `_abck` instead of a synthetic one. The login flow is identical to the one in
thirdparty_solver's docstring; the only difference is that the Akamai sensor is generated HERE
rather than delegated to a vendor:

  * curl_cffi with a current Chrome impersonation (TLS/H2 fingerprint),
  * GET the sensor script from p11.techlab-cdn.com / accounts.pcid.ca/akam/13/...,
  * generate + POST sensor data to /akam/13/pixel_* until `_abck` validates
    (2nd ~-field flips off -1), replaying the real browser's sensor shape,
  * then scrape the server-minted loginCtx and run httponly -> login -> token -> member.

At 10k accounts/day this is ~10-50x cheaper than a browser per account (no CPU-heavy render,
tiny bandwidth), which is why it is the production target. Until the sensor generator is built
and verified, this returns CHALLENGE_BLOCKED so the collector uses the browser solver instead.
"""
from __future__ import annotations

from ..models import Account
from ..solver import ChallengeSolver, Session, register


@register("request_based")
class RequestBasedSolver(ChallengeSolver):

    async def authenticate(self, account: Account) -> Session:
        s = Session(account=account, solver="request_based")
        s.failure = Session.CHALLENGE_BLOCKED
        s.flags["detail"] = "request-based sensor generator not yet built; use the browser solver"
        return s
