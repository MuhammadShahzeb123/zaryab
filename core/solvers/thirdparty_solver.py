"""Fallback solver: a third-party Akamai solver + a request-based PC id login.

This is the client's "swap in a third-party solver" slot. The anti-bot part (producing a
VALIDATED Akamai session for accounts.pcid.ca) is delegated to an external service through a
small adapter; everything else - the OAuth login, the token exchange, the member calls - is
plain HTTP here, so it is cheap and needs no browser.

Shape of the request-based login (mapped from the recon + the prior working build):
  1. GET  accounts.pcid.ca/oauth2/v1/authorize?...     (fresh PKCE/state/nonce)  -> login page
     - scrape the SERVER-MINTED loginCtx out of __NEXT_DATA__.props.loginCtx
  2. POST accounts.pcid.ca/httponly   {loginCtx}       (session context)
  3. POST accounts.pcid.ca/login      {email, password, loginCtx}  -> 302 with ?code=...
  4. POST accounts.pcid.ca/oauth2/v1/token  {grant_type, code, code_verifier, client_id, ...}
     -> {access_token, refresh_token, expires_in}
  5. GET  the member / profile / card / points objects with  Authorization: Bearer <token>

Steps 1-3 require a validated `_abck` (and the matching sensor posts). That is exactly what
`AkamaiSolverClient` must provide. Configure it in settings -> "thirdparty": {...}. Until a
real provider is wired in, authenticate() returns a clean CHALLENGE_BLOCKED so the collector
simply falls back/retries rather than crashing.
"""
from __future__ import annotations

from ..models import Account
from ..solver import ChallengeSolver, Session, register

CLIENT_ID = "ed22f54785b74fe688011366a65ed5fb"
SCOPE = "openid api.loblaw.digitalcustomer-basic offline_access"
REDIRECT_URI = "https://pcoptimum.ca/login"


class AkamaiSolverClient:
    """Adapter to an external Akamai-solver provider. Implement `validated_cookies()` against
    whichever vendor the client chooses (they pay per solve); it must return a cookie jar whose
    `_abck` is validated for accounts.pcid.ca, plus the sensor endpoint handling if required."""

    def __init__(self, conf: dict):
        self.conf = conf
        self.endpoint = conf.get("endpoint")
        self.api_key = conf.get("api_key")

    def available(self) -> bool:
        return bool(self.endpoint and self.api_key)

    async def validated_cookies(self, proxy: str) -> dict:
        raise NotImplementedError(
            "wire AkamaiSolverClient.validated_cookies() to your chosen provider")


@register("thirdparty")
class ThirdPartySolver(ChallengeSolver):

    def __init__(self, settings: dict):
        super().__init__(settings)
        self.client = AkamaiSolverClient(settings.get("thirdparty", {}))

    async def authenticate(self, account: Account) -> Session:
        s = Session(account=account, solver="thirdparty")
        if not self.client.available():
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = "no third-party solver configured (settings.thirdparty)"
            return s
        # Real implementation (request-based, curl_cffi) goes here, using the flow in the
        # module docstring and self.client.validated_cookies() for the Akamai state.
        s.failure = Session.CHALLENGE_BLOCKED
        s.flags["detail"] = "thirdparty request-based login not yet implemented"
        return s
