"""Fetch the member objects over HTTP with a Bearer token (for token-only solvers).

The browser solver harvests the member JSON directly, so this is only used by request-based
solvers that return an access_token but no payloads. The endpoints are CONFIG-DRIVEN
(settings["member_endpoints"]): the live capture (recon/validated_login_capture.json, produced
by the retry loop) lists the exact authenticated GETs, which are pasted into settings. Until
then, a best-known candidate list is tried and whatever returns valid JSON is kept - the data
model matches fields by name, so extra/!200 responses are simply ignored.
"""
from __future__ import annotations

import asyncio

# Best-known host for the member objects (confirmed in the prior build's references). Exact
# paths are filled from the capture; these candidates let it work before that.
DEFAULT_ENDPOINTS = [
    "https://api.pcoptimum.ca/loyalty/members-api/v1/member/sitrep",
    "https://api.pcoptimum.ca/loyalty/members-api/v1/member",
    "https://api.pcoptimum.ca/loyalty/members-api/v1/member/profile",
    "https://api.pcoptimum.ca/loyalty/members-api/v1/member/card",
    "https://api.pcoptimum.ca/loyalty/members-api/v1/member/points",
]


async def fetch(session, settings: dict) -> list[dict]:
    """Return the member JSON payloads for an authenticated (token-bearing) session."""
    try:
        from curl_cffi.requests import AsyncSession
    except Exception:
        return []

    endpoints = settings.get("member_endpoints") or DEFAULT_ENDPOINTS
    headers = {
        "authorization": f"Bearer {session.access_token}",
        "accept": "application/json",
        "accept-language": "en-CA,en;q=0.9",
        "origin": "https://www.pcoptimum.ca",
        "referer": "https://www.pcoptimum.ca/",
    }
    payloads: list[dict] = []

    async with AsyncSession(impersonate="chrome", headers=headers) as http:
        async def one(url):
            try:
                r = await http.get(url, timeout=30)
                if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
                    payloads.append(r.json())
            except Exception:
                pass
        await asyncio.gather(*(one(u) for u in endpoints))
    return payloads
