"""Primary solver: Camoufox browser (real rotating fingerprint + humanized cursor).

Why this is the primary "own solve": plain Chrome presents ONE constant device fingerprint,
which Akamai flags once it appears from many residential IPs. Camoufox injects a genuinely
different device per launch (canvas / WebGL / fonts / hardwareConcurrency / OS) and moves the
cursor like a human, so every login looks like a new real Canadian visitor. It drives the
known flow and, on success, HARVESTS the dashboard's own member API responses - so we never
have to hard-code member endpoints (they are read straight off the authenticated session).

Outcome classification is strict for account safety:
  * "Access Denied" (edgesuite)      -> CHALLENGE_BLOCKED  (retryable on a fresh identity)
  * AUTH-3001                        -> WRONG_PASSWORD      (NEVER retried)
  * MFA / locked prompts             -> MFA_REQUIRED / ACCOUNT_LOCKED
  * redirect off /login to the app   -> success, then harvest
"""
from __future__ import annotations

import asyncio
import json
import re

from camoufox.async_api import AsyncCamoufox

from ..models import Account
from ..solver import ChallengeSolver, Session, register
from ..safety import browser_opts

API_HOSTS = ("pcid.ca", "pcoptimum.ca", "loblaw")
SIGNIN_RE = re.compile(r"^\s*sign ?in\s*$", re.I)


def _parse_proxy(cfg: dict, life: int, sess: str) -> dict | None:
    """Fresh sticky-session exit per account. "none"/missing = DIRECT (BRIEF §7 baseline) ->
    None, which camoufox treats as no proxy."""
    raw = cfg.get("ca")
    if not raw or raw == "none":
        return None
    up = raw.format(life=life, sess=sess)
    m = re.match(r"https?://([^:]+):([^@]+)@(.+)", up)
    user, pwd, hostport = m.groups()
    return {"server": f"http://{hostport}", "username": user, "password": pwd}


@register("camoufox")
class CamoufoxSolver(ChallengeSolver):

    async def authenticate(self, account: Account) -> Session:
        from ..safety import new_identity_session
        s = Session(account=account, solver="camoufox")
        cfg = self.settings["proxies"]
        life = int(self.settings.get("proxy_life_minutes", 10))
        proxy = _parse_proxy(cfg, life, new_identity_session())
        # On a headless Linux fleet node camoufox must use its "virtual" (Xvfb) mode -
        # a real headful display mints far more reliably than headless=True. Pass the
        # string through untouched; otherwise coerce to bool (Windows stays headless).
        _hv = self.settings.get("headless", True)
        headless = _hv if isinstance(_hv, str) else bool(_hv)

        captured: list[dict] = []          # api JSON payloads
        login_result = {"status": None, "body": ""}

        try:
            _opts = browser_opts(self.settings)
            async with AsyncCamoufox(headless=headless, os=_opts["os"], humanize=True,
                                     geoip=_opts["geoip"], locale="en-CA", proxy=proxy) as browser:
                page = await browser.new_page()

                # Optional bandwidth control (the main cost lever at 10k/day): drop heavy,
                # non-functional resources and third-party analytics - but NEVER the Akamai
                # scripts (the sensor needs them) or the app JS / API calls. Off by default
                # because a login that loads no images is marginally less human.
                if self.settings.get("block_assets"):
                    THIRD_PARTY = ("google", "facebook", "doubleclick", "googletagmanager",
                                   "maps.googleapis", "sentry", "snowplow", "sp.pcid.ca")
                    KEEP = ("akam", "techlab-cdn", "aksb", "pcid.ca", "pcoptimum", "loblaw")

                    async def route(r):
                        try:
                            req = r.request
                            u = req.url
                            if req.resource_type in ("image", "media", "font"):
                                return await r.abort()
                            if any(t in u for t in THIRD_PARTY) and not any(k in u for k in KEEP):
                                return await r.abort()
                            await r.continue_()
                        except Exception:
                            try:
                                await r.continue_()
                            except Exception:
                                pass
                    await page.route("**/*", route)

                async def on_resp(resp):
                    try:
                        u = resp.url
                        if not any(h in u for h in API_HOSTS):
                            return
                        if "accounts.pcid.ca/login" in u and resp.request.method == "POST":
                            login_result["status"] = resp.status
                            try:
                                login_result["body"] = (await resp.text())[:400]
                            except Exception:
                                pass
                            return
                        if resp.request.resource_type in ("xhr", "fetch"):
                            ct = (resp.headers or {}).get("content-type", "")
                            if "json" in ct:
                                try:
                                    captured.append({"url": u, "json": await resp.json()})
                                except Exception:
                                    pass
                    except Exception:
                        pass
                page.on("response", lambda r: asyncio.create_task(on_resp(r)))

                if not await self._drive_login(page, account):
                    s.failure = Session.CHALLENGE_BLOCKED
                    s.flags["detail"] = "login form never reached"
                    return s

                await page.wait_for_timeout(15000)   # let the post-login flow run
                final = page.url

                # --- classify outcome ---
                body = login_result["body"] or ""
                low = body.lower()
                body_ns = low.replace(" ", "")
                # SUCCESS = a /login 200 carrying an OAuth code + kmsiToken (the JSON field
                # "mfaEnrolmentRequired":false), or a redirect off /login. Detect it explicitly so
                # the literal substring "mfa" inside "mfaEnrolmentRequired":false is NOT read as an
                # MFA challenge (that false positive marks a SUCCESSFUL login terminal).
                login_ok = ("code=" in body) or ('"kmsitoken"' in body_ns) or (
                    "accounts.pcid.ca/login" not in final and "Access Denied" not in body)
                if "Access Denied" in body or login_result["status"] == 403:
                    s.failure = Session.CHALLENGE_BLOCKED
                    return s
                if "AUTH-3001" in body or "incorrect user name or password" in low:
                    s.failure = Session.WRONG_PASSWORD
                    return s
                if not login_ok and ('"mfaenrolmentrequired":true' in body_ns or "mandatory2fa" in body_ns
                                     or "enter the verification code" in low or "one-time passcode" in low):
                    s.failure = Session.MFA_REQUIRED
                    return s
                if not login_ok and ("locked" in low or "too many" in low):
                    s.failure = Session.ACCOUNT_LOCKED
                    return s

                if not login_ok and "accounts.pcid.ca/login" in final:
                    # still on the login page with no known error -> treat as blocked/unknown
                    s.failure = Session.CHALLENGE_BLOCKED
                    s.flags["detail"] = f"still on /login (status {login_result['status']})"
                    return s

                # --- success: harvest the member data the dashboard fetched ---
                await self._harvest(page)
                await page.wait_for_timeout(3000)
                s.ok = True
                s.payloads = [c["json"] for c in captured if isinstance(c.get("json"), dict)]
                s.access_token = self._find_token(captured)
                # pcid = the OAuth id_token `sub`; decode any JWT in the captured token responses
                sub = self._find_sub(captured)
                if sub:
                    s.payloads.append({"pcid": sub, "sub": sub})
                # Optional audit dump: every captured API response (url + json), for endpoint
                # mapping or a client deliverable. Gated by env so production stays quiet.
                import os as _os
                _dd = _os.environ.get("PCO_DUMP_DIR")
                if _dd:
                    try:
                        _os.makedirs(_dd, exist_ok=True)
                        _safe = account.email.replace("@", "_at_").replace("/", "_")
                        with open(_os.path.join(_dd, f"{_safe}_payloads.json"), "w",
                                  encoding="utf-8") as _f:
                            json.dump(captured, _f, ensure_ascii=False, indent=1)
                    except Exception:
                        pass
                try:
                    s.cookies = {c["name"]: c["value"] for c in await page.context.cookies()}
                except Exception:
                    pass
                return s
        except Exception as e:
            s.failure = Session.NETWORK
            s.flags["exception"] = f"{type(e).__name__}: {str(e)[:160]}"
            return s

    async def _drive_login(self, page, account: Account) -> bool:
        await page.goto("https://www.pcoptimum.ca/", wait_until="domcontentloaded", timeout=90000)
        await page.wait_for_timeout(3500)
        try:
            await page.click("#onetrust-accept-btn-handler", timeout=5000)
        except Exception:
            pass
        # reach the form (homepage Sign in -> accounts.pcid.ca/login)
        for _ in range(25):
            if await page.query_selector("#email"):
                break
            try:
                await page.get_by_role("link", name=SIGNIN_RE).first.click(timeout=3000)
            except Exception:
                pass
            await page.wait_for_timeout(1500)
        if not await page.query_selector("#email"):
            return False
        await page.wait_for_timeout(1200)
        # fill with real keystrokes; humanize moves the cursor between fields
        await page.locator("#email").click()
        await page.keyboard.type(account.email, delay=90)
        await page.wait_for_timeout(400)
        await page.locator("#password").click()
        await page.keyboard.type(account.password, delay=90)
        await page.wait_for_timeout(600)
        try:
            await page.get_by_role("button", name=SIGNIN_RE).first.click(timeout=6000)
        except Exception:
            await page.keyboard.press("Enter")
        return True

    async def _harvest(self, page) -> None:
        """Nudge the authenticated app to fetch every member object (points/profile/card).

        The loyalty dashboard fetches points/card a beat AFTER it paints (the member
        bootstrap `members-api/v1/member/sitrep` fires first), so a short 2.5s dwell caught
        only the member object. We now let each route reach network-idle and dwell longer so
        the sibling calls (points/card/profile) fire and get captured by on_resp."""
        for path in ("/dashboard", "/en/dashboard", "/account/profile", "/account",
                     "/en/account", "/points", "/wallet"):
            try:
                await page.goto(f"https://www.pcoptimum.ca{path}", wait_until="domcontentloaded", timeout=30000)
                try:
                    await page.wait_for_load_state("networkidle", timeout=12000)
                except Exception:
                    pass
                await page.wait_for_timeout(4000)
            except Exception:
                continue

    @staticmethod
    def _find_token(captured: list[dict]) -> str | None:
        for c in captured:
            j = c.get("json")
            if isinstance(j, dict):
                for k in ("access_token", "accessToken", "token"):
                    if isinstance(j.get(k), str) and len(j[k]) > 20:
                        return j[k]
        return None

    @staticmethod
    def _find_sub(captured: list[dict]) -> str | None:
        """Decode the `sub` claim (the PC id account UUID) from any JWT in the token responses."""
        import base64
        import json as _json

        def jwt_sub(tok: str) -> str | None:
            try:
                payload = tok.split(".")[1]
                payload += "=" * (-len(payload) % 4)
                claims = _json.loads(base64.urlsafe_b64decode(payload))
                return claims.get("sub")
            except Exception:
                return None

        for c in captured:
            j = c.get("json")
            if isinstance(j, dict):
                for k in ("id_token", "access_token", "accessToken"):
                    v = j.get(k)
                    if isinstance(v, str) and v.count(".") == 2:
                        sub = jwt_sub(v)
                        if sub:
                            return sub
        return None
