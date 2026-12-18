"""B_TRIMMED (Phase 1): the browser mints a validated Akamai jar; curl_cffi (cloned camoufox
TLS, SAME CA exit) then runs the ENTIRE OAuth - authorize -> login -> token -> member - over HTTP.

Why this shape (all proven by the decider: 4/6 clean exits cleared, _abck preserved through the
HTTP re-authorize every time):
  * The browser's only job is to reach accounts.pcid.ca/login and dwell until bmak validates
    `_abck` (field2 -1 -> 0); then it CLOSES. No post-login dwell, no in-browser harvest - that is
    the cost win over the full camoufox solver. A dummy email is typed to look human; the REAL
    password never touches the browser.
  * The validated cookie jar is carried into curl_cffi, which re-runs the OAuth with OUR PKCE
    (so we own the code_verifier for the token exchange). The validated `_abck` survives the HTTP
    re-authorize, so /login clears.
  * curl_cffi clones camoufox's exact TLS/H2 fingerprint (plain presets get #18; the clone clears)
    and egresses the SAME residential exit as the mint.
  * The HTTP half lives in core.pcid_http and is identical for Phase 2 (vendor sensor) and Phase 3
    (script-only mint) - only the jar-minting step changes.

Outcome mapping (account-safe):
  #18 / Access Denied / 428   -> CHALLENGE_BLOCKED  (collector rotates exit + re-mints)
  AUTH-3001                   -> WRONG_PASSWORD      (NEVER retried)
  MFA / locked                -> MFA_REQUIRED / ACCOUNT_LOCKED
  302/200 with ?code=         -> token exchange -> member pulls -> success
"""
from __future__ import annotations

import asyncio
import base64
import json
import random
import re
import uuid
from urllib.parse import urlparse, parse_qs

from camoufox.async_api import AsyncCamoufox
from camoufox import DefaultAddons

from ..models import Account
from ..solver import ChallengeSolver, Session, register
from ..safety import browser_opts
from .. import pcid_http as H

SIGNIN = re.compile(r"^\s*sign ?in\s*$", re.I)


def _camo_kwargs(settings: dict, camo_proxy: dict, headless) -> dict:
    """Common camoufox launch kwargs: proxy + the configurable identity knobs
    (BRIEF §7: browser_os / geoip are A/B levers, default = historical production)."""
    opts = browser_opts(settings)
    return {"headless": headless, "os": opts["os"], "humanize": True,
            "geoip": opts["geoip"], "locale": "en-CA", "proxy": camo_proxy}

# Resource types that are never needed to run bmak (the Akamai sensor) -> aborted in trimmed mode.
_TRIM_BLOCK_TYPES = {"image", "media", "font", "stylesheet"}

# NOTE on script caching (do NOT re-add): each mint loads the Akamai scripts twice (interstitial +
# /login) ~385KB, and they carry `cache-control: max-age=21600`, so caching looks tempting. It is a
# trap - bmak must execute a FRESH script fetch each time: a differential showed cross-mint caching
# drops validation to 2/5 and even same-session dedupe of the second load to 8/12, vs 11/11 uncached.
# So we fetch fresh every time; ~1MB/mint is the floor for a browser mint. camoufox's own enable_cache
# does nothing here anyway (verified).

# A fresh Firefox profile phones home on launch - and will pull its DRM/codec plugins (Widevine from
# edgedl.me.gvt1.com, OpenH264 from ciscobinary.openh264.org: ~16MB) plus update/safebrowsing/telemetry
# traffic, ALL over the residential proxy. None of it is needed to run bmak. These prefs kill the
# NETWORK side only (no plugin manager fetch, no updates, no safebrowsing lists, no telemetry, no
# remote-settings) without touching JS-visible capabilities, so the spoofed fingerprint is unchanged.
_QUIET_PREFS = {
    "media.gmp-manager.url": "data:text/plain,",
    "media.gmp-manager.updateEnabled": False,
    "media.gmp-gmpopenh264.autoupdate": False,
    "media.gmp-widevinecdm.autoupdate": False,
    "app.update.enabled": False,
    "app.update.auto": False,
    "app.update.background.enabled": False,
    "extensions.update.enabled": False,
    "extensions.update.autoUpdateDefault": False,
    "extensions.blocklist.enabled": False,
    "extensions.systemAddon.update.url": "",
    "extensions.systemAddon.update.enabled": False,
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False,
    "browser.safebrowsing.provider.google4.updateURL": "",
    "browser.safebrowsing.provider.google4.gethashURL": "",
    "browser.safebrowsing.provider.mozilla.updateURL": "",
    "toolkit.telemetry.enabled": False,
    "toolkit.telemetry.unified": False,
    "toolkit.telemetry.server": "data:,",
    "datareporting.healthreport.uploadEnabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "services.settings.server": "",
    "browser.region.network.url": "",
    "browser.region.update.enabled": False,
    "network.connectivity-service.enabled": False,
    "captivedetect.canonicalURL": "",
    "dom.push.connection.enabled": False,
}


def _abck_field2(cookies: list[dict]) -> str:
    abck = next((c["value"] for c in cookies if c["name"] == "_abck"), "")
    parts = abck.split("~")
    return parts[1] if len(parts) >= 2 else ""


def _parse_proxy(cfg: dict, life: int, sess: str) -> tuple[str, dict | None]:
    """Resolve the 'ca' proxy for this account.

    A full http(s) URL template renders {life}/{sess} into a fresh sticky-session exit.
    The literal "none" (or a missing/None value) = DIRECT egress, no proxy - the BRIEF §7
    baseline control. camo_proxy is None in that case (camoufox connects directly) and the
    proxy_url returned is "none" so build_session can skip proxying too."""
    raw = cfg.get("ca")
    if not raw or raw == "none":
        return "none", None
    up = raw.format(life=life, sess=sess)
    m = re.match(r"https?://([^:]+):([^@]+)@(.+)", up)
    user, pwd, hostport = m.groups()
    return up, {"server": f"http://{hostport}", "username": user, "password": pwd}


@register("btrimmed")
class BTrimmedSolver(ChallengeSolver):

    async def authenticate(self, account: Account) -> Session:
        from ..safety import new_identity_session
        s = Session(account=account, solver="btrimmed")
        cfg = self.settings["proxies"]
        life = int(self.settings.get("proxy_life_minutes", 10))
        proxy_url, camo_proxy = _parse_proxy(cfg, life, new_identity_session())
        bt = self.settings.get("btrimmed", {}) or {}
        ja3, akamai = bt.get("ja3"), bt.get("akamai")
        _hv = self.settings.get("headless", True)
        headless = _hv if isinstance(_hv, str) else bool(_hv)

        trimmed = bool(bt.get("trimmed"))
        # DEFAULT method (proven: in-browser /login clears 4/5 vs cold curl 0/5, and owns its own
        # native loginCtx + PKCE verifier): the browser mints the jar AND fires /httponly + /login
        # from inside the live page; curl then runs ONLY the un-gated Bearer token exchange + member
        # pulls. inbrowser_login=False restores the legacy mint-then-cold-replay path.
        inbrowser = bool(bt.get("inbrowser_login", trimmed))

        if inbrowser:
            try:
                minted = await self._mint_login_inbrowser(camo_proxy, headless, account)
            except Exception as e:
                s.failure = Session.NETWORK
                s.flags["exception"] = f"mint {type(e).__name__}: {str(e)[:140]}"
                return s
            if minted.get("err"):
                s.failure = Session.CHALLENGE_BLOCKED
                s.flags["detail"] = f"mint: {minted['err']}"
                return s
            try:
                return await asyncio.to_thread(self._token_finish, s, account, minted,
                                               proxy_url, ja3, akamai)
            except Exception as e:
                s.failure = Session.NETWORK
                s.flags["exception"] = f"finish {type(e).__name__}: {str(e)[:140]}"
                return s

        # LEGACY: browser mints the jar, curl cold-replays the whole OAuth (re-authorize for a
        # fresh ctx -> httponly -> login -> token -> member). Kept for A/B and fallback.
        try:
            minted = await (self._mint_trimmed(camo_proxy, headless) if trimmed
                            else self._mint(camo_proxy, headless))
        except Exception as e:
            s.failure = Session.NETWORK
            s.flags["exception"] = f"mint {type(e).__name__}: {str(e)[:140]}"
            return s
        if minted.get("err"):
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = f"mint: {minted['err']}"
            return s
        try:
            return await asyncio.to_thread(self._http_finish, s, account, minted,
                                           proxy_url, ja3, akamai)
        except Exception as e:
            s.failure = Session.NETWORK
            s.flags["exception"] = f"http {type(e).__name__}: {str(e)[:140]}"
            return s

    async def _mint(self, camo_proxy: dict, headless) -> dict:
        async with AsyncCamoufox(**_camo_kwargs(self.settings, camo_proxy, headless)) as b:
            pg = await b.new_page()
            try:
                await pg.goto("https://www.pcoptimum.ca/", wait_until="domcontentloaded", timeout=90000)
            except Exception as e:
                return {"err": f"goto home: {str(e)[:80]}"}
            await pg.wait_for_timeout(3000)
            try:
                await pg.click("#onetrust-accept-btn-handler", timeout=5000)
            except Exception:
                pass
            # follow Sign in to accounts.pcid.ca/login (that is where bmak validates _abck)
            for _ in range(25):
                if await pg.query_selector("#email"):
                    break
                try:
                    await pg.get_by_role("link", name=SIGNIN).first.click(timeout=3000)
                except Exception:
                    pass
                await pg.wait_for_timeout(1500)
            if not await pg.query_selector("#email"):
                return {"err": "never reached #email", "url": pg.url}
            # type a DUMMY email to look human (never the real creds); let bmak validate _abck
            try:
                await pg.locator("#email").click()
                await pg.keyboard.type(f"probe{random.randint(1000, 9999)}@example.com", delay=85)
                await pg.locator("#password").click()
                await pg.keyboard.type("Dummy123!x", delay=85)
            except Exception:
                pass
            await pg.wait_for_timeout(16000)   # field2 -1 -> 0
            ua = await pg.evaluate("navigator.userAgent")
            cks = await pg.context.cookies()
            abck = next((c["value"] for c in cks if c["name"] == "_abck"), "")
            return {"cookies": cks, "ua": ua, "url": pg.url, "abck": abck}

    async def _mint_trimmed(self, camo_proxy: dict, headless, stats: dict | None = None) -> dict:
        """TRUE B_TRIMMED (Phase 3): go straight to the authorize URL and let ONLY the Akamai
        sensor scripts run - abort the React app (/_next/), every image/css/font, and all
        cross-origin traffic. No page renders, so no form is typed; bmak is fed genuine
        behavioural signal with synthetic pointer movement, and we poll `_abck` until field2
        flips off -1. The minted jar is byte-identical in kind to the full mint (same real
        origin, same connection, genuine sensor) but at a fraction of the bytes + seconds."""
        if stats is None:
            stats = {}
        stats.setdefault("allowed", 0)
        stats.setdefault("blocked", 0)
        stats.setdefault("resp_bytes", 0)

        async def _route(route):
            try:
                req = route.request
                host = urlparse(req.url).hostname or ""
                path = urlparse(req.url).path or ""
                same = host.endswith("pcid.ca")
                block = (req.resource_type in _TRIM_BLOCK_TYPES
                         or not same                       # analytics, tag mgrs, fonts, pco assets
                         or "/_next/" in path)             # the React SPA = "the page" we trim away
                if block:
                    stats["blocked"] += 1
                    return await route.abort()
                stats["allowed"] += 1
                return await route.continue_()
            except Exception:
                try:
                    return await route.continue_()
                except Exception:
                    return

        async def _on_resp(resp):
            try:
                if (urlparse(resp.url).hostname or "").endswith("pcid.ca"):
                    cl = resp.headers.get("content-length")
                    if cl and cl.isdigit():
                        stats["resp_bytes"] += int(cl)
            except Exception:
                pass

        url, _ = H.authorize_url()
        # Two proven-safe bandwidth wins (verified: validation unaffected, 11/11; see _QUIET_PREFS):
        #  - exclude uBlock Origin: its filter-list fetches (~1.2MB) egress the proxy every launch.
        #  - firefox_user_prefs=_QUIET_PREFS: kill the GMP/Widevine/OpenH264 + update/telemetry
        #    downloads (sporadically 16-31MB). Caching the Akamai scripts was tried and REVERTED -
        #    it breaks bmak (cross-mint 2/5, per-mint dedupe 8/12 vs 11/11 uncached); the challenge
        #    needs both scripts fetched fresh on BOTH the interstitial and /login, so ~1MB/mint is
        #    the honest floor for a browser mint.
        async with AsyncCamoufox(**_camo_kwargs(self.settings, camo_proxy, headless),
                                 exclude_addons=[DefaultAddons.UBO],
                                 firefox_user_prefs=dict(_QUIET_PREFS)) as b:
            pg = await b.new_page()
            await pg.route("**/*", _route)
            pg.on("response", lambda r: asyncio.create_task(_on_resp(r)))
            try:
                await pg.goto(url, wait_until="commit", timeout=90000)
            except Exception as e:
                return {"err": f"goto authorize: {str(e)[:80]}"}

            # feed bmak movement signal (no DOM form exists) and poll until _abck validates
            validated, waited = False, 0.0
            while waited < 24.0:
                try:
                    await pg.mouse.move(random.randint(40, 940), random.randint(70, 620), steps=5)
                except Exception:
                    pass
                await pg.wait_for_timeout(1300)
                waited += 1.3
                f2 = _abck_field2(await pg.context.cookies())
                if f2 not in ("-1", "", "?"):
                    validated = True
                    await pg.wait_for_timeout(2600)   # let one more sensor cycle raise the trust
                    break

            ua = await pg.evaluate("navigator.userAgent")
            cks = await pg.context.cookies()
            names = sorted({c["name"] for c in cks if c["name"].startswith(("_abck", "bm_", "ak_"))})
            return {"cookies": cks, "ua": ua, "url": pg.url,
                    "abck": next((c["value"] for c in cks if c["name"] == "_abck"), ""),
                    "validated": validated, "waited": round(waited, 1), "bm_names": names,
                    "stats": dict(stats)}

    async def _mint_login_inbrowser(self, camo_proxy: dict, headless, account: Account,
                                    stats: dict | None = None) -> dict:
        """TRUE B_TRIMMED + in-session login. Same trimmed mint as `_mint_trimmed` (only the
        Akamai scripts run, no page render), but then /httponly + /login are fired FROM INSIDE
        the live page via in-page fetch(). That matters for three proven reasons:
          * bmak's fetch instrumentation applies to a real in-page fetch (a cold curl replay has
            no live-session signal -> cold cleared 0/5 where the in-page fetch cleared 4/5);
          * the loginCtx is the page's OWN native ctx, bound to the session that minted it (a
            curl session replaying a browser-scraped ctx is refused - loginCtx is session-bound);
          * we navigate OUR authorize URL, so we keep the PKCE verifier and own the auth code
            without a second re-authorize (the legacy re-auth re-armed _abck 0 -> -1 every time).
        Only the un-gated Bearer token exchange + member pulls run over curl afterwards."""
        if stats is None:
            stats = {}
        stats.setdefault("allowed", 0)
        stats.setdefault("blocked", 0)
        stats.setdefault("resp_bytes", 0)

        async def _route(route):
            try:
                req = route.request
                host = urlparse(req.url).hostname or ""
                path = urlparse(req.url).path or ""
                block = (req.resource_type in _TRIM_BLOCK_TYPES
                         or not host.endswith("pcid.ca")
                         or "/_next/" in path)
                if block:
                    stats["blocked"] += 1
                    return await route.abort()
                stats["allowed"] += 1
                return await route.continue_()
            except Exception:
                try:
                    return await route.continue_()
                except Exception:
                    return

        async def _on_resp(resp):
            try:
                if (urlparse(resp.url).hostname or "").endswith("pcid.ca"):
                    cl = resp.headers.get("content-length")
                    if cl and cl.isdigit():
                        stats["resp_bytes"] += int(cl)
            except Exception:
                pass

        url, verifier = H.authorize_url()   # KEEP the verifier: the code is for OUR PKCE
        async with AsyncCamoufox(**_camo_kwargs(self.settings, camo_proxy, headless),
                                 exclude_addons=[DefaultAddons.UBO],
                                 firefox_user_prefs=dict(_QUIET_PREFS)) as b:
            pg = await b.new_page()
            await pg.route("**/*", _route)
            pg.on("response", lambda r: asyncio.create_task(_on_resp(r)))
            try:
                await pg.goto(url, wait_until="commit", timeout=90000)
            except Exception as e:
                return {"err": f"goto authorize: {str(e)[:80]}"}

            validated, waited = False, 0.0
            while waited < 24.0:
                try:
                    await pg.mouse.move(random.randint(40, 940), random.randint(70, 620), steps=5)
                except Exception:
                    pass
                await pg.wait_for_timeout(1300)
                waited += 1.3
                if _abck_field2(await pg.context.cookies()) not in ("-1", "", "?"):
                    validated = True
                    await pg.wait_for_timeout(2600)   # one more sensor cycle raises trust
                    break
            if not validated:
                return {"err": "mint not validated (field2 stayed -1)", "validated": False,
                        "waited": round(waited, 1), "stats": dict(stats)}

            ua = await pg.evaluate("navigator.userAgent")
            # Extract REAL device fingerprint from browser (not hardcoded)
            real_fp = await pg.evaluate("""() => {
                const now = new Date();
                const tzOffset = now.getTimezoneOffset();
                const tzHours = Math.abs(Math.floor(tzOffset / 60));
                const tzMins = Math.abs(tzOffset % 60);
                const tzSign = tzOffset <= 0 ? '+' : '-';
                const tzStr = `GMT${tzSign}${String(tzHours).padStart(2,'0')}${String(tzMins).padStart(2,'0')}`;
                const days = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
                const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
                const currentTime = `${days[now.getDay()]} ${months[now.getMonth()]} ${String(now.getDate()).padStart(2,'0')} ${now.getFullYear()} ${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}:${String(now.getSeconds()).padStart(2,'0')} ${tzStr} (${Intl.DateTimeFormat().resolvedOptions().timeZone})`;
                return {
                    currentTime: currentTime,
                    screenWidth: window.screen.width,
                    screenHeight: window.screen.height,
                    screenColorDepth: window.screen.colorDepth,
                    screenPixelDepth: window.screen.pixelDepth || window.screen.colorDepth,
                    windowPixelRatio: window.devicePixelRatio || 1,
                    language: navigator.language || 'en-CA',
                    userAgent: navigator.userAgent,
                    cookieEnabled: navigator.cookieEnabled,
                    mimeTypes: navigator.mimeTypes ? navigator.mimeTypes.length : 2,
                    plugins: navigator.plugins ? navigator.plugins.length : 5,
                    timeZone: tzOffset
                };
            }""")
            ctx = H.find_login_ctx(await pg.content())
            if not ctx:
                try:
                    nd = await pg.evaluate("window.__NEXT_DATA__ && JSON.stringify(window.__NEXT_DATA__)")
                    ctx = H.find_login_ctx(f'<script id="__NEXT_DATA__">{nd}</script>') if nd else None
                except Exception:
                    ctx = None
            if not ctx:
                return {"err": "no loginCtx scraped in-browser", "validated": True,
                        "waited": round(waited, 1), "stats": dict(stats)}

            # fire /httponly then /login from the page itself (same corr, like the genuine client).
            # Only the app headers are set by hand; the browser supplies UA/accept/sec-fetch-*/
            # origin/referer natively (more authentic than anything curl assembles).
            corr = str(uuid.uuid4())
            # Build payload with REAL device fingerprint from browser (not hardcoded)
            payload_dict = {
                "email": account.email,
                "password": account.password,
                "loginCtx": ctx,
                "rememberMe": False,
                "sso": False,
                "mandatory2fa": True,
                "trustToken": None,
                "deviceDetails": json.dumps(real_fp, separators=(",", ":")),
                "keepMeSignedIn": True,
                "hashedEmail": H.hashed_email(account.email),
                "encodedEmail": base64.b64encode(account.email.encode()).decode(),
            }
            payload = json.dumps(payload_dict, separators=(",", ":"))
            js = """async ([ctx, body, corr, lblw, sentry]) => {
                const h = {'content-type':'application/json','relying-party':'pco',
                           'x-correlation-id':corr,'lblw-trace-id':lblw,'sentry-trace':sentry};
                let hs = -1;
                try { const rh = await fetch('https://accounts.pcid.ca/httponly',
                        {method:'POST', headers:h, body:JSON.stringify({loginCtx:ctx}),
                         credentials:'include', redirect:'manual'}); hs = rh.status; } catch(e){}
                try { const r = await fetch('https://accounts.pcid.ca/login',
                        {method:'POST', headers:h, body:body, credentials:'include',
                         redirect:'manual'});
                      const t = await r.text();
                      return {hs:hs, status:r.status, type:r.type, url:r.url, body:t.slice(0,8000)}; }
                catch(e){ return {hs:hs, status:-1, type:'error', url:'',
                                  body:String(e).slice(0,200)}; }
            }"""
            res = await pg.evaluate(js, [ctx, payload, corr,
                                         H._lblw_trace_id(), H._sentry_trace()])
            cks = await pg.context.cookies()   # AFTER login: carries any post-login cookies
            names = sorted({c["name"] for c in cks if c["name"].startswith(("_abck", "bm_", "ak_"))})
            return {"cookies": cks, "ua": ua, "verifier": verifier, "ctx": ctx, "login": res,
                    "validated": True, "waited": round(waited, 1), "bm_names": names,
                    "stats": dict(stats)}

    def _http_finish(self, s: Session, account: Account, minted: dict,
                     proxy_url: str, ja3, akamai) -> Session:
        http = H.build_session(proxy_url, ja3, akamai)
        H.load_cookies(http, minted["cookies"])
        ua = minted["ua"]

        # re-run the OAuth with OUR PKCE over HTTP (validated _abck survives - proven by decider)
        body, _login_url, verifier = H.reach_login_page(http)
        if "Access Denied" in (body or "") or "Reference #" in (body or ""):
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = "authorize GET returned #18"
            return s
        ctx = H.find_login_ctx(body)
        if not ctx:
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = "no loginCtx after HTTP authorize"
            return s

        corr = str(uuid.uuid4())  # dashed UUID, reused across httponly+login (genuine client)
        H.do_httponly(http, ctx, ua, corr=corr)
        r = H.do_login(http, ctx, ua, account.email, account.password, corr=corr)
        loc = r.headers.get("location") or r.headers.get("Location")
        verdict = H.classify_login(r.status_code, r.text or "", loc)

        if verdict in (H.V_BLOCK, H.V_SECCPT):
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = f"/login {r.status_code} ({verdict})"
            return s
        if verdict == H.V_WRONGPW:
            s.failure = Session.WRONG_PASSWORD
            return s
        if verdict == H.V_MFA:
            s.failure = Session.MFA_REQUIRED
            s.flags["mfa"] = True
            return s
        if verdict == H.V_LOCKED:
            s.failure = Session.ACCOUNT_LOCKED
            return s

        # V_PAST: exchange the auth code for tokens, then pull member objects
        code = H.extract_code(r)
        if not code:
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = f"past akamai ({r.status_code}) but no auth code in response"
            return s
        tok = H.exchange_token(http, code, verifier, ua)
        access = tok.get("access_token")
        if not access:
            s.failure = Session.NETWORK
            s.flags["detail"] = f"token exchange failed: {str(tok)[:140]}"
            return s
        s.access_token = access
        s.refresh_token = tok.get("refresh_token")
        sub = H.jwt_sub(tok.get("id_token") or access)
        s.payloads = [p for p in H.member_pulls(http, access, sub, ua) if isinstance(p, dict)]
        try:
            s.cookies = H.dump_cookies(http)
        except Exception:
            pass
        s.ok = True
        return s

    @staticmethod
    def _extract_code_inbrowser(login: dict) -> str | None:
        """The /login XHR returns 200 JSON with a redirectUri (axios can't follow a cross-origin
        302), so the auth code is in the body; also check the final url in case fetch followed."""
        u = login.get("url") or ""
        if "code=" in u:
            try:
                return parse_qs(urlparse(u).query).get("code", [None])[0]
            except Exception:
                pass
        try:
            j = json.loads(login.get("body") or "")
            for k in ("code", "authorizationCode", "authCode"):
                if isinstance(j.get(k), str):
                    return j[k]
            loc = j.get("redirectUri") or j.get("location") or ""
            if "code=" in loc:
                return parse_qs(urlparse(loc).query).get("code", [None])[0]
        except Exception:
            pass
        return None

    def _token_finish(self, s: Session, account: Account, minted: dict,
                      proxy_url: str, ja3, akamai) -> Session:
        """Classify the IN-BROWSER /login, then (only on success) exchange the code + pull members
        over curl. The Akamai-gated step already happened in the page; curl touches only the
        token endpoint (with the minted jar) and the Bearer member APIs."""
        login = minted.get("login") or {}
        ls = int(login.get("status", -1))
        body = login.get("body") or ""
        verdict = H.classify_login(ls, body, None)  # redirect:'manual' -> code comes from body/url
        s.flags["inbrowser_login"] = {"httponly": login.get("hs"), "login": ls,
                                      "type": login.get("type"), "verdict": verdict,
                                      "waited": minted.get("waited"), "bm": minted.get("bm_names")}

        if verdict in (H.V_BLOCK, H.V_SECCPT):
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = f"/login {ls} ({verdict}) in-browser"
            return s
        if verdict == H.V_WRONGPW:
            s.failure = Session.WRONG_PASSWORD
            return s
        if verdict == H.V_MFA:
            s.failure = Session.MFA_REQUIRED
            s.flags["mfa"] = True
            return s
        if verdict == H.V_LOCKED:
            s.failure = Session.ACCOUNT_LOCKED
            return s

        # V_PAST: the login cleared. Exchange the auth code for tokens over curl.
        code = self._extract_code_inbrowser(login)
        if not code:
            s.failure = Session.CHALLENGE_BLOCKED
            s.flags["detail"] = f"past akamai ({ls}) in-browser but no code (type={login.get('type')})"
            return s
        http = H.build_session(proxy_url, ja3, akamai)
        H.load_cookies(http, minted["cookies"])
        ua = minted["ua"]
        tok = H.exchange_token(http, code, minted["verifier"], ua)
        access = tok.get("access_token")
        if not access:
            s.failure = Session.NETWORK
            s.flags["detail"] = f"token exchange failed: {str(tok)[:140]}"
            return s
        s.access_token = access
        s.refresh_token = tok.get("refresh_token")
        sub = H.jwt_sub(tok.get("id_token") or access)
        s.payloads = [p for p in H.member_pulls(http, access, sub, ua) if isinstance(p, dict)]
        try:
            s.cookies = H.dump_cookies(http)
        except Exception:
            pass
        s.ok = True
        return s
