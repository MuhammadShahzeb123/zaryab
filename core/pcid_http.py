"""Request-based PC id client: the byte-exact HTTP half of every solver.

Once a solver has a VALIDATED Akamai cookie jar (browser-mint in Phase 1, vendor sensor in
Phase 2, script-only mint in Phase 3), the rest of the login is identical and lives here:

    reach_login_page  ->  /httponly  ->  /login  ->  /oauth2/v1/token  ->  member pulls

Everything is modelled on the genuine pcid web client (axios), byte-for-byte: the OAuth
authorize with our own PKCE, the loginCtx scraped from __NEXT_DATA__, the exact /login field
order + hashedEmail/encodedEmail, and the member endpoints read off a live authenticated
capture. Nothing here touches a browser or spends vendor credit.

The TLS/H2 fingerprint MUST clone the minting browser's (plain curl presets get #18 at /login;
the cloned camoufox JA3 clears). Pass the measured ja3/akamai strings into build_session.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import string
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from html import unescape
from urllib.parse import urlencode, urlparse, parse_qs

from curl_cffi import requests as _rq

# --- OAuth / client constants (the pcoptimum web client) -------------------
CLIENT_ID = "ed22f54785b74fe688011366a65ed5fb"
REDIRECT_URI = "https://pcoptimum.ca/login"
SCOPE = "openid api.loblaw.digitalcustomer-basic offline_access"
AUTHORIZE = "https://accounts.pcid.ca/oauth2/v1/authorize"
TOKEN_URL = "https://accounts.pcid.ca/oauth2/v1/token"
HTTPONLY_URL = "https://accounts.pcid.ca/httponly"
LOGIN_URL = "https://accounts.pcid.ca/login"
ACCEPT_LANG = "en-CA,en;q=0.9"

# camoufox FF156 (os=windows) exact fingerprint (tls.peet.ws). Override per environment via
# settings["btrimmed"]["ja3"]/["akamai"] - the fleet runs FF158 and has a different JA3.
DEFAULT_JA3 = ("771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49171-49172-156-157-47-53,"
               "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25,0")
DEFAULT_AKAMAI = "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s"

# member objects to pull once authenticated (Bearer). pcid = id_token.sub; mid/hid from v2/member.
API = "https://api.pcoptimum.ca/loyalty"
PCID_API = "https://api.pcid.ca/v1/customers"


# --- PKCE / state ----------------------------------------------------------

def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _rand(n: int) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def gen_pkce() -> tuple[str, str]:
    verifier = _b64url(os.urandom(48))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def gen_state() -> str:
    st = {
        "csrf": _rand(43), "relyingParty": "pco", "intent": "login", "language": "en",
        "scope": SCOPE, "keepMeSignedIn": True, "showIsThisYouPrompt": True,
        "clientId": CLIENT_ID, "customProps": {"customVariables": ""},
    }
    return _b64url(json.dumps(st, separators=(",", ":")).encode())


def authorize_url() -> tuple[str, str]:
    """(url, code_verifier) with fresh PKCE/state/nonce."""
    verifier, challenge = gen_pkce()
    params = {
        "client_id": CLIENT_ID, "response_type": "code", "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge, "code_challenge_method": "S256", "scope": SCOPE,
        "state": gen_state(), "nonce": _rand(43),
    }
    return f"{AUTHORIZE}?{urlencode(params)}", verifier


# --- pcid field helpers (byte-exact ports of the client) -------------------

def pcid_hash(s: str) -> int:
    """pcid module 6955: djb2a iterated in REVERSE, with per-step ToInt32."""
    t = 5381
    for i in range(len(s) - 1, -1, -1):
        prod = (33 * t) & 0xFFFFFFFF
        if prod >= 0x80000000:
            prod -= 0x100000000
        t = prod ^ ord(s[i])
    return t & 0xFFFFFFFF


def hashed_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{pcid_hash(local)}@{domain}"


def device_details(ua: str) -> str:
    """window.getFingerprint() (fp.js) output: these 12 keys, this order, no extras."""
    now = datetime.now(timezone(timedelta(hours=-5)))
    d = {
        "currentTime": now.strftime("%a %b %d %Y %H:%M:%S GMT-0500 (Eastern Standard Time)"),
        "screenWidth": 1920, "screenHeight": 1080, "screenColorDepth": 24, "screenPixelDepth": 24,
        "windowPixelRatio": 1, "language": "en-CA", "userAgent": ua, "cookieEnabled": True,
        "mimeTypes": 2, "plugins": 5, "timeZone": 300,
    }
    return json.dumps(d, separators=(",", ":"))


# --- session + cookies -----------------------------------------------------

def build_session(proxy_url: str | None, ja3: str | None = None, akamai: str | None = None,
                  impersonate: str = "firefox147"):
    """curl_cffi session with the minting browser's cloned TLS/H2 fingerprint.
    proxy_url of None/"none" = direct egress (the BRIEF §7 no-proxy baseline)."""
    if not proxy_url or proxy_url == "none":
        proxies: dict = {}
    else:
        proxies = {"http": proxy_url, "https": proxy_url}
    s = _rq.Session(impersonate=impersonate, ja3=ja3 or DEFAULT_JA3,
                    akamai=akamai or DEFAULT_AKAMAI,
                    proxies=proxies, timeout=40)
    s.headers.update({"accept-language": ACCEPT_LANG})  # for navigation GETs; XHRs set "en-CA"
    return s


def load_cookies(s, cookies: list[dict]) -> None:
    for c in cookies:
        try:
            s.cookies.set(c["name"], c["value"], domain=c.get("domain") or "",
                          path=c.get("path") or "/")
        except Exception:
            pass


def dump_cookies(s) -> dict:
    jar = {}
    try:
        for c in s.cookies.jar:
            jar[c.name] = c.value
    except Exception:
        try:
            jar = dict(s.cookies)
        except Exception:
            pass
    return jar


# --- page parsing ----------------------------------------------------------

NEXT_DATA_RE = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)
FORM_RE = re.compile(r'<FORM[^>]+ACTION="([^"]+)"', re.I)
INPUT_RE = re.compile(r'<INPUT[^>]+name="([^"]+)"[^>]+value="([^"]*)"', re.I)


def find_login_ctx(html: str):
    m = NEXT_DATA_RE.search(html)
    if not m:
        return None
    try:
        data = json.loads(m.group(1))
    except Exception:
        return None
    found = {}

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "loginCtx" and isinstance(v, str) and len(v) > 50:
                    found["v"] = v
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(data)
    return found.get("v")


def reach_login_page(s) -> tuple[str, str, str]:
    """pcoptimum -> authorize (our PKCE) -> auto-POST signed interstitial -> login page.
    Returns (login_html, login_url, code_verifier)."""
    try:
        s.get("https://www.pcoptimum.ca/")
    except Exception:
        pass
    url, verifier = authorize_url()
    r = s.get(url, allow_redirects=True)
    body = r.text or ""
    m = FORM_RE.search(body)
    if m and "PostFormRedirect" in body:
        action = unescape(m.group(1))
        fields = {unescape(n): unescape(v) for n, v in INPUT_RE.findall(body)}
        r = s.post(action, data=fields, allow_redirects=True)
        body = r.text or ""
    return body, str(r.url), verifier


# --- the protected steps ---------------------------------------------------

def _lblw_trace_id() -> str:
    """Loblaw trace id: 0.<8hex>.<unix-seconds>.<8hex> (matches the genuine web client)."""
    return f"0.{os.urandom(4).hex()}.{int(time.time())}.{os.urandom(4).hex()}"


def _sentry_trace() -> str:
    """Sentry trace header: <32hex trace>-<16hex span>-0 (unsampled)."""
    return f"{os.urandom(16).hex()}-{os.urandom(8).hex()}-0"


def _base_headers(ua: str, corr: str | None = None) -> "OrderedDict[str, str]":
    # order + values matched byte-for-byte to the genuine pcid web client's /login XHR
    # (captured 2026-11-24): dashed-UUID correlation id, en-CA, the lblw/sentry trace headers.
    return OrderedDict([
        ("user-agent", ua),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-CA"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("content-type", "application/json"),
        ("relying-party", "pco"),
        ("x-correlation-id", corr or str(uuid.uuid4())),
        ("lblw-trace-id", _lblw_trace_id()),
        ("sentry-trace", _sentry_trace()),
        ("origin", "https://accounts.pcid.ca"),
        ("referer", "https://accounts.pcid.ca/login"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-site", "same-origin"),
    ])


def do_httponly(s, ctx: str, ua: str, telemetry: str | None = None, corr: str | None = None):
    h = _base_headers(ua, corr)
    if telemetry:
        h["akamai-bm-telemetry"] = telemetry.encode("utf-8").decode("latin-1")
    # default_headers=False: emit EXACTLY our XHR headers - curl_cffi's firefox impersonation
    # otherwise injects a document-NAVIGATION template (upgrade-insecure-requests, sec-fetch-user,
    # priority, te) and reorders sec-fetch-*, which #18s on marginal exits (the real /login is XHR).
    return s.post(HTTPONLY_URL, headers=h, default_headers=False,
                  data=json.dumps({"loginCtx": ctx}, separators=(",", ":")),
                  allow_redirects=False)


def login_payload(email: str, password: str, ctx: str, ua: str) -> dict:
    """The /login JSON body - built in ONE place so the curl replay and the in-browser fetch
    send a byte-identical shape (field order, hashedEmail/encodedEmail, deviceDetails)."""
    return {
        "email": email, "password": password, "loginCtx": ctx, "rememberMe": False,
        "sso": False, "mandatory2fa": True, "trustToken": None,
        "deviceDetails": device_details(ua), "keepMeSignedIn": True,
        "hashedEmail": hashed_email(email),
        "encodedEmail": base64.b64encode(email.encode()).decode(),
    }


def do_login(s, ctx: str, ua: str, email: str, password: str,
             telemetry: str | None = None, corr: str | None = None):
    payload = login_payload(email, password, ctx, ua)
    h = _base_headers(ua, corr)
    if telemetry:
        h["akamai-bm-telemetry"] = telemetry.encode("utf-8").decode("latin-1")
    return s.post(LOGIN_URL, headers=h, default_headers=False,
                  data=json.dumps(payload, separators=(",", ":")), allow_redirects=False)


# verdicts for a /login (or authorize) response
V_BLOCK = "challenge_blocked"     # 403 #18 / Access Denied  -> retry fresh exit
V_WRONGPW = "wrong_password"      # AUTH-3001                 -> NEVER retry
V_MFA = "mfa_required"
V_LOCKED = "account_locked"
V_SECCPT = "sec_cpt"              # 428                        -> retry
V_PAST = "past_akamai"            # 200/302 with code          -> success


def classify_login(status: int, text: str, location: str | None) -> str:
    t = (text or "")
    low = t.lower()
    ns = low.replace(" ", "")
    if status == 403 or "Access Denied" in t:
        return V_BLOCK
    if status == 428:
        return V_SECCPT
    if "AUTH-3001" in t or "incorrect user name or password" in low:
        return V_WRONGPW
    # SUCCESS: a 200/302 carrying an OAuth code or a kmsiToken. The success JSON also carries
    # "mfaEnrolmentRequired":false - check success FIRST so that field is never read as an MFA
    # challenge (the bare substring "mfa" matches it and would mark a success terminal).
    if (location and "code=" in location) or "code=" in t or '"kmsitoken"' in ns:
        return V_PAST
    # JSON-body success: {"code": "..."} / {"authorizationCode": ...} / {"authCode": ...}.
    # (AUTH-3001 was caught above; its body also has a "code" field.)
    try:
        j = json.loads(t)
        if isinstance(j, dict):
            for k in ("code", "authorizationCode", "authCode"):
                v = j.get(k)
                if isinstance(v, str) and v and v != "AUTH-3001":
                    return V_PAST
    except Exception:
        pass
    # genuine MFA challenge only
    if ('"mfaenrolmentrequired":true' in ns or '"mandatory2fa":true' in ns
            or "verification code" in low or "one-time" in low):
        return V_MFA
    if "locked" in low or "too many" in low:
        return V_LOCKED
    if status in (200, 302):
        return V_PAST
    return V_BLOCK  # unknown -> treat as infra, retryable


def extract_code(r) -> str | None:
    loc = r.headers.get("location") or r.headers.get("Location") or ""
    if "code=" in loc:
        try:
            return parse_qs(urlparse(loc).query).get("code", [None])[0]
        except Exception:
            pass
    # some flows return the code in the JSON body
    try:
        j = r.json()
        for k in ("code", "authorizationCode", "authCode"):
            if isinstance(j.get(k), str):
                return j[k]
        loc2 = j.get("redirectUri") or j.get("location") or ""
        if "code=" in loc2:
            return parse_qs(urlparse(loc2).query).get("code", [None])[0]
    except Exception:
        pass
    return None


def exchange_token(s, code: str, verifier: str, ua: str) -> dict:
    """OAuth2 authorization_code + PKCE token exchange. Form-encoded per the OAuth spec
    (confirmed against the live client capture). Returns the token JSON."""
    h = OrderedDict([
        ("user-agent", ua),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-CA"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("relying-party", "pco"),
        ("x-correlation-id", str(uuid.uuid4())),
        ("origin", "https://accounts.pcid.ca"),
        ("referer", "https://accounts.pcid.ca/login"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-site", "same-origin"),
    ])
    body = urlencode({
        "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
        "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
    })
    r = s.post(TOKEN_URL, headers=h, default_headers=False, data=body, allow_redirects=False)
    try:
        return r.json()
    except Exception:
        return {"_status": r.status_code, "_body": (r.text or "")[:200]}


def jwt_sub(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("sub")
    except Exception:
        return None


def member_pulls(s, access_token: str, pcid: str, ua: str) -> list[dict]:
    """Fetch the member objects with Bearer. v2/member yields memberId+householdId; then the
    siblings. Tolerant: any 200 JSON is kept; non-200/errors are skipped (model matches by name)."""
    h = OrderedDict([
        ("user-agent", ua),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-CA"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("authorization", f"Bearer {access_token}"),
        ("origin", "https://www.pcoptimum.ca"),
        ("referer", "https://www.pcoptimum.ca/"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-site", "same-site"),
    ])
    out: list[dict] = [{"pcid": pcid, "sub": pcid}]

    def get_json(url):
        try:
            r = s.get(url, headers=h, default_headers=False, timeout=30)
            if r.status_code == 200 and "json" in (r.headers.get("content-type") or ""):
                return r.json()
        except Exception:
            pass
        return None

    member = get_json(f"{API}/members-api/v2/member?pcid={pcid}")
    mid = hid = None
    if isinstance(member, dict):
        out.append(member)
        mid = member.get("memberId") or member.get("id")
        hid = member.get("householdId")
    # pcid-level profile (names + mfaStatus) is reachable with just the pcid
    prof = get_json(f"{PCID_API}/{pcid}/profile")
    if isinstance(prof, dict):
        out.append(prof)
    if mid:
        for url in (
            f"{API}/members-api/v1/member/profile?memberId={mid}",
            f"{API}/members-api/v1/member/sitrep?memberId={mid}",
            f"{API}/members-api/v1/member/card?memberId={mid}",
            f"{API}/identities-api/v1/member/identities?memberId={mid}",
        ):
            j = get_json(url)
            if j is not None:
                out.append(j)
    if hid:
        for url in (
            f"{API}/households-api/v1/household/points?householdId={hid}",
            f"{API}/households-api/v1/household/dashboard?pcid={pcid}",
        ):
            j = get_json(url)
            if j is not None:
                out.append(j)
    return out
