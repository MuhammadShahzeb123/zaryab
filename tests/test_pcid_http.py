"""Tests for core.pcid_http: PKCE/state, the pcid hash, /login payload shape, and the
verdict classification - the rules that keep accounts safe (TESTING.md)."""
from __future__ import annotations

import base64
import hashlib
import json
import re

from core import pcid_http as H


# --- pcid hash (module 6955: reverse-iterated djb2a, ToInt32) ---------------

def test_pcid_hash_deterministic_and_32bit():
    for s in ("", "a", "john.doe", "x" * 100, "ABC-123_@#"):
        a, b = H.pcid_hash(s), H.pcid_hash(s)
        assert a == b
        assert 0 <= a < 2**32


def test_pcid_hash_varies_with_input():
    vals = {H.pcid_hash(s) for s in ("a", "b", "A", "ab", "ba", "a@")}
    assert len(vals) >= 5   # no collisions across these distinct inputs


def test_pcid_hash_reverse_djb2a_reference():
    # reference implementation, written straight from the spec (reverse djb2a, ToInt32):
    def ref(s):
        t = 5381
        for ch in reversed(s):
            t = ((33 * t) & 0xFFFFFFFF)
            if t >= 0x80000000:
                t -= 0x100000000
            t ^= ord(ch)
        return t & 0xFFFFFFFF
    for s in ("a", "john.doe", "email_user", "t" * 64):
        assert H.pcid_hash(s) == ref(s)


def test_hashed_email_hashes_local_part_only():
    assert H.hashed_email("jane.doe@example.com") == \
        f"{H.pcid_hash('jane.doe')}@example.com"
    # no domain: local part is the whole string, empty domain after the @
    assert H.hashed_email("nodomain") == f"{H.pcid_hash('nodomain')}@"


# --- PKCE / state / authorize ------------------------------------------------

def test_gen_pkce_valid_shape():
    verifier, challenge = H.gen_pkce()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43,86}", verifier)
    # S256: base64url(sha256(verifier)) without padding
    expect = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == expect


def test_authorize_url_carries_our_oauth_identity():
    import urllib.parse
    url, verifier = H.authorize_url()
    assert url.startswith(H.AUTHORIZE + "?")
    q = urllib.parse.parse_qs(url.split("?", 1)[1])
    assert q["client_id"] == [H.CLIENT_ID]
    assert q["redirect_uri"] == [H.REDIRECT_URI]
    assert q["code_challenge_method"] == ["S256"]
    assert q["response_type"] == ["code"]
    assert q["scope"] == [H.SCOPE]
    # state decodes to the web client's JSON shape
    st = json.loads(base64.urlsafe_b64decode(
        q["state"][0] + "=" * (-len(q["state"][0]) % 4)))
    assert st["relyingParty"] == "pco" and st["intent"] == "login"
    assert st["clientId"] == H.CLIENT_ID and st["keepMeSignedIn"] is True
    # the challenge matches the returned verifier (S256)
    assert q["code_challenge"] == [base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()]
    # fresh material each call
    url2, verifier2 = H.authorize_url()
    assert verifier != verifier2 and url != url2


# --- /login payload (byte-exact shape) ---------------------------------------

def test_login_payload_field_order_and_values():
    email, pwd, ctx, ua = "jane@x.com", "Secret1!", "L" * 80, "Mozilla/5.0"
    p = H.login_payload(email, pwd, ctx, ua)
    assert list(p.keys()) == [
        "email", "password", "loginCtx", "rememberMe", "sso", "mandatory2fa",
        "trustToken", "deviceDetails", "keepMeSignedIn", "hashedEmail", "encodedEmail"]
    assert p["email"] == email and p["password"] == pwd and p["loginCtx"] == ctx
    assert p["rememberMe"] is False and p["sso"] is False and p["mandatory2fa"] is True
    assert p["trustToken"] is None and p["keepMeSignedIn"] is True
    assert p["hashedEmail"] == H.hashed_email(email)
    assert p["encodedEmail"] == base64.b64encode(email.encode()).decode()
    # deviceDetails is the fp.js shape: 12 keys, this order, compact JSON
    dd = json.loads(p["deviceDetails"])
    assert list(dd.keys()) == [
        "currentTime", "screenWidth", "screenHeight", "screenColorDepth",
        "screenPixelDepth", "windowPixelRatio", "language", "userAgent",
        "cookieEnabled", "mimeTypes", "plugins", "timeZone"]
    assert dd["userAgent"] == ua and dd["language"] == "en-CA"
    assert json.dumps(dd, separators=(",", ":")) == p["deviceDetails"]


# --- verdict classification (TESTING.md table) --------------------------------

def test_classify_login_akamai_403_is_challenge_blocked():
    assert H.classify_login(403, "", None) == H.V_BLOCK
    # "Access Denied" body at any status
    assert H.classify_login(200, "Access Denied", None) == H.V_BLOCK


def test_classify_login_auth3001_is_wrong_password():
    assert H.classify_login(401, '{"code":"AUTH-3001"}', None) == H.V_WRONGPW
    assert H.classify_login(200, "Incorrect user name or password", None) == H.V_WRONGPW


def test_classify_login_428_is_sec_cpt():
    assert H.classify_login(428, "", None) == H.V_SECCPT


def test_classify_login_success_shapes():
    # 302 with an OAuth code in Location (the real success path)
    assert H.classify_login(302, "", "https://pcoptimum.ca/login?code=abc123") == H.V_PAST
    # code in the JSON body
    assert H.classify_login(200, '{"code":"abc"}', None) == H.V_PAST
    assert H.classify_login(200, '{"authorizationCode":"abc"}', None) == H.V_PAST
    # kmsiToken variant
    assert H.classify_login(200, '{"kmsiToken":"k"}', None) == H.V_PAST
    # plain 200/302 with nothing else
    assert H.classify_login(200, "", None) == H.V_PAST
    assert H.classify_login(302, "ok", None) == H.V_PAST


def test_classify_login_success_json_with_mfa_field_is_not_mfa():
    # the success JSON carries "mfaEnrolmentRequired":false - it must classify as success,
    # NOT as an MFA challenge (the bug that would make a good login terminal)
    body = json.dumps({"code": "c", "mfaEnrolmentRequired": False, "mandatory2fa": True})
    assert H.classify_login(200, body, None) == H.V_PAST


def test_classify_login_mfa():
    assert H.classify_login(200, '{"mfaEnrolmentRequired":true}', None) == H.V_MFA
    assert H.classify_login(200, "Enter your verification code", None) == H.V_MFA
    assert H.classify_login(200, "a one-time code was sent", None) == H.V_MFA


def test_classify_login_locked():
    assert H.classify_login(200, "Account is locked", None) == H.V_LOCKED
    assert H.classify_login(200, "too many failed attempts", None) == H.V_LOCKED


def test_classify_login_unknown_status_is_retryable():
    assert H.classify_login(500, "internal error", None) == H.V_BLOCK


# --- page parsing -------------------------------------------------------------

def _page(login_ctx: str | None) -> str:
    data = {"props": {"pageProps": {"loginCtx": login_ctx}}} if login_ctx else {"props": {}}
    return f"<html><script id=\"__NEXT_DATA__\">{json.dumps(data)}</script></html>"


def test_find_login_ctx_extracts_nested_value():
    ctx = "X" * 120
    assert H.find_login_ctx(_page(ctx)) == ctx


def test_find_login_ctx_requires_plausible_length():
    assert H.find_login_ctx(_page("short")) is None      # len <= 50 -> not the ctx
    assert H.find_login_ctx(_page(None)) is None
    assert H.find_login_ctx("<html>no next data</html>") is None
    assert H.find_login_ctx(
        '<script id="__NEXT_DATA__">not-json</script>') is None


# --- token helpers --------------------------------------------------------------

def _jwt(sub: str) -> str:
    import base64 as b
    enc = lambda o: b.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none'})}.{enc({'sub': sub})}."


def test_jwt_sub_roundtrip():
    assert H.jwt_sub(_jwt("11111111-2222-3333-4444-555555555555")) == \
        "11111111-2222-3333-4444-555555555555"
    assert H.jwt_sub("not-a-jwt") is None
    assert H.jwt_sub("") is None


class _FakeResp:
    def __init__(self, location=None, body=None, json_body=None):
        self.headers = {}
        if location:
            self.headers["location"] = location
        self._json = json_body

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


def test_extract_code_from_location_header():
    r = _FakeResp(location="https://pcoptimum.ca/login?code=abc&state=xyz")
    assert H.extract_code(r) == "abc"


def test_extract_code_from_json_bodies():
    assert H.extract_code(_FakeResp(json_body={"code": "c1"})) == "c1"
    assert H.extract_code(_FakeResp(json_body={"authorizationCode": "c2"})) == "c2"
    assert H.extract_code(_FakeResp(json_body={"authCode": "c3"})) == "c3"
    assert H.extract_code(_FakeResp(
        json_body={"redirectUri": "https://x/login?code=c4"})) == "c4"
    assert H.extract_code(_FakeResp()) is None
