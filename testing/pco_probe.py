"""PCO login probes for validation: two modes, dummy creds (no real accounts).

  mode="current"     : production btrimmed path - trimmed mint (SPA aborted, only Akamai
                       scripts), synthetic mouse, /httponly+/login via raw in-page fetch().
  mode="behavioral"  : NEW path - FULL render, rich human interaction (curved mouse wander,
                       variable-cadence typing, scroll, pre-submit dwell for multiple sensor
                       cycles), then submit through the SITE'S OWN Sign In button (the SPA's
                       instrumented axios fires /login, not our fetch).

Returns a verdict dict. "clear" = reached the auth server (wrong_password/past_akamai);
"block" = Akamai 403 (challenge_blocked). Everything else = other (mint_fail/no_ctx/...).
"""
from __future__ import annotations
import asyncio, json, os, re, uuid, random, string, base64, hashlib, time
from pathlib import Path
from urllib.parse import urlparse, urlencode

import sys
# package layout: this file is <pkg>/testing/pco_probe.py; the program lives at <pkg>/
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
ROOT_PATH = Path(ROOT)
_CAPDIR = Path(os.path.dirname(os.path.abspath(__file__))) / "captures"
_CAPDIR.mkdir(exist_ok=True)
from camoufox.async_api import AsyncCamoufox
from camoufox import DefaultAddons
from core import pcid_http as H
from core.solvers.btrimmed_solver import _QUIET_PREFS, _TRIM_BLOCK_TYPES

def _load_cfg():
    for name in ("proxies.json", "proxies.example.json"):
        p = os.path.join(ROOT, "config", name)
        if os.path.exists(p):
            try:
                return json.load(open(p, encoding="utf-8"))
            except Exception:
                return {"ca": None}
    return {"ca": None}

_cfg = _load_cfg()
SIGNIN = re.compile(r"^\s*sign ?in\s*$", re.I)

def _proxy():
    """Fresh CA residential exit per probe. Env PCO_PROXY_URL overrides the config.
    The literal "none" (env or config) = DIRECT connection, no proxy: the BRIEF §7
    baseline control that separates proxy-pool reputation from the sensor score."""
    raw = os.environ.get("PCO_PROXY_URL") or _cfg.get("ca")
    if not raw or raw == "none":
        return None
    if "{" in raw:  # provider template (fresh sticky session per probe)
        raw = raw.format(life=10, sess=uuid.uuid4().hex[:12])
    m = re.match(r"https?://([^:]+):([^@]+)@(.+)", raw)
    if not m:
        return None   # malformed -> treat as direct (the probe still validates the site)
    u, p, hp = m.groups()
    return {"server": f"http://{hp}", "username": u, "password": p}

def _camo_kwargs(headless, proxy):
    """camoufox launch kwargs with the configurable identity levers (BRIEF §7):
    browser_os / geoip from settings (default: windows + geoip on, the historical path)."""
    try:
        _settings = json.load(open(os.path.join(ROOT, "config", "settings.json"), encoding="utf-8"))
    except Exception:
        _settings = {}
    from core.safety import browser_opts
    opts = browser_opts(_settings)
    kw = {"headless": headless, "os": opts["os"], "humanize": True,
          "geoip": opts["geoip"], "locale": "en-CA"}
    if proxy is not None:
        kw["proxy"] = proxy
    return kw

def _abck_f2(cks):
    v = next((c["value"] for c in cks if c["name"] == "_abck"), "")
    p = v.split("~"); return p[1] if len(p) >= 2 else ""

def _dummy():
    token = uuid.uuid4().hex
    return f"probe-{token}@example.com", f"Dummy!{uuid.uuid4().hex}Aa1"

def _verdict_bucket(v):
    if v in ("wrong_password", "past_akamai"): return "clear"
    if v in ("challenge_blocked", "sec_cpt"): return "block"
    return "other"

async def _human_type(pg, selector, text):
    el = pg.locator(selector)
    await el.click()
    await pg.wait_for_timeout(random.randint(180, 420))
    for ch in text:
        await pg.keyboard.type(ch, delay=0)
        await pg.wait_for_timeout(random.choice([60,75,90,110,130,160,90,100,210,280]))

async def _wander(pg, n=3):
    for _ in range(n):
        try: await pg.mouse.move(random.randint(120, 1700), random.randint(120, 900), steps=random.randint(8,22))
        except Exception: pass
        await pg.wait_for_timeout(random.randint(180, 520))

LOGIN_JS = r"""async ([ctx, body, corr]) => {
  const h={'content-type':'application/json','relying-party':'pco','x-correlation-id':corr};
  let hs=-1;
  try{const rh=await fetch('https://accounts.pcid.ca/httponly',{method:'POST',headers:h,
      body:JSON.stringify({loginCtx:ctx}),credentials:'include',redirect:'manual'});hs=rh.status;}catch(e){}
  try{const r=await fetch('https://accounts.pcid.ca/login',{method:'POST',headers:h,body:body,
      credentials:'include',redirect:'manual'});const t=await r.text();
      return {hs:hs,status:r.status,body:t.slice(0,400)};}
  catch(e){return {hs:hs,status:-1,body:String(e).slice(0,150)};}
}"""

async def probe(mode: str, email=None, password=None, headless=True) -> dict:
    if email is None: email, password = _dummy()
    proxy = _proxy()
    rec = {"mode": mode}
    try:
        if mode == "current":
            rec.update(await _current(proxy, email, password, headless))
        else:
            rec.update(await _behavioral(proxy, email, password, headless))
    except Exception as e:
        rec["verdict"] = "exc"; rec["err"] = f"{type(e).__name__}:{str(e)[:120]}"
    rec["bucket"] = _verdict_bucket(rec.get("verdict"))
    return rec

async def _current(proxy, email, password, headless):
    async with AsyncCamoufox(**_camo_kwargs(headless, proxy),
                             exclude_addons=[DefaultAddons.UBO],
                             firefox_user_prefs=dict(_QUIET_PREFS)) as b:
        pg = await b.new_page()
        async def route(r):
            try:
                req=r.request; host=urlparse(req.url).hostname or ""; path=urlparse(req.url).path or ""
                if (req.resource_type in _TRIM_BLOCK_TYPES or not host.endswith("pcid.ca") or "/_next/" in path):
                    return await r.abort()
                return await r.continue_()
            except Exception:
                try: return await r.continue_()
                except Exception: return
        await pg.route("**/*", route)
        url, _ = H.authorize_url()
        await pg.goto(url, wait_until="commit", timeout=90000)
        validated, waited = False, 0.0
        while waited < 24.0:
            try: await pg.mouse.move(random.randint(40,940), random.randint(70,620), steps=5)
            except Exception: pass
            await pg.wait_for_timeout(1300); waited += 1.3
            if _abck_f2(await pg.context.cookies()) not in ("-1","","?"):
                validated=True; await pg.wait_for_timeout(2600); break
        if not validated: return {"verdict":"mint_fail_f2","waited":round(waited,1)}
        ua = await pg.evaluate("navigator.userAgent")
        ctx = H.find_login_ctx(await pg.content())
        if not ctx:
            try:
                nd = await pg.evaluate("window.__NEXT_DATA__ && JSON.stringify(window.__NEXT_DATA__)")
                ctx = H.find_login_ctx(f'<script id=\"__NEXT_DATA__\">{nd}</script>') if nd else None
            except Exception: ctx=None
        if not ctx: return {"verdict":"no_ctx"}
        payload = json.dumps(H.login_payload(email, password, ctx, ua), separators=(",",":"))
        res = await pg.evaluate(LOGIN_JS, [ctx, payload, str(uuid.uuid4())])
        v = H.classify_login(int(res.get("status",-1)), res.get("body",""), None)
        return {"verdict":v, "login_status":res.get("status"), "httponly":res.get("hs")}

async def _behavioral(proxy, email, password, headless):
    login_result = {"status": None, "body": ""}
    network = []
    scripts = {}
    output = _CAPDIR / f"behavioral_bodies_{uuid.uuid4().hex[:8]}.json"
    async with AsyncCamoufox(**_camo_kwargs(headless, proxy),
                             firefox_user_prefs=dict(_QUIET_PREFS)) as b:
        pg = await b.new_page()
        async def on_req(req):
            if req.method != "POST" or not (urlparse(req.url).hostname or "").endswith("pcid.ca"):
                return
            body = req.post_data or ""
            network.append({"t": time.time(), "url": req.url, "kind": body[:20],
                            "bytes": len(body), "headers": req.headers, "body": body})
            if urlparse(req.url).path == "/login":
                (_CAPDIR / "behavioral_login_request.json").write_text(
                    json.dumps({"requests": [{k: v for k, v in item.items() if k != "body"}
                                             for item in network]}, indent=1), encoding="utf-8")
        async def on_resp(resp):
            try:
                if (resp.request.method == "GET" and resp.request.resource_type == "script"
                        and (urlparse(resp.url).hostname or "").endswith("pcid.ca")
                        and int(resp.headers.get("content-length", "0") or 0) > 100000):
                    source = await resp.text()
                    scripts[resp.url] = {"body": source, "sha256": hashlib.sha256(source.encode()).hexdigest()}
                if "accounts.pcid.ca/login" in resp.url and resp.request.method == "POST":
                    login_result["status"] = resp.status
                    try: login_result["body"] = (await resp.text())[:400]
                    except Exception: pass
            except Exception: pass
        pg.on("request", on_req)
        pg.on("response", lambda r: asyncio.create_task(on_resp(r)))
        url, _ = H.authorize_url()
        await pg.goto(url, wait_until="domcontentloaded", timeout=90000)
        # reach the form
        reached = False
        for _ in range(18):
            if await pg.query_selector("#email"): reached=True; break
            await _wander(pg, 1)
        if not reached: return {"verdict":"no_form", "url":pg.url}
        # genuine interaction
        await _wander(pg, 2)
        await _human_type(pg, "#email", email)
        await pg.wait_for_timeout(random.randint(300, 800))
        await _wander(pg, 1)
        await _human_type(pg, "#password", password)
        await pg.wait_for_timeout(random.randint(300, 700))
        # small scroll + dwell so several sensor cycles accumulate rich behavior
        try: await pg.mouse.wheel(0, random.randint(80,200)); await pg.wait_for_timeout(600); await pg.mouse.wheel(0, -random.randint(40,120))
        except Exception: pass
        await _wander(pg, 3)
        # submit via the SITE'S OWN button (SPA axios fires /login)
        try:
            await pg.get_by_role("button", name=SIGNIN).first.click(timeout=6000)
        except Exception:
            await pg.keyboard.press("Enter")
        # wait for the /login response
        for _ in range(16):
            if login_result["status"] is not None: break
            await pg.wait_for_timeout(800)
        st = login_result["status"]
        if st is None: return {"verdict":"no_login_resp", "url":pg.url}
        v = H.classify_login(int(st), login_result["body"], None)
        output.write_text(json.dumps({"email": email, "requests": network,
                                      "scripts": scripts, "login_status": st,
                                      "verdict": v}, indent=1), encoding="utf-8")
        return {"verdict":v, "login_status":st, "capture": str(output)}

if __name__ == "__main__":
    async def _m():
        mode = sys.argv[1] if len(sys.argv) > 1 else "behavioral"
        r = await probe(mode)
        print(json.dumps(r, ensure_ascii=False))
    asyncio.run(_m())
