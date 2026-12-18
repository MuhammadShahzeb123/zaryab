"""The data model: the per-account record the client wants, and how to assemble it.

The client's required OUTPUT (from the brief `details` summary) is:
    name, email, memberId, householdId, card, status, points, dollars, pcid, frozen, mfaEnabled

The PC Optimum backend returns this across several JSON payloads (token / member / profile /
card / points / unfreeze). Rather than hard-code exact endpoint URLs (which rotate and which
we read from a live capture), `assemble_record` scans every captured JSON payload for the
known FIELD NAMES and fills the record from whichever payload carries them. That makes the
collector robust to endpoint changes and lets the browser-based path harvest the dashboard's
own API responses directly.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from typing import Any


@dataclass
class Account:
    email: str
    password: str
    # anything extra the client supplies per account (e.g. a card number) rides along:
    extra: dict = field(default_factory=dict)


@dataclass
class MemberRecord:
    email: str
    ok: bool = False
    # the fields the client asked for:
    name: str | None = None
    memberId: str | None = None
    householdId: str | None = None
    card: str | None = None
    status: str | None = None
    points: int | None = None
    dollars: float | None = None
    pcid: str | None = None
    frozen: bool | None = None
    mfaEnabled: bool | None = None
    permissions: str | None = None
    lifetimeBalance: int | None = None
    province: str | None = None
    roles: list = field(default_factory=list)
    segments: list = field(default_factory=list)
    # operational metadata (not part of the client's fields, useful for the run):
    failure: str | None = None          # why this account did not complete
    solver: str | None = None           # which solver produced it
    collected_at: str | None = None     # ISO timestamp
    raw: dict = field(default_factory=dict)  # the matched sub-payloads, for audit

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


def _first(payloads: list[dict], *keys: str) -> Any:
    """Return the first present value for any of `keys` across all payloads (dot-paths ok)."""
    for p in payloads:
        for key in keys:
            cur: Any = p
            ok = True
            for part in key.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    ok = False
                    break
            if ok and cur is not None:
                return cur
    return None


def _perm_from_identities(payloads: list[dict]) -> Any:
    for p in payloads:
        ids = p.get("identities") if isinstance(p, dict) else None
        if isinstance(ids, list):
            for i in ids:
                if isinstance(i, dict) and i.get("permissions"):
                    return i["permissions"]
    return None


def _gather_identities(payloads: list[dict]) -> list[dict]:
    """Every card-identity object the session saw, de-duplicated: the identities-api list
    entries, plus any singular `card` object (same shape), plus a payload that *is* an identity
    (type+identifier+permissions as its own body). The identity shape is
    {memberId,status,type,nickname,identifier,permissions,...}.
    """
    out: list[dict] = []
    seen: set = set()

    def add(o: Any) -> None:
        if isinstance(o, dict) and o.get("identifier"):
            key = (o.get("type"), o.get("identifier"), o.get("id"))
            if key not in seen:
                seen.add(key)
                out.append(o)

    for p in payloads:
        if not isinstance(p, dict):
            continue
        ids = p.get("identities")
        if isinstance(ids, list):
            for i in ids:
                add(i)
        if isinstance(p.get("card"), dict):
            add(p["card"])
        if {"type", "identifier", "permissions"} <= set(p.keys()):
            add(p)
    return out


def _select_card(payloads: list[dict]) -> tuple[dict | None, list[dict]]:
    """Pick the primary card the way the client's own extractor does.

    Among the EARNBURN identities, prefer type == "APP" (the digital/app card, e.g.
    "<name>'s Phone"): that identity's `identifier` is the FULL loyalty barcode. Physical
    CARD/FOB and ECOMMERCE identities report a MASKED last-4 `identifier`, so preferring them
    (as the old code did) yields a truncated number. Returns (chosen, earnburn-ordered list).
    """
    ids = _gather_identities(payloads)
    if not ids:
        return None, []
    earnburn = [i for i in ids if "EARNBURN" in (i.get("permissions") or "")]
    pool = earnburn or ids
    pool = sorted(pool, key=lambda x: 0 if x.get("type") == "APP" else 1)  # stable: APP first
    return pool[0], pool


def _derive_province(payloads: list[dict]) -> Any:
    p = _first(payloads, "profile.address.province", "address.province", "province")
    if isinstance(p, str) and len(p) == 2:
        return p.upper()
    segs = _first(payloads, "member.segments", "segments") or []
    s = set(str(x).lower() for x in segs) if isinstance(segs, list) else set()
    if any("ontario" in x for x in s) or "sdm_on" in s:
        return "ON"
    if "quebec" in s or any("maxi_quebec" in x or x == "sdm_qc" for x in s):
        return "QC"
    if "sdm_ab" in s or any("alberta" in x for x in s):
        return "AB"
    if "sdm_bc" in s or any("british" in x for x in s):
        return "BC"
    return None


def assemble_record(email: str, payloads: list[dict], solver: str = "") -> MemberRecord:
    """Build the client's record by matching known field names across captured JSON payloads.

    `payloads` is every JSON body the authenticated session produced (member, profile, card,
    points, unfreeze, ...). We do not care which URL each came from.
    """
    import datetime as _dt

    rec = MemberRecord(email=email, solver=solver,
                       collected_at=_dt.datetime.now(_dt.timezone.utc).isoformat())

    # the brief's "name" is the SHORT name (preferredName, else givenName) - not "given family"
    rec.name = _first(payloads, "preferredName", "member.preferredName", "profile.preferredName",
                      "profile.givenName", "givenName", "firstName")

    rec.memberId = _first(payloads, "member.id", "memberId", "card.memberId", "id")
    rec.householdId = _first(payloads, "householdId", "member.householdId")
    # The card number. The digital APP identity's `identifier` is the FULL barcode; physical
    # CARD/FOB/ECOMMERCE identities report a MASKED last-4. Select APP-first among the EARNBURN
    # identities, matching the client's own extractor, so we never ship a truncated number.
    chosen_card, card_pool = _select_card(payloads)
    rec.card = _first(payloads, "cardNumber") or (
        chosen_card.get("identifier") if chosen_card else None)
    rec.status = _first(payloads, "member.status", "status", "card.status")
    # "pcid" is the PC id account UUID = the OAuth id_token `sub` claim (NOT the numeric
    # profileId). The solver decodes the token and supplies {"pcid"/"sub": ...}.
    rec.pcid = _first(payloads, "pcid", "sub")

    # points balance: accept int, float (some endpoints return 52340.0) and digit strings.
    # (bool is an int subclass in Python - never let True masquerade as 1 point.)
    pts = _first(payloads, "points.balance", "balance", "pointsBalance")
    if isinstance(pts, bool):
        rec.points = None
    elif isinstance(pts, (int, float)):
        rec.points = int(pts)
    elif isinstance(pts, str) and pts.strip().lstrip("-").isdigit():
        rec.points = int(pts.strip())
    else:
        rec.points = None
    dollars = _first(payloads, "points.dollarsRedeemable", "dollarsRedeemable",
                     "points.lifetimeDollarsRedeemable", "lifetimeDollarsRedeemable")
    try:
        rec.dollars = float(dollars) if dollars is not None else None
    except (TypeError, ValueError):
        rec.dollars = None

    frozen = _first(payloads, "unfreeze.frozen", "frozen")
    rec.frozen = bool(frozen) if frozen is not None else None
    mfa = _first(payloads, "unfreeze.mfaEnabled", "mfaEnabled", "mfaStatus")
    rec.mfaEnabled = bool(mfa) if mfa is not None else None

    # extra fields the client wants surfaced in the MAIN record
    lb = _first(payloads, "points.lifetimeBalance", "lifetimeBalance")
    rec.lifetimeBalance = int(lb) if isinstance(lb, (int, float)) or (
        isinstance(lb, str) and lb.lstrip("-").isdigit()) else None
    rec.roles = _first(payloads, "member.roles", "roles") or []
    rec.segments = _first(payloads, "member.segments", "segments") or []
    rec.permissions = (_first(payloads, "card.permissions", "permissions")
                       or _perm_from_identities(payloads))
    rec.province = _derive_province(payloads)

    # keep the source objects for audit / the client deliverable. The web APIs return each
    # object as the response body itself (not nested under a name), so match them by shape.
    for p in payloads:
        if not isinstance(p, dict):
            continue
        if "identities" in p and "identities" not in rec.raw:
            rec.raw["identities"] = p["identities"]
        elif ("balance" in p or "dollarsRedeemable" in p) and "points" not in rec.raw:
            rec.raw["points"] = p
        elif ("familyName" in p or "givenName" in p) and "profile" not in rec.raw:
            rec.raw["profile"] = p
        elif ("preferredName" in p or "memberSinceDate" in p) and "member" not in rec.raw:
            rec.raw["member"] = p
    # explicit nested objects, if a composite payload carried them
    for name in ("member", "profile", "card", "points", "unfreeze"):
        val = _first(payloads, name)
        if isinstance(val, dict) and name not in rec.raw:
            rec.raw[name] = val

    rec.ok = rec.memberId is not None or rec.points is not None
    if not rec.ok and not rec.failure:
        rec.failure = "authenticated but no member data captured"
    return rec
