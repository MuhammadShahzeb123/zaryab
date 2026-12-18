"""Write the collected records out, and (optionally) push them to the client's endpoint.

Default sink is a timestamped JSONL file under output/. If settings["push_url"] is set, each
record is also POSTed there (the client can take delivery as a webhook/API). A run summary is
always printed so an operator sees the health at a glance (ok / wrong_password / blocked / mfa).
"""
from __future__ import annotations

import datetime as dt
import json
from collections import Counter
from pathlib import Path

from .models import MemberRecord

# Output location: default <project>/output, overridable via ZARYAB_OUT_DIR (tests,
# deployments that want the data elsewhere). Read at import time.
import os as _os

OUT_DIR = Path(_os.environ.get("ZARYAB_OUT_DIR") or (Path(__file__).resolve().parent.parent / "output"))

# A "record" here may be a MemberRecord (fresh from the collector) or a plain dict (read back
# from the durable progress file for the final write). Normalise to a dict either way.
Record = "MemberRecord | dict"


def _as_dict(r) -> dict:
    return r if isinstance(r, dict) else json.loads(r.to_json())


def write_jsonl(records: list, label: str = "run") -> Path:
    OUT_DIR.mkdir(exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = OUT_DIR / f"{label}_{stamp}.jsonl"
    with path.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(_as_dict(r), ensure_ascii=False) + "\n")
    return path


MAIN_FIELDS = ["name", "email", "memberId", "householdId", "card", "permissions",
               "status", "points", "dollars", "lifetimeBalance", "province",
               "frozen", "mfaEnabled", "roles", "segments", "pcid"]


def write_outputs(records: list, label: str = "run") -> tuple[Path, Path]:
    """Two files: a tight MAIN record (the key fields) + a full DETAILS record (everything,
    incl. the raw source objects) so anything not in MAIN is always findable."""
    OUT_DIR.mkdir(exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    main_path = OUT_DIR / f"{label}_MAIN_{stamp}.jsonl"
    det_path = OUT_DIR / f"{label}_DETAILS_{stamp}.jsonl"
    with main_path.open("w", encoding="utf-8") as mf, det_path.open("w", encoding="utf-8") as df:
        for r in records:
            full = _as_dict(r)
            mf.write(json.dumps({k: full.get(k) for k in MAIN_FIELDS}, ensure_ascii=False) + "\n")
            df.write(json.dumps(full, ensure_ascii=False) + "\n")
    return main_path, det_path


async def push(records: list[MemberRecord], url: str) -> int:
    """POST each record to the client's endpoint; returns how many were accepted."""
    try:
        from curl_cffi.requests import AsyncSession
    except Exception:
        return 0
    import asyncio
    ok = 0

    async with AsyncSession() as http:
        async def one(r):
            nonlocal ok
            try:
                resp = await http.post(url, json=_as_dict(r), timeout=30)
                if resp.status_code < 300:
                    ok += 1
            except Exception:
                pass
        await asyncio.gather(*(one(r) for r in records))
    return ok


def summarize(records: list) -> dict:
    ds = [_as_dict(r) for r in records]
    total = len(ds)
    ok = sum(1 for d in ds if d.get("ok"))
    reasons = Counter(d.get("failure") for d in ds if not d.get("ok"))
    points = sum(d["points"] for d in ds if d.get("ok") and isinstance(d.get("points"), int))
    return {"total": total, "ok": ok, "failed": total - ok,
            "failure_reasons": dict(reasons), "points_total": points}


def print_summary(records: list, path: Path | None = None) -> None:
    s = summarize(records)
    print("\n==== run summary ====")
    print(f"  accounts:  {s['total']}")
    print(f"  collected: {s['ok']}")
    print(f"  failed:    {s['failed']}  {s['failure_reasons']}")
    print(f"  points total (collected): {s['points_total']:,}")
    if path:
        print(f"  output: {path}")
