# Proxy bandwidth (GB) at 10,000 logins/day

All member traffic egresses a Canadian residential/mobile proxy (one fresh exit per account). The
number that matters for a proxy plan is **GB of residential bandwidth**. Figures below are per
account, then scaled to 10k/day and ~30 days. Prices are intentionally excluded here — size the plan
from the GB.

| Method | Per account | **Per day (10k)** | **Per month (~30d)** |
|---|---|---|---|
| **MAXIMUM — full browser render, no asset blocking** | ~2–4 MB | **~30 GB/day** | **~900 GB/mo** |
| Full browser render, asset-blocking ON (drops images/media/fonts/3rd-party; keeps Akamai + API) | ~0.5–1 MB | ~7 GB/day | ~210 GB/mo |
| **B_TRIMMED (current production method), measured** | ~0.9–1.0 MB | ~9–10 GB/day | ~270–300 GB/mo |
| Request-based own-sensor (Path B, future target, not built) | ~100–300 KB | ~2 GB/day | ~60 GB/mo |

**So the maximum to budget for is ~900 GB/month** (~30 GB/day) — that is the full-render browser path
with no trimming. You would only hit that if you ran the heaviest path unoptimised.

Notes:
- The **current production** path (B_TRIMMED) measured **~0.82 MB for the browser mint** (very stable,
  0.814–0.815 MB across concurrent mints) plus tens of KB for the login/token/member API reads →
  about **1 MB/account**, i.e. ~**270–300 GB/month**. That ~0.8 MB mint is the floor for a browser
  mint — the Akamai scripts must be fetched fresh each time (caching them breaks validation).
- Asset-blocking is ~4× cheaper than a naive full render and is essential at this volume if you use
  the full-browser path.
- The request-based path (~60 GB/mo) is the big win, but it depends on building the request-based
  sensor generator (see `re_assets/`), which is not done.
- These are engineering estimates plus one live measurement (2026-12-05); confirm from the first real
  production run once the `/login` block (see `docs/BRIEF.md` §0) lifts.
