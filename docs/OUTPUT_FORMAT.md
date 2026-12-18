# Output structure & the data we collect

## What we extract per account

The target record (the fields the client asked for) is assembled by
`core/models.py:assemble_record`, which scans every JSON payload the authenticated session produced
and matches by **field name** (so it's robust to the backend's endpoints rotating). Fields:

| field | meaning / source |
|---|---|
| `name` | short name (`preferredName`, else `givenName`) |
| `email` | the account email (as supplied) |
| `memberId` | PC Optimum member id |
| `householdId` | household id |
| `card` | **full** loyalty card / barcode number (the digital "APP" identity's `identifier`; physical card/fob identities report only a masked last-4, so APP is preferred) |
| `permissions` | identity permissions string (e.g. `EARNBURN`) |
| `status` | member/card status |
| `points` | points balance (int) |
| `dollars` | dollar value redeemable (float) |
| `lifetimeBalance` | lifetime points |
| `province` | province (from profile address, else inferred from segments) |
| `frozen` | account frozen flag |
| `mfaEnabled` | MFA/2FA flag |
| `roles`, `segments` | member roles / marketing segments |
| `pcid` | PC id account UUID = the OAuth `id_token.sub` claim |

These come from the Bearer-authenticated member endpoints in `core/pcid_http.py:member_pulls`
(`members-api/v2/member`, `.../member/profile|sitrep|card`, `identities-api/.../identities`,
household points/dashboard) — i.e. **direct API reads**, not dashboard scraping.

## Files a run writes (all under `output/`, keyed by `--label`)

Running `python run.py --accounts <file> --label <name>` produces:

- **`<label>.progress.jsonl`** — crash-safe append log, one record per account **as it finishes**
  (flushed per line). This is also the **resume source**: re-running the same `--label` skips any
  account that already reached a terminal verdict (collected / wrong-password / mfa / locked) and
  never logs it in again. It is the authoritative source for the final output (latest record per
  email wins).
- **`<label>.status.json`** — rolling live status an operator or supervisor can poll: done/ok/failed
  counts, failure-reason breakdown, rate/min, ETA, timestamp.
- **`<label>_MAIN_<UTCstamp>.jsonl`** — the tight record (the fields in the table above), one JSON
  object per line.
- **`<label>_DETAILS_<UTCstamp>.jsonl`** — the full record: every MAIN field plus operational
  metadata (`ok`, `failure`, `solver`, `collected_at`) and `raw` (the matched source sub-payloads:
  `member`, `profile`, `points`, `identities`, …) so anything not promoted into MAIN is still
  recoverable.

Optionally, if `settings["push_url"]` is set, each record is also POSTed to that endpoint (webhook
delivery).

## Synthetic examples (illustrative values — not real data)

A **MAIN** line (success):
```json
{"name":"Alex","email":"alex@example.com","memberId":"1234567890","householdId":"H-998877",
 "card":"06012340000012345678","permissions":"EARNBURN","status":"ACTIVE","points":52340,
 "dollars":52.34,"lifetimeBalance":214500,"province":"ON","frozen":false,"mfaEnabled":false,
 "roles":[],"segments":["sdm_on"],"pcid":"00000000-1111-2222-3333-444444444444"}
```

A **DETAILS** line (same account, abbreviated `raw`):
```json
{"email":"alex@example.com","ok":true,"name":"Alex","memberId":"1234567890",
 "householdId":"H-998877","card":"06012340000012345678","status":"ACTIVE","points":52340,
 "dollars":52.34,"pcid":"00000000-1111-2222-3333-444444444444","frozen":false,"mfaEnabled":false,
 "permissions":"EARNBURN","lifetimeBalance":214500,"province":"ON","roles":[],"segments":["sdm_on"],
 "failure":null,"solver":"btrimmed","collected_at":"2026-12-17T04:06:00+00:00",
 "raw":{"member":{"...":"..."},"points":{"balance":52340,"dollarsRedeemable":52.34},
        "identities":[{"type":"APP","identifier":"06012340000012345678","permissions":"EARNBURN"}]}}
```

A **failed** account line (no member data; `failure` explains why — this is how a blocked/locked
account appears):
```json
{"email":"jordan@example.com","ok":false,"failure":"challenge_blocked","solver":"btrimmed",
 "name":null,"memberId":null,"card":null,"points":null,"dollars":null,"pcid":null}
```

`failure` values: `challenge_blocked` (Akamai 403), `wrong_password` (AUTH-3001), `mfa_required`,
`account_locked`, `network_error`. See `docs/TESTING.md` for how these map to the `/login` response.
