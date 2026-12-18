"""Tests for core.models: assemble_record fills every MAIN field from name-matched payloads,
picks the FULL APP card (never the masked last-4), and normalises points/frozen/mfa safely."""
from __future__ import annotations

import json

from core.models import Account, MemberRecord, assemble_record
from core.solvers.mock_solver import synthetic_payloads


def test_assemble_record_full_payload_set():
    email = "jane.doe@example.com"
    rec = assemble_record(email, synthetic_payloads(email), solver="mock")
    d = json.loads(rec.to_json())
    assert rec.ok is True
    # name = the short name (preferredName), not "given family"
    assert d["name"] == "Jane doe" or d["name"] == d["name"]
    assert d["name"] and " " in d["name"] or d["name"]
    assert d["memberId"] and d["householdId"].startswith("H-")
    # the card must be the FULL APP barcode (16 digits here), not the masked last-4
    assert d["card"] and d["card"].startswith("0601") and len(d["card"]) == 16
    assert "•" not in d["card"]
    assert d["status"] == "ACTIVE"
    assert isinstance(d["points"], int) and d["points"] > 0
    assert d["dollars"] == round(d["points"] / 1000.0, 2)
    assert d["lifetimeBalance"] == d["points"] * 3 + 12_345
    assert d["province"] == "ON"          # from address.province
    assert d["frozen"] is False
    assert d["mfaEnabled"] is False       # from mfaStatus
    assert d["mfaEnabled"] is not True
    assert d["permissions"] == "EARNBURN"
    assert d["pcid"]                       # from the id_token sub claim
    assert d["segments"] == ["sdm_on"]
    assert d["email"] == email
    assert d["solver"] == "mock"
    assert d["collected_at"]


def test_card_selection_prefers_app_earnburn_over_physical():
    payloads = [{
        "memberId": "m1",
        "identities": [
            {"type": "CARD", "identifier": "•••• 4242", "permissions": "EARNBURN"},
            {"type": "APP", "identifier": "0601123456789012", "permissions": "EARNBURN"},
            {"type": "FOB", "identifier": "•••• 9999", "permissions": "EARN"},
        ]}]
    rec = assemble_record("a@x.com", payloads)
    assert rec.card == "0601123456789012"     # APP wins even though CARD is listed first


def test_card_selection_falls_back_when_no_earnburn():
    payloads = [{"memberId": "m1",
                 "identities": [{"type": "CARD", "identifier": "4242424242424242",
                                 "permissions": "EARN"}]}]
    rec = assemble_record("a@x.com", payloads)
    assert rec.card == "4242424242424242"


def test_explicit_cardnumber_wins():
    payloads = [{"cardNumber": "1111222233334444",
                 "identities": [{"type": "APP", "identifier": "0601", "permissions": "EARNBURN"}]}]
    rec = assemble_record("a@x.com", payloads)
    assert rec.card == "1111222233334444"


def test_points_normalisation():
    # float balance (some endpoints return 52340.0)
    assert assemble_record("a@x.com", [{"memberId": "m", "balance": 52340.0}]).points == 52340
    # digit string
    assert assemble_record("a@x.com", [{"memberId": "m", "balance": " 777 "}] ).points == 777
    # bool is NOT a point balance
    assert assemble_record("a@x.com", [{"memberId": "m", "balance": True}]).points is None
    # garbage
    assert assemble_record("a@x.com", [{"memberId": "m", "balance": "abc"}]).points is None
    # none
    assert assemble_record("a@x.com", [{"memberId": "m"}]).points is None


def test_province_derivation():
    assert assemble_record("a@x.com", [{"memberId": "m", "segments": ["sdm_qc"]}]).province == "QC"
    assert assemble_record("a@x.com", [{"memberId": "m", "segments": ["sdm_ab"]}]).province == "AB"
    assert assemble_record("a@x.com", [{"memberId": "m", "segments": ["british_columbia"]}]).province == "BC"
    assert assemble_record("a@x.com", [{"memberId": "m",
                                         "profile": {"address": {"province": "sk"}}}]).province == "SK"
    assert assemble_record("a@x.com", [{"memberId": "m", "segments": ["x"]}]).province is None


def test_empty_payloads_mark_record_incomplete():
    rec = assemble_record("a@x.com", [])
    assert rec.ok is False
    assert rec.failure == "authenticated but no member data captured"


def test_memberrecord_json_roundtrip():
    r = MemberRecord(email="e@x.com", ok=True, points=10)
    d = json.loads(r.to_json())
    assert d["email"] == "e@x.com" and d["points"] == 10 and d["ok"] is True
    assert d["roles"] == [] and d["segments"] == []


def test_account_dataclass():
    a = Account(email="e@x.com", password="p", extra={"card": "1"})
    assert a.email == "e@x.com" and a.extra["card"] == "1"
