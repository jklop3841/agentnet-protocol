import json
import pathlib

from agentnet_sdk.core import (
    compute_canon_hash,
    public_key_from_seed_hex,
    sign_canon_hash,
    verify_canon_hash_signature,
)
from agentnet_sdk.ledger import verify_ledger
from agentnet_sdk.receipt import compute_receipt_hash, verify_receipt_signature


ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_canon_vectors():
    vectors = json.loads((ROOT / "tests/vectors/canon_cases.json").read_text(encoding="utf-8"))
    for item in vectors["cases"]:
        assert compute_canon_hash(item["intent"]) == item["expected_canon_hash"], item["id"]


def test_signature_vectors():
    vectors = json.loads((ROOT / "tests/vectors/signature_cases.json").read_text(encoding="utf-8"))
    for item in vectors["cases"]:
        if item["kind"] == "positive":
            computed = compute_canon_hash(item["intent"])
            assert computed == item["expected_canon_hash"], item["id"]
            assert public_key_from_seed_hex(item["seed_hex"]) == item["public_key_hex"], item["id"]
            sig = sign_canon_hash(computed, item["seed_hex"])
            assert sig == item["expected_signature_base64url"], item["id"]
            assert verify_canon_hash_signature(
                computed, sig, item["public_key_hex"]
            ), item["id"]
        else:
            tampered_hash = compute_canon_hash(item["tampered_intent"])
            assert not verify_canon_hash_signature(
                tampered_hash,
                item["expected_signature_base64url"],
                item["public_key_hex"],
            ), item["id"]


def test_signature_rejects_wrong_length():
    seed_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    digest_hex = "aa" * 32
    public_key = public_key_from_seed_hex(seed_hex)
    assert not verify_canon_hash_signature(digest_hex, "AQ", public_key)


def test_receipt_vectors():
    vectors = json.loads((ROOT / "tests/vectors/receipt_cases.json").read_text(encoding="utf-8"))
    for item in vectors["cases"]:
        assert compute_receipt_hash(item["receipt"]) == item["expected_receipt_hash"], item["id"]
        assert verify_receipt_signature(item["receipt"], item["public_key_hex"]), item["id"]

        a = dict(item["receipt"])
        b = dict(item["replay_receipt"])
        a.pop("receipt_sig")
        b.pop("receipt_sig")
        assert a["intent_id"] == b["intent_id"], item["id"]
        assert a["canon_hash"] == b["canon_hash"], item["id"]
        assert a["issuer"] == b["issuer"], item["id"]
        assert a["tool_calls"] == b["tool_calls"], item["id"]
        assert a["tokens"] == b["tokens"], item["id"]
        assert a["artifacts_digest"] == b["artifacts_digest"], item["id"]
        assert a["timestamp"] == b["timestamp"], item["id"]


def test_verify_ledger_tamper_and_duplicate():
    seed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    intent_pub = public_key_from_seed_hex(seed)
    vectors = json.loads((ROOT / "tests/vectors/receipt_cases.json").read_text(encoding="utf-8"))
    receipt = vectors["cases"][0]["receipt"]
    intent_linked = dict(vectors["cases"][0]["intent"])
    canon = compute_canon_hash(intent_linked)
    intent_linked["security"]["signature"] = sign_canon_hash(canon, seed)
    ok = verify_ledger(
        [receipt],
        {receipt["intent_id"]: intent_linked},
        {
            "did:key:z6Mktestissuer": intent_pub,
            receipt["issuer"]: vectors["cases"][0]["public_key_hex"],
        },
    )
    assert ok["ok"]

    tampered = dict(receipt)
    tampered["tokens"] = tampered["tokens"] + 1
    bad = verify_ledger(
        [tampered],
        {tampered["intent_id"]: intent_linked},
        {
            "did:key:z6Mktestissuer": intent_pub,
            tampered["issuer"]: vectors["cases"][0]["public_key_hex"],
        },
    )
    assert not bad["ok"]

    dup = verify_ledger(
        [receipt, receipt],
        {receipt["intent_id"]: intent_linked},
        {
            "did:key:z6Mktestissuer": intent_pub,
            receipt["issuer"]: vectors["cases"][0]["public_key_hex"],
        },
    )
    assert not dup["ok"]
