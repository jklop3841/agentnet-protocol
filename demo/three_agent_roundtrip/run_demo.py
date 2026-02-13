import json
from pathlib import Path

from agentnet_sdk import (
    append_ledger_receipt,
    compute_canon_hash,
    load_ledger_receipts,
    public_key_from_seed_hex,
    sign_canon_hash,
    verify_ledger,
)
from agentnet_sdk.receipt import sign_receipt


ROOT = Path(__file__).resolve().parents[2]
DEMO_DIR = Path(__file__).resolve().parent
LEDGER_PATH = DEMO_DIR / "ledger.jsonl"
INTENTS_BY_ID_PATH = DEMO_DIR / "intents_by_id.json"
PUBKEYS_PATH = DEMO_DIR / "pubkeys_by_did.json"


SEED_ISSUER_A = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
SEED_EXECUTOR_B = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"

DID_A = "did:key:z6Mktestissuer"
DID_B = "did:key:z6Mkexecutor"


def write_json(path: Path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_intent():
    intent = {
        "protocol_version": "0.1",
        "intent_id": "intent-demo-001",
        "issuer": DID_A,
        "timestamp": "2026-02-13T15:00:00Z",
        "payload": {
            "notes": ["A->B->C demo immutable note"],
            "task": "demo roundtrip",
        },
        "security": {
            "anchor_hash": "65f26e73147f6847dc497e91eef3bb39f7b5576839915d5b31a101ad48a6b226"
        },
        "extensions": {"demo": {"hop": "A"}},
    }
    canon_hash = compute_canon_hash(intent)
    intent["security"]["canon_hash"] = canon_hash
    intent["security"]["signature"] = sign_canon_hash(canon_hash, SEED_ISSUER_A)
    return intent


def build_receipt(intent):
    receipt = {
        "receipt_id": "receipt-demo-001",
        "intent_id": intent["intent_id"],
        "canon_hash": compute_canon_hash(intent),
        "issuer": DID_B,
        "tool_calls": 1,
        "tokens": 42,
        "wall_ms": 150,
        "artifacts_digest": "ab" * 32,
        "timestamp": "2026-02-13T15:00:02Z",
    }
    return sign_receipt(receipt, SEED_EXECUTOR_B)


def verify_and_print(ledger_path: Path):
    receipts = load_ledger_receipts(ledger_path)
    intents_by_id = json.loads(INTENTS_BY_ID_PATH.read_text(encoding="utf-8"))
    pubkeys = json.loads(PUBKEYS_PATH.read_text(encoding="utf-8"))
    result = verify_ledger(receipts, intents_by_id, pubkeys)
    if result["ok"]:
        print("Ledger verification: OK")
        print(f"Receipts: {len(receipts)}")
        print(f"Intents verified: {len({r['intent_id'] for r in receipts})}")
        print("No tampering detected.")
    else:
        print("Ledger verification: FAILED")
        for err in result["errors"]:
            print(err)


def main():
    if LEDGER_PATH.exists():
        LEDGER_PATH.unlink()

    intent = build_intent()
    receipt = build_receipt(intent)
    write_json(INTENTS_BY_ID_PATH, {intent["intent_id"]: intent})
    write_json(
        PUBKEYS_PATH,
        {
            DID_A: public_key_from_seed_hex(SEED_ISSUER_A),
            DID_B: public_key_from_seed_hex(SEED_EXECUTOR_B),
        },
    )
    append_ledger_receipt(LEDGER_PATH, receipt)

    verify_and_print(LEDGER_PATH)

    text = LEDGER_PATH.read_text(encoding="utf-8")
    LEDGER_PATH.write_text(text.replace('"tokens": 42', '"tokens": 43', 1), encoding="utf-8")
    verify_and_print(LEDGER_PATH)


if __name__ == "__main__":
    main()
