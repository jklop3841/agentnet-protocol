import json
import pathlib

from agentnet_sdk.core import (
    compute_canon_hash,
    public_key_from_seed_hex,
    sign_canon_hash,
)
from agentnet_sdk.receipt import compute_receipt_hash, sign_receipt

ROOT = pathlib.Path(__file__).resolve().parents[2]
VECTORS_DIR = ROOT / "tests" / "vectors"

ANCHOR_HASH = "65f26e73147f6847dc497e91eef3bb39f7b5576839915d5b31a101ad48a6b226"
SEEDS = [
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
    "0101010101010101010101010101010101010101010101010101010101010101",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]


def make_intent(idx: int, variant: int) -> dict:
    payload = {"notes": [f"note-{idx}", "immutable"], "value": idx}
    if variant == 1:
        payload["unicode"] = "你好-🙂"
    elif variant == 2:
        payload["numbers"] = [0, -0.0, 1.25e3, 1.0]
    elif variant == 3:
        payload["empty_arr"] = []
        payload["empty_obj"] = {}
    elif variant == 4:
        payload["nested"] = {"b": [3, 2, 1], "a": {"z": False, "x": None}}

    return {
        "protocol_version": "0.1",
        "intent_id": f"intent-{idx:03d}",
        "issuer": "did:key:z6Mktestissuer",
        "timestamp": f"2026-02-13T12:{idx:02d}:00Z",
        "payload": payload,
        "security": {"anchor_hash": ANCHOR_HASH},
        "extensions": {"trace": {"hop": idx % 3}},
    }


def make_receipt(intent: dict, idx: int) -> dict:
    return {
        "receipt_id": f"receipt-{idx:03d}",
        "intent_id": intent["intent_id"],
        "canon_hash": compute_canon_hash(intent),
        "issuer": "did:key:z6Mkexecutor",
        "tool_calls": idx % 3,
        "tokens": idx * 111,
        "wall_ms": 1000 + idx,
        "artifacts_digest": ("ab" * 31) + f"{idx % 16:x}{(idx + 1) % 16:x}",
        "timestamp": f"2026-02-13T13:{idx:02d}:00Z",
    }


def write_canon_cases() -> list[dict]:
    cases = []
    for i in range(1, 21):
        intent = make_intent(i, i % 5)
        cases.append(
            {
                "id": f"canon-{i:02d}",
                "intent": intent,
                "expected_canon_hash": compute_canon_hash(intent),
            }
        )
    path = VECTORS_DIR / "canon_cases.json"
    path.write_text(json.dumps({"cases": cases}, ensure_ascii=False, indent=2), encoding="utf-8")
    return cases


def write_signature_cases(canon_cases: list[dict]) -> None:
    positives = []
    for i in range(10):
        case = canon_cases[i]
        seed = SEEDS[i % len(SEEDS)]
        canon_hash = case["expected_canon_hash"]
        positives.append(
            {
                "id": f"sig-pos-{i+1:02d}",
                "kind": "positive",
                "intent": case["intent"],
                "seed_hex": seed,
                "public_key_hex": public_key_from_seed_hex(seed),
                "expected_canon_hash": canon_hash,
                "expected_signature_base64url": sign_canon_hash(canon_hash, seed),
            }
        )

    negatives = []
    for i in range(10):
        pos = positives[i]
        tampered = json.loads(json.dumps(pos["intent"]))
        if i % 3 == 0:
            tampered["payload"]["notes"][0] = f"tampered-notes-{i}"
        elif i % 3 == 1:
            tampered["timestamp"] = f"2026-02-14T00:{i:02d}:00Z"
        else:
            tampered["security"]["anchor_hash"] = "0" * 64
        negatives.append(
            {
                "id": f"sig-neg-{i+1:02d}",
                "kind": "negative",
                "tampered_intent": tampered,
                "public_key_hex": pos["public_key_hex"],
                "expected_signature_base64url": pos["expected_signature_base64url"],
            }
        )

    path = VECTORS_DIR / "signature_cases.json"
    path.write_text(
        json.dumps({"cases": positives + negatives}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def write_receipt_cases(canon_cases: list[dict]) -> None:
    seed = SEEDS[0]
    pub = public_key_from_seed_hex(seed)
    cases = []
    for i in range(1, 11):
        intent = canon_cases[i - 1]["intent"]
        receipt = make_receipt(intent, i)
        signed = sign_receipt(receipt, seed)
        replay = json.loads(json.dumps(signed))
        replay["wall_ms"] = signed["wall_ms"] + 15
        replay_signed = sign_receipt(replay, seed)
        cases.append(
            {
                "id": f"receipt-{i:02d}",
                "intent": intent,
                "public_key_hex": pub,
                "receipt": signed,
                "expected_receipt_hash": compute_receipt_hash(signed),
                "replay_receipt": replay_signed,
            }
        )
    path = VECTORS_DIR / "receipt_cases.json"
    path.write_text(json.dumps({"cases": cases}, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> None:
    VECTORS_DIR.mkdir(parents=True, exist_ok=True)
    canon_cases = write_canon_cases()
    write_signature_cases(canon_cases)
    write_receipt_cases(canon_cases)
    print("generated vectors")


if __name__ == "__main__":
    main()
