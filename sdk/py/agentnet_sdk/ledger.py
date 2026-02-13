import json
from pathlib import Path
from typing import Any

from .core import compute_canon_hash, verify_canon_hash_signature
from .receipt import verify_receipt_signature


def append_ledger_receipt(ledger_path: str | Path, receipt: dict[str, Any]) -> None:
    with open(ledger_path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(receipt, ensure_ascii=False) + "\n")


def load_ledger_receipts(ledger_path: str | Path) -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    with open(ledger_path, "r", encoding="utf-8") as f:
        for idx, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                receipts.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on ledger line {idx}") from exc
    return receipts


def verify_ledger(
    receipts: list[dict[str, Any]],
    intents_by_id: dict[str, dict[str, Any]],
    public_keys_by_did: dict[str, str],
) -> dict[str, Any]:
    errors: list[str] = []
    seen_ids: set[str] = set()

    for idx, receipt in enumerate(receipts, start=1):
        receipt_id = receipt.get("receipt_id")
        if not receipt_id:
            errors.append(f"line {idx}: missing receipt_id")
            continue
        if receipt_id in seen_ids:
            errors.append(f"line {idx}: duplicate receipt_id {receipt_id}")
            continue
        seen_ids.add(receipt_id)

        if not receipt.get("receipt_sig"):
            errors.append(f"line {idx}: missing receipt_sig")
            continue
        receipt_pub = public_keys_by_did.get(receipt.get("issuer", ""))
        if not receipt_pub:
            errors.append(f"line {idx}: missing public key for receipt issuer")
            continue
        if not verify_receipt_signature(receipt, receipt_pub):
            errors.append(f"line {idx}: invalid receipt signature")
            continue

        intent_id = receipt.get("intent_id")
        intent = intents_by_id.get(intent_id, None)
        if not intent:
            errors.append(f"line {idx}: missing referenced intent {intent_id}")
            continue
        recomputed_hash = compute_canon_hash(intent)
        if recomputed_hash != receipt.get("canon_hash"):
            errors.append(f"line {idx}: intent canon_hash mismatch")
            continue

        intent_sig = intent.get("security", {}).get("signature")
        if not intent_sig:
            errors.append(f"line {idx}: missing intent signature")
            continue
        intent_pub = public_keys_by_did.get(intent.get("issuer", ""))
        if not intent_pub:
            errors.append(f"line {idx}: missing public key for intent issuer")
            continue
        if not verify_canon_hash_signature(recomputed_hash, intent_sig, intent_pub):
            errors.append(f"line {idx}: invalid intent signature")
            continue

    return {"ok": len(errors) == 0, "errors": errors}
