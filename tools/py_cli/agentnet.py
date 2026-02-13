#!/usr/bin/env python
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from agentnet_sdk import (
    append_ledger_receipt,
    canonical_bytes_for_intent,
    compute_canon_hash,
    load_ledger_receipts,
    sign_canon_hash,
    validate_intent_core,
    verify_canon_hash_signature,
    verify_ledger,
)
from agentnet_sdk.receipt import sign_receipt


def read_json(path: str):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: str, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_text(path: str):
    return Path(path).read_text(encoding="utf-8").strip()


def cmd_canon(args):
    intent = read_json(args.intent)
    print(canonical_bytes_for_intent(intent).decode("utf-8"))


def cmd_sign(args):
    intent = read_json(args.intent)
    canon_hash = compute_canon_hash(intent)
    intent.setdefault("security", {})
    intent["security"]["canon_hash"] = canon_hash
    intent["security"]["signature"] = sign_canon_hash(canon_hash, read_text(args.key))
    if args.out:
        write_json(args.out, intent)
    else:
        print(json.dumps(intent, ensure_ascii=False, indent=2))


def cmd_verify(args):
    intent = read_json(args.intent)
    anchor = read_json(args.anchor)
    core = validate_intent_core(intent, anchor)
    if not core["ok"]:
        raise SystemExit(f"Intent core invalid: {'; '.join(core['errors'])}")
    sig = intent.get("security", {}).get("signature")
    if not sig:
        raise SystemExit("Missing intent security.signature")
    if not verify_canon_hash_signature(core["canon_hash"], sig, read_text(args.pub)):
        raise SystemExit("Intent signature verify failed")
    print("Intent verification: OK")


def cmd_receipt(args):
    intent = read_json(args.intent)
    receipt = {
        "receipt_id": f"receipt-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
        "intent_id": intent["intent_id"],
        "canon_hash": compute_canon_hash(intent),
        "issuer": args.issuer,
        "tool_calls": args.tool_calls,
        "tokens": args.tokens,
        "wall_ms": args.wall_ms,
        "artifacts_digest": args.artifacts_digest,
        "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    signed = sign_receipt(receipt, read_text(args.executor))
    if args.out:
        write_json(args.out, signed)
    else:
        print(json.dumps(signed, ensure_ascii=False, indent=2))


def cmd_ledger_append(args):
    append_ledger_receipt(args.ledger, read_json(args.receipt))
    print(f"Ledger append: OK ({args.ledger})")


def cmd_ledger_verify(args):
    receipts = load_ledger_receipts(args.ledger)
    result = verify_ledger(receipts, read_json(args.intents), read_json(args.pubkeys))
    if not result["ok"]:
        print("Ledger verification: FAILED")
        for err in result["errors"]:
            print(err)
        raise SystemExit(2)
    print("Ledger verification: OK")
    print(f"Receipts: {len(receipts)}")
    print(f"Intents verified: {len({r['intent_id'] for r in receipts})}")
    print("No tampering detected.")


def main():
    parser = argparse.ArgumentParser(prog="agentnet-py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_canon = sub.add_parser("canon")
    p_canon.add_argument("intent")
    p_canon.set_defaults(func=cmd_canon)

    p_sign = sub.add_parser("sign")
    p_sign.add_argument("intent")
    p_sign.add_argument("--key", required=True)
    p_sign.add_argument("--out")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("intent")
    p_verify.add_argument("--pub", required=True)
    p_verify.add_argument("--anchor", default="anchor/core_anchor_v1.json")
    p_verify.set_defaults(func=cmd_verify)

    p_receipt = sub.add_parser("receipt")
    p_receipt.add_argument("intent")
    p_receipt.add_argument("--executor", required=True)
    p_receipt.add_argument("--issuer", required=True)
    p_receipt.add_argument("--tool-calls", type=int, default=0)
    p_receipt.add_argument("--tokens", type=int, default=0)
    p_receipt.add_argument("--wall-ms", type=int, default=0)
    p_receipt.add_argument("--artifacts-digest", default="0" * 64)
    p_receipt.add_argument("--out")
    p_receipt.set_defaults(func=cmd_receipt)

    p_ledger = sub.add_parser("ledger")
    ledger_sub = p_ledger.add_subparsers(dest="ledger_cmd", required=True)

    p_append = ledger_sub.add_parser("append")
    p_append.add_argument("receipt")
    p_append.add_argument("--ledger", required=True)
    p_append.set_defaults(func=cmd_ledger_append)

    p_verify_ledger = ledger_sub.add_parser("verify")
    p_verify_ledger.add_argument("ledger")
    p_verify_ledger.add_argument("--intents", required=True)
    p_verify_ledger.add_argument("--pubkeys", required=True)
    p_verify_ledger.set_defaults(func=cmd_ledger_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
