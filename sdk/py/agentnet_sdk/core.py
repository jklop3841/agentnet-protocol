import base64
import copy
import hashlib
from typing import Any

import rfc8785
from nacl.signing import SigningKey, VerifyKey


REQUIRED_CORE_FIELDS = [
    "protocol_version",
    "intent_id",
    "issuer",
    "timestamp",
    "payload",
    "security",
]


def _jcs_bytes(value: Any) -> bytes:
    return rfc8785.dumps(value)


def _hex_to_bytes(value: str) -> bytes:
    if len(value) != 64:
        raise ValueError("Expected 64-char hex string")
    return bytes.fromhex(value)


def _to_base64url_no_padding(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _from_base64url_no_padding(value: str) -> bytes:
    if not value or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in value):
        raise ValueError("Invalid base64url signature encoding")
    padded = value + ("=" * ((4 - len(value) % 4) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def intent_without_signature(intent: dict[str, Any]) -> dict[str, Any]:
    clone = copy.deepcopy(intent)
    security = clone.get("security")
    if isinstance(security, dict):
        security.pop("signature", None)
        security.pop("canon_hash", None)
    return clone


def canonical_bytes_for_intent(intent: dict[str, Any]) -> bytes:
    return _jcs_bytes(intent_without_signature(intent))


def compute_canon_hash(intent: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes_for_intent(intent)).hexdigest()


def compute_anchor_hash(anchor: dict[str, Any]) -> str:
    return hashlib.sha256(_jcs_bytes(anchor)).hexdigest()


def public_key_from_seed_hex(seed_hex: str) -> str:
    seed = _hex_to_bytes(seed_hex)
    signing_key = SigningKey(seed)
    return signing_key.verify_key.encode().hex()


def sign_canon_hash(canon_hash_hex: str, seed_hex: str) -> str:
    digest = _hex_to_bytes(canon_hash_hex)
    seed = _hex_to_bytes(seed_hex)
    signing_key = SigningKey(seed)
    signature = signing_key.sign(digest).signature
    return _to_base64url_no_padding(signature)


def verify_canon_hash_signature(
    canon_hash_hex: str, signature_base64url: str, public_key_hex: str
) -> bool:
    try:
        digest = _hex_to_bytes(canon_hash_hex)
        signature = _from_base64url_no_padding(signature_base64url)
    except ValueError:
        return False

    if len(signature) != 64:
        return False

    verify_key = VerifyKey(bytes.fromhex(public_key_hex))
    try:
        verify_key.verify(digest, signature)
        return True
    except Exception:
        return False


def validate_intent_core(intent: dict[str, Any], anchor: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    for field in REQUIRED_CORE_FIELDS:
        if field not in intent:
            errors.append(f"Missing required core field: {field}")

    anchor_core_fields = anchor.get("core_fields", [])
    for key in intent.keys():
        if key not in anchor_core_fields:
            errors.append(f"Unknown top-level field outside extensions rule: {key}")

    security = intent.get("security", {})
    anchor_hash = security.get("anchor_hash") if isinstance(security, dict) else None
    if not anchor_hash:
        errors.append("Missing security.anchor_hash")
    else:
        expected = compute_anchor_hash(anchor)
        if anchor_hash != expected:
            errors.append("security.anchor_hash does not match core anchor hash")

    payload = intent.get("payload", {})
    notes = payload.get("notes") if isinstance(payload, dict) else None
    if not isinstance(notes, list):
        errors.append("payload.notes must be an array")

    canon_hash = None
    try:
        canon_hash = compute_canon_hash(intent)
    except Exception as exc:
        errors.append(f"Canonicalization failed: {exc}")

    return {"ok": len(errors) == 0, "canon_hash": canon_hash, "errors": errors}
