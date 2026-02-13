import copy
import hashlib
from typing import Any

import rfc8785
from nacl.signing import SigningKey, VerifyKey

from .core import _from_base64url_no_padding, _hex_to_bytes, _to_base64url_no_padding


def receipt_without_signature(receipt: dict[str, Any]) -> dict[str, Any]:
    clone = copy.deepcopy(receipt)
    clone.pop("receipt_sig", None)
    return clone


def compute_receipt_hash(receipt: dict[str, Any]) -> str:
    data = rfc8785.dumps(receipt_without_signature(receipt))
    return hashlib.sha256(data).hexdigest()


def sign_receipt(receipt: dict[str, Any], seed_hex: str) -> dict[str, Any]:
    digest = _hex_to_bytes(compute_receipt_hash(receipt))
    key = SigningKey(_hex_to_bytes(seed_hex))
    sig = key.sign(digest).signature
    out = copy.deepcopy(receipt)
    out["receipt_sig"] = _to_base64url_no_padding(sig)
    return out


def verify_receipt_signature(receipt: dict[str, Any], public_key_hex: str) -> bool:
    if "receipt_sig" not in receipt:
        return False
    try:
        sig = _from_base64url_no_padding(receipt["receipt_sig"])
    except ValueError:
        return False
    if len(sig) != 64:
        return False
    digest = _hex_to_bytes(compute_receipt_hash(receipt))
    try:
        VerifyKey(bytes.fromhex(public_key_hex)).verify(digest, sig)
        return True
    except Exception:
        return False
