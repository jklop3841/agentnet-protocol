# AgentNet Protocol (AIP) v0.1

Status: Draft v0.1

## 1. Scope

AIP v0.1 defines an interoperable, auditable Intent Object format across agents.
This version fixes canonicalization, hashing, signing input, and anchor validation behavior.

## 2. Normative References

- RFC 8785: JSON Canonicalization Scheme (JCS)
- FIPS 180-4: SHA-256
- RFC 8032: Ed25519

## 3. IntentObject (Core)

Core top-level fields:

- `protocol_version` (string)
- `intent_id` (string)
- `issuer` (string, `did:key` format)
- `timestamp` (string, RFC3339 UTC)
- `payload` (object)
- `security` (object)
- `extensions` (object, optional)

`payload.notes[]` is mandatory in v0.1. It is non-executable metadata:

- MUST participate in canonicalization and signing
- MUST NOT be used as execution branch/decision input

No unknown top-level fields are allowed except `extensions`.

## 4. Canonicalization

Canonicalization MUST use RFC 8785 (JCS) exactly, without custom rules.

For canon hash input, use:

1. Clone IntentObject
2. Remove `security.signature` if present
3. Remove `security.canon_hash` if present
4. Serialize with JCS
5. Use resulting UTF-8 bytes as canonical bytes

## 5. Hash

`canon_hash = hex( SHA-256( canonical_bytes ) )`

- Hex MUST be lowercase, 64 chars

## 6. Signature (Locked Rule)

Signing algorithm: Ed25519

Signed message in v0.1 is the raw 32-byte SHA-256 digest of canonical bytes (not JCS bytes, not hex text bytes).

- `canon_hash` stores lowercase hex encoding of the digest
- `security.signature` stores signature as base64url (no padding)
- Verification MUST decode `security.signature` from base64url, then enforce signature length equals 64 bytes before Ed25519 verify

## 7. Anchor and Tamper Rules

Repository anchor file:

- `anchor/core_anchor_v1.json`

Anchor hash rule:

- `anchor_hash = hex( SHA-256( JCS(core_anchor_v1.json) bytes ) )`
- `IntentObject.security.anchor_hash` MUST equal computed `anchor_hash`

Validator MUST reject when:

- `security.anchor_hash` is missing
- `security.anchor_hash` mismatches anchor file hash
- required core fields are missing/renamed
- extension data appears outside `extensions`

## 8. Extension Rule

All non-core additions MUST be placed under `extensions`.
Core fields are immutable by name and meaning in v0.1.

## 9. Execution Receipt

`execution_receipt` required fields:

- `receipt_id`
- `intent_id`
- `canon_hash` (intent canon hash)
- `issuer` (receipt signer DID)
- `tool_calls`
- `tokens`
- `wall_ms`
- `artifacts_digest`
- `timestamp`
- `receipt_sig`

`receipt_sig` rule in v0.1:

1. Clone receipt
2. Remove `receipt_sig`
3. JCS canonicalize receipt clone
4. SHA-256 digest canonical bytes
5. Ed25519 sign raw 32-byte digest
6. Encode signature as base64url (no padding)

Receipt verify MUST:

1. base64url decode `receipt_sig`
2. enforce decoded signature length is 64 bytes
3. recompute digest from receipt (without `receipt_sig`)
4. Ed25519 verify using issuer public key

## 10. Ledger and verify-ledger

Ledger format is append-only JSONL, one receipt per line.

`verify-ledger` MUST perform full scan and reject when:

- any line is invalid JSON
- `receipt_id` is duplicated
- required signature fields are missing
- receipt signature verification fails
- referenced intent is missing
- receipt `canon_hash` does not equal recomputed intent `canon_hash`
- referenced intent signature verification fails
