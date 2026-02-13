# AgentNet Protocol v0.1.0-alpha.1

Status: Engineering Alpha

AgentNet Protocol is a deterministic, signed, auditable agent intent protocol.

## Highlights

- RFC 8785 JCS canonicalization
- SHA-256 `canon_hash`
- Ed25519 signatures (sign raw 32-byte digest)
- Base64url signature encoding (no padding)
- `execution_receipt` schema + receipt signature verification
- Append-only JSONL ledger + full `verify-ledger` tamper detection
- TS + Python parity with crosscheck vectors
- A->B->C roundtrip demo with intentional tamper-fail run

## Included Artifacts

- `spec/AIP-0.md`
- `anchor/core_anchor_v1.json`
- `schemas/intent_object.schema.json`
- `schemas/execution_receipt.schema.json`
- `sdk/ts/*`
- `sdk/py/*`
- `tools/ts_cli/*`
- `tools/py_cli/*`
- `tests/vectors/*`
- `demo/three_agent_roundtrip/*`
- `scripts/acceptance.ps1`

## Validation Snapshot

- TS tests: pass
- Python tests: pass
- Crosscheck: pass
- Demo:
  - positive verification: pass
  - tamper verification: fail as expected

## Known Scope Limits (Intentional)

- No KMS/HSM integration
- No chain/database ledger backend
- No model adapters
- No UI

## Upgrade Intent

This alpha is for protocol validation, implementation feedback, and ecosystem bootstrap.
Production hardening and package publication (npm/PyPI/CI) are planned next.
