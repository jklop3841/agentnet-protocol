# AgentNet Protocol (AIP v0.1)

Deterministic, signed, auditable agent intent protocol.

AIP standardizes `IntentObject` exchange using RFC8785 canonicalization, cryptographic signatures, execution receipts, and append-only ledger verification.

Release status: `v0.1.0-alpha.1` (Engineering Alpha).

## Why This Exists

Agent pipelines often fail on three basics: intent ambiguity, weak provenance, and poor auditability.
AIP v0.1 addresses those with deterministic structure + deterministic hashing + deterministic verification.

## What It Guarantees

- RFC8785 JCS canonicalization (no custom canon rules)
- `canon_hash = SHA-256(JCS(IntentObject without security.signature and security.canon_hash))`
- Ed25519 signatures over raw 32-byte hash digest
- Base64url signatures without padding
- Anchor enforcement via `anchor/core_anchor_v1.json`
- Signed execution receipts
- Append-only JSONL ledger verification with tamper detection
- TS/Python parity checks via vector crosscheck

## What It Does NOT Do

- No remote key custody (KMS/HSM) in v0.1
- No blockchain/database ledger backend in v0.1
- No model provider adapters in v0.1
- No policy engine or access control layer in v0.1

## What v0.1 Includes

- TS SDK + Python SDK
- TS CLI (`agentnet`) + Python CLI (`agentnet-py`)
- A->B->C demo with positive and tamper-fail runs
- One-command acceptance script

## Repository Layout

```text
agentnet-protocol/
  spec/AIP-0.md
  anchor/core_anchor_v1.json
  schemas/intent_object.schema.json
  schemas/execution_receipt.schema.json
  sdk/ts/*
  sdk/py/*
  tools/ts_cli/*
  tools/py_cli/*
  tests/vectors/*
  demo/three_agent_roundtrip/*
  scripts/acceptance.ps1
```

## Requirements

- Node.js 20+
- pnpm
- Python 3.11+

## 30s Quickstart

```powershell
cd agentnet-protocol
.\scripts\acceptance.ps1
```

## CLI Usage

### TS CLI (`agentnet`)

```powershell
node .\tools\ts_cli\agentnet.mjs canon .\demo\three_agent_roundtrip\intent.template.json
node .\tools\ts_cli\agentnet.mjs sign .\demo\three_agent_roundtrip\intent.template.json --key .\demo\three_agent_roundtrip\keys\issuer.seed.hex --out .\demo\three_agent_roundtrip\intent.signed.json
node .\tools\ts_cli\agentnet.mjs verify .\demo\three_agent_roundtrip\intent.signed.json --pub .\demo\three_agent_roundtrip\keys\issuer.pub.hex --anchor .\anchor\core_anchor_v1.json
node .\tools\ts_cli\agentnet.mjs receipt .\demo\three_agent_roundtrip\intent.signed.json --executor .\demo\three_agent_roundtrip\keys\executor.seed.hex --issuer did:key:z6Mkexecutor --out .\demo\three_agent_roundtrip\receipt.json
node .\tools\ts_cli\agentnet.mjs ledger append .\demo\three_agent_roundtrip\receipt.json --ledger .\demo\three_agent_roundtrip\ledger.jsonl
node .\tools\ts_cli\agentnet.mjs ledger verify .\demo\three_agent_roundtrip\ledger.jsonl --intents .\demo\three_agent_roundtrip\intents_by_id.json --pubkeys .\demo\three_agent_roundtrip\pubkeys_by_did.json
```

### Python CLI (`agentnet-py`)

```powershell
.\.venv\Scripts\python .\tools\py_cli\agentnet.py --help
.\.venv\Scripts\python .\tools\py_cli\agentnet.py canon .\demo\three_agent_roundtrip\intent.template.json
```

## Demo

Run:

```powershell
.\.venv\Scripts\python .\demo\three_agent_roundtrip\run_demo.py
```

Expected output:

```text
Ledger verification: OK
Receipts: 1
Intents verified: 1
No tampering detected.
Ledger verification: FAILED
line 1: invalid receipt signature
```

## Test Commands

- TS: `pnpm --dir .\sdk\ts test`
- Python: `.\.venv\Scripts\python -m pytest -q .\sdk\py`
- Crosscheck: `.\.venv\Scripts\python .\tests\scripts\crosscheck.py`

## Security Notes (v0.1)

- `payload.notes[]` is signed but non-executable
- Core fields are immutable; extensions only in `extensions`
- Ledger verification checks receipt signature, intent signature, intent hash linkage, and duplicate `receipt_id`

## Security Boundaries

- Trust boundary is key ownership and local file integrity
- Ledger integrity is cryptographic, not permission-based
- If private keys are exposed, signature trust is lost
- v0.1 does not provide secure enclave/HSM guarantees

## Scope (v0.1)

v0.1 intentionally excludes:

- Remote KMS/HSM key storage
- Chain/database ledger backends
- LLM provider adapters

## v0.2 Candidate Work

- Adapters for multi-agent frameworks
- KMS integration + key rotation
- Hosted ledger backends
- Visualization/audit UI
