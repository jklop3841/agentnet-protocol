# Public Copy Pack

## GitHub Repository Description (About)

Deterministic, signed, auditable agent intent protocol (RFC8785 + Ed25519 + receipt ledger verification).

## Technical Intro (Short)

AgentNet Protocol (AIP) defines a deterministic `IntentObject` flow with RFC8785 canonicalization, SHA-256 hashing, and Ed25519 signatures. Executions produce signed receipts appended to a JSONL ledger that can be fully re-verified for tampering, signature validity, and intent-hash linkage.

## Non-Technical Intro (Short)

AgentNet makes AI-agent collaboration traceable and trustworthy. It records what an agent intended, who signed it, what happened during execution, and whether any record was changed later.
