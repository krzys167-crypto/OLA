# OLA Evidence Format v0.2

## Canonical envelope
```json
{
  "schema": "ola-evidence/v0.2",
  "evidence_id": "ev_<uuid>",
  "event_type": "REQUEST|DECISION|APPROVAL|EXECUTION|BLOCK|FAILURE",
  "request_id": "req_...",
  "tenant_id": "tenant_...",
  "sequence": 1,
  "captured_at": "RFC3339 UTC",
  "source": {"system":"ola-agent-firewall","component":"gateway|policy|human-gate|executor","source_commit":"40-char git SHA","runtime_revision":"optional external revision"},
  "actor": {"type":"agent|human|service","authenticated_subject":"stable verified subject","agent_id":"optional","approver_id":"optional"},
  "action": {"type":"shell.execute","target":"production-api","environment":"production","parameters_hash":"sha256:...","secret_references":[]},
  "policy": {"policy_id":"PROD-SHELL-001","policy_version":"1.2","policy_hash":"sha256:..."},
  "risk": {"score":84,"band":"HIGH","reason_codes":["PRODUCTION","SHELL_EXECUTION"]},
  "decision": {"value":"ALLOW|REVIEW|BLOCK","approval_required":true,"execution_authorized":false},
  "approval": {"status":"NOT_REQUIRED|PENDING|APPROVED|DENIED|EXPIRED","approval_id":null,"request_hash":"sha256:...","approved_by":null,"approved_at":null,"expires_at":null},
  "execution": {"status":"NOT_STARTED|SUCCESS|FAILED|ROLLED_BACK","execution_id":null,"executor_identity":null,"result_reference":null},
  "integrity": {"previous_hash":null,"content_hash":"sha256:...","signature":null,"key_id":null}
}
```

## Canonicalization
Hash UTF-8 JSON with sorted keys and compact separators. Exclude `integrity.content_hash` and signature fields from the preimage. Never store plaintext secrets; store references or redacted hashes.

## Required events
REQUEST, DECISION, every APPROVAL or denial/expiry, every EXECUTION result, BLOCK, and evidence/logging FAILURE. Sequence is monotonic per tenant/request chain.

## Verification
Verify schema, tenant/request binding, source SHA, policy version/hash, request hash, sequence/previous hash, content hash, approval identity/hash/expiry, and execution authority. Any mismatch => BLOCK/verification failure.
