# OLA Human Gate Procedure v0.2

## Entry
Only a deterministic REVIEW decision may enter Human Gate. BLOCK is never reviewable. ALLOW needs no approval.

## Approval package
Present exact request, tenant, authenticated agent, action/target, context fingerprint, policy ID/version/hash, risk score/reasons, impact, rollback, recommendation, request hash, expiry and evidence references.

## Approver checks
1. Authenticate approver and tenant scope.
2. Verify approver role is authorized for policy/action.
3. Recompute request hash and relevant state binding.
4. Confirm policy version is still active.
5. Confirm request is PENDING, not expired, canceled or already executed.
6. Require explicit APPROVE or DENY. Silence/timeout => EXPIRED/BLOCK.

## Commit
Persist approval and Evidence atomically. Approval must bind approval ID, request ID/hash, tenant, approver, decision, timestamp, expiry, policy version/hash and relevant-state hash.

## Execution
Executor re-verifies approval at execution time. Any mismatch, expiry, state drift, tenant mismatch or missing Evidence => BLOCK. Single-use approval by default; repeated execution requires explicit idempotency contract.

## Failure
Evidence persistence failure, approval-store failure or verification failure => no execution. Record FAILURE when safe persistence is available and escalate.
