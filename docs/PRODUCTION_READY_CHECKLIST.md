# OLA Production Gate Checklist

Repository: `krzysztofcieciwa07-ship-it/OLA`

Global rule: no compensation. Any required `FAIL`, `INVALID`, `PENDING`, missing evidence, or SHA mismatch means `NO-GO`.

## P0 - Integrity and recoverability
- [ ] Expected SHA equals checkout SHA and Evidence Pack SHA.
- [ ] PostgreSQL reports major version 17.
- [ ] Exactly one Alembic head exists; upgrade and current-head checks pass.
- [ ] Tables `ola_firewall_state` and `ola_firewall_consumed_nonce` satisfy the migration contract.
- [ ] State A includes requests, decisions, evidence, executions, consumed nonces, and Alembic revision.
- [ ] `pg_dump -Fc` archive is non-empty, readable, and digest-valid.
- [ ] Destructive restore is restricted to the isolated database `ola_test`.
- [ ] Restore target is empty and `pg_restore --exit-on-error` succeeds.
- [ ] Canonical State A equals State B.
- [ ] Evidence V4 tenant, sequence, `prev_hash`, `record_hash`, and tip remain valid.
- [ ] Consumed nonce: 32 attempts, 0 commits, 32 rejects.
- [ ] New nonce: 32 attempts, 1 commit, 31 rejects.
- [ ] Backup manifest passes schema and semantic validation.

## P1 - Security and continuity
- [ ] Database/runtime UTC delta is at most 500 ms.
- [ ] Expired, future, unsigned, or tampered approval fails closed.
- [ ] Transaction rollback leaves no partial decision, Evidence, or nonce.
- [ ] Firewall state and nonce survive process restart.
- [ ] Parallel nonce tests produce no unexpected errors.
- [ ] Evidence V4 contract and lifecycle tests pass.
- [ ] Cross-tenant access remains blocked.
- [ ] Metrics reports validate against Draft 2020-12 schemas.

## P2 - CI and evidence
- [ ] `requirements-test.lock` installs and `pip check` passes.
- [ ] Full `python -m pytest -q` passes.
- [ ] Existing final production, provenance, state continuity, and Evidence V4 workflows remain green.
- [ ] Workflow permissions are least privilege and mandatory steps do not ignore failures.
- [ ] Third-party actions are pinned to approved immutable SHAs before Production GO.
- [ ] Evidence Pack includes dump, digest, manifest, states, Evidence reports, nonce reports, UTC report, JUnit, and exact-source record.
- [ ] Evidence Pack contains no credentials, tokens, or private keys.
- [ ] Human Gate remains separate from the GO-candidate workflow.

## P3 - Production assurance
- [ ] Deployment remains separate from integration testing.
- [ ] Approval is bound to source SHA and Evidence Pack digest.
- [ ] A production backup exists before rollout.
- [ ] Restore rehearsal provides measured RTO and RPO evidence.
- [ ] Rollback owner, abort authority, escalation path, and observation windows are defined.
- [ ] Post-deployment Evidence V4, UTC, tenant isolation, and nonce replay checks run.
- [ ] Monitoring covers migration failure, Evidence chain failure, nonce replay, and clock drift.
- [ ] Backup retention, encryption, access, deletion, and key-rotation policies are approved.
- [ ] Production sign-off records approver, timestamp, SHA, Evidence Pack digest, and decision.
