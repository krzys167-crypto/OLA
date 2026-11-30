from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from app.agent_firewall import AuthorizeRequest
from app.agent_firewall_signed import SignedDecisionRecord
from app.firewall_state_sqlalchemy import SqlAlchemyFirewallStore


def make_store(url: str) -> SqlAlchemyFirewallStore:
    return SqlAlchemyFirewallStore(url, request_factory=AuthorizeRequest.model_validate, decision_factory=SignedDecisionRecord.model_validate)


def test_parallel_same_nonce_has_exactly_one_commit(tmp_path):
    store = make_store(f"sqlite:///{tmp_path / 'parallel.db'}")
    pending = SignedDecisionRecord(
        request_id="req-parallel", agent_id="agent-1", tenant_id="tenant-1", decision="REVIEW",
        risk_score=84, policy_id="PROD-SHELL-001", policy_version="1.2",
        approval_required=True, approval_status="PENDING", execution_authorized=False,
        request_hash="sha256:" + "a" * 64, evidence_id="ev-decision", evidence_tip_hash="b" * 64,
    )
    store.decisions[pending.request_id] = pending
    nonce = "33333333-3333-4333-8333-333333333333"
    barrier = Barrier(2)

    def attempt(index: int) -> str:
        approved = pending.model_copy(update={
            "approval_status": "APPROVED", "execution_authorized": True,
            "evidence_id": f"ev-approval-{index}", "evidence_tip_hash": str(index + 1) * 64,
        })
        barrier.wait()
        try:
            store.commit_approval_atomic(
                request_id=pending.request_id,
                decision=approved,
                evidence_id=f"ev-approval-{index}",
                evidence={"evidence_id": f"ev-approval-{index}", "request_id": pending.request_id, "tenant_id": "tenant-1", "record_hash": str(index + 1) * 64},
                nonce=nonce,
            )
            return "committed"
        except (ValueError, RuntimeError):
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, (0, 1)))

    assert results.count("committed") == 1
    assert results.count("rejected") == 1
    assert nonce in store.consumed_nonces
    committed_evidence = [key for key in store.evidence if key.startswith("ev-approval-")]
    assert len(committed_evidence) == 1
    assert store.decisions[pending.request_id].approval_status == "APPROVED"
    store.engine.dispose()
