import pytest
from app.agent_firewall import AuthorizeRequest
from app.agent_firewall_signed import SignedDecisionRecord
from app.firewall_state_sqlalchemy import SqlAlchemyFirewallStore


def make_store(url: str) -> SqlAlchemyFirewallStore:
    return SqlAlchemyFirewallStore(url, request_factory=AuthorizeRequest.model_validate, decision_factory=SignedDecisionRecord.model_validate)


def test_approval_transaction_rolls_back_decision_evidence_and_nonce(tmp_path):
    store = make_store(f"sqlite:///{tmp_path / 'rollback.db'}")
    pending = SignedDecisionRecord(
        request_id="req-rollback", agent_id="agent-1", tenant_id="tenant-1", decision="REVIEW",
        risk_score=84, policy_id="PROD-SHELL-001", policy_version="1.2",
        approval_required=True, approval_status="PENDING", execution_authorized=False,
        request_hash="sha256:" + "a" * 64, evidence_id="ev-decision", evidence_tip_hash="b" * 64,
    )
    store.decisions[pending.request_id] = pending
    approved = pending.model_copy(update={"approval_status": "APPROVED", "execution_authorized": True, "evidence_id": "ev-approval", "evidence_tip_hash": "c" * 64})
    nonce = "22222222-2222-4222-8222-222222222222"
    store.fail_atomic_approval_for_test = True

    with pytest.raises(RuntimeError, match="injected atomic approval failure"):
        store.commit_approval_atomic(
            request_id=pending.request_id,
            decision=approved,
            evidence_id="ev-approval",
            evidence={"evidence_id": "ev-approval", "request_id": pending.request_id, "tenant_id": "tenant-1", "record_hash": "c" * 64},
            nonce=nonce,
        )

    restored = store.decisions[pending.request_id]
    assert restored.approval_status == "PENDING"
    assert restored.execution_authorized is False
    assert "ev-approval" not in store.evidence
    assert nonce not in store.consumed_nonces
    store.engine.dispose()
