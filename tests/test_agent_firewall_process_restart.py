from app.agent_firewall import AuthorizeRequest
from app.agent_firewall_signed import SignedDecisionRecord
from app.firewall_state_sqlalchemy import SqlAlchemyFirewallStore


def make_store(url: str) -> SqlAlchemyFirewallStore:
    return SqlAlchemyFirewallStore(
        url,
        request_factory=AuthorizeRequest.model_validate,
        decision_factory=SignedDecisionRecord.model_validate,
    )


def test_state_and_consumed_nonce_survive_process_restart(tmp_path):
    url = f"sqlite:///{tmp_path / 'restart.db'}"
    first = make_store(url)
    request = AuthorizeRequest.model_validate({
        "request_id": "req-restart",
        "agent_id": "agent-1",
        "tenant_id": "tenant-1",
        "action": {"type": "shell.execute", "target": "production", "parameters": {}},
        "context": {"environment": "production", "reason": "restart test"},
    })
    decision = SignedDecisionRecord(
        request_id="req-restart",
        agent_id="agent-1",
        tenant_id="tenant-1",
        decision="REVIEW",
        risk_score=84,
        policy_id="PROD-SHELL-001",
        policy_version="1.2",
        approval_required=True,
        approval_status="APPROVED",
        execution_authorized=True,
        request_hash="sha256:" + "a" * 64,
        evidence_id="ev-restart",
        evidence_tip_hash="b" * 64,
    )
    nonce = "11111111-1111-4111-8111-111111111111"
    first.requests[request.request_id] = request
    first.decisions[decision.request_id] = decision
    first.evidence["ev-restart"] = {
        "evidence_id": "ev-restart",
        "request_id": "req-restart",
        "tenant_id": "tenant-1",
        "record_hash": "b" * 64,
    }
    first.consumed_nonces.add(nonce)
    first.engine.dispose()

    # A new Store instance represents a new application process.
    second = make_store(url)
    assert second.requests["req-restart"].agent_id == "agent-1"
    assert second.decisions["req-restart"].approval_status == "APPROVED"
    assert second.decisions["req-restart"].execution_authorized is True
    assert second.evidence["ev-restart"]["record_hash"] == "b" * 64
    assert nonce in second.consumed_nonces
    second.engine.dispose()
