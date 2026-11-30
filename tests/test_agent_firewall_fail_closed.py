from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.agent_firewall import store
from app.server import app
from tests.firewall_approval_helpers import signed_approval

client = TestClient(app)


def setup_function():
    store.reset()


def agent_headers(agent="coding-agent-01", tenant="tenant-001"):
    return {"X-Agent-Identity": agent, "X-Tenant-ID": tenant}


def approver_headers(approver="security-owner", tenant="tenant-001"):
    return {"X-Approver-Identity": approver, "X-Tenant-ID": tenant}


def create_review():
    response = client.post("/v1/authorize", headers=agent_headers(), json={
        "request_id": "req-review", "agent_id": "coding-agent-01", "tenant_id": "tenant-001",
        "action": {"type": "shell.execute", "target": "production", "parameters": {}},
        "context": {"environment": "production", "user_id": "operator-001", "reason": "fail closed"},
    })
    assert response.status_code == 200
    return response.json()


def test_unsigned_approval_is_rejected():
    decision = create_review()
    response = client.post("/v1/approve", headers=approver_headers(), json={
        "request_id": "req-review", "request_hash": decision["request_hash"], "approved": True,
    })
    assert response.status_code == 422
    assert store.decisions["req-review"].execution_authorized is False


def test_tampered_signature_is_rejected_without_state_mutation():
    decision = create_review()
    envelope = signed_approval(decision)
    envelope["payload"]["reason"] = "tampered"
    before = len(store.evidence)
    response = client.post("/v1/approve", headers=approver_headers(), json={"envelope": envelope})
    assert response.status_code == 403
    assert store.decisions["req-review"].approval_status == "PENDING"
    assert len(store.evidence) == before


def test_expired_approval_is_rejected():
    decision = create_review()
    now = datetime.now(timezone.utc)
    envelope = signed_approval(decision, issued_at=now - timedelta(minutes=6), expires_at=now - timedelta(minutes=1))
    response = client.post("/v1/approve", headers=approver_headers(), json={"envelope": envelope})
    assert response.status_code == 403
    assert store.decisions["req-review"].execution_authorized is False


def test_nonce_replay_is_rejected():
    decision = create_review()
    envelope = signed_approval(decision)
    first = client.post("/v1/approve", headers=approver_headers(), json={"envelope": envelope})
    assert first.status_code == 200
    # Restore only PENDING to prove nonce storage independently blocks replay.
    stored = store.decisions["req-review"]
    store.decisions["req-review"] = stored.model_copy(update={"approval_status": "PENDING", "execution_authorized": False})
    second = client.post("/v1/approve", headers=approver_headers(), json={"envelope": envelope})
    assert second.status_code == 403


def test_subject_tenant_policy_and_evidence_binding_are_enforced():
    decision = create_review()
    for envelope, headers in [
        (signed_approval(decision, approver_id="other"), approver_headers()),
        (signed_approval(decision, tenant_id="tenant-002"), approver_headers()),
        (signed_approval({**decision, "policy_version": "9.9"}), approver_headers()),
        (signed_approval({**decision, "evidence_tip_hash": "0" * 64}), approver_headers()),
    ]:
        response = client.post("/v1/approve", headers=headers, json={"envelope": envelope})
        assert response.status_code == 403
        assert store.decisions["req-review"].execution_authorized is False


def test_missing_evidence_key_fails_closed(monkeypatch):
    monkeypatch.delenv("OLA_EVIDENCE_V4_KEYRING_JSON", raising=False)
    monkeypatch.delenv("OLA_EVIDENCE_V4_ACTIVE_KEY_ID", raising=False)
    store.reset()
    response = client.post("/v1/authorize", headers=agent_headers(), json={
        "request_id": "req-no-evidence", "agent_id": "coding-agent-01", "tenant_id": "tenant-001",
        "action": {"type": "repository.read", "target": "development", "parameters": {}},
        "context": {"environment": "development"},
    })
    assert response.status_code == 503
    assert "req-no-evidence" not in store.decisions
