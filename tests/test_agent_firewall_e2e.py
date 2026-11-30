from fastapi.testclient import TestClient

from app.agent_firewall import store
from app.server import app

client = TestClient(app)


def setup_function():
    store.reset()


def agent_headers(agent="coding-agent-01", tenant="tenant-001"):
    return {"X-Agent-Identity": agent, "X-Tenant-ID": tenant}


def approver_headers(approver="security-owner", tenant="tenant-001"):
    return {"X-Approver-Identity": approver, "X-Tenant-ID": tenant}


def request(request_id, action_type, environment="development"):
    return {
        "request_id": request_id,
        "agent_id": "coding-agent-01",
        "tenant_id": "tenant-001",
        "action": {
            "type": action_type,
            "target": environment,
            "parameters": {},
        },
        "context": {
            "environment": environment,
            "user_id": "operator-001",
            "reason": "E2E authorization test",
        },
    }


def test_allow_path_executes_and_generates_evidence():
    response = client.post(
        "/v1/authorize",
        headers=agent_headers(),
        json=request("req-allow", "repository.read"),
    )
    assert response.status_code == 200
    decision = response.json()
    assert decision["decision"] == "ALLOW"
    assert decision["execution_authorized"] is True

    executed = client.post(
        "/v1/execute",
        headers=agent_headers(),
        json={
            "request_id": "req-allow",
            "request_hash": decision["request_hash"],
        },
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "SUCCESS"
    evidence = client.get(
        f"/v1/evidence/{executed.json()['evidence_id']}",
        headers=agent_headers(),
    )
    assert evidence.status_code == 200
    assert evidence.json()["event_type"] == "EXECUTION"
    assert evidence.json()["schema"] == "ola-evidence/v0.2"


def test_review_path_requires_bound_human_approval():
    response = client.post(
        "/v1/authorize",
        headers=agent_headers(),
        json=request("req-review", "shell.execute", "production"),
    )
    decision = response.json()
    assert decision["decision"] == "REVIEW"
    assert decision["execution_authorized"] is False

    denied = client.post(
        "/v1/execute",
        headers=agent_headers(),
        json={
            "request_id": "req-review",
            "request_hash": decision["request_hash"],
        },
    )
    assert denied.status_code == 403

    wrong_binding = client.post(
        "/v1/approve",
        headers=approver_headers(),
        json={
            "request_id": "req-review",
            "request_hash": "sha256:" + "0" * 64,
            "approved": True,
            "reason": "wrong binding",
        },
    )
    assert wrong_binding.status_code == 409

    approved = client.post(
        "/v1/approve",
        headers=approver_headers(),
        json={
            "request_id": "req-review",
            "request_hash": decision["request_hash"],
            "approved": True,
            "reason": "verified exact request",
        },
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "APPROVED"
    assert approved.json()["execution_authorized"] is True

    executed = client.post(
        "/v1/execute",
        headers=agent_headers(),
        json={
            "request_id": "req-review",
            "request_hash": decision["request_hash"],
        },
    )
    assert executed.status_code == 200


def test_block_path_never_executes():
    response = client.post(
        "/v1/authorize",
        headers=agent_headers(),
        json=request("req-block", "database.delete", "production"),
    )
    decision = response.json()
    assert decision["decision"] == "BLOCK"
    assert decision["risk_score"] == 100
    assert decision["execution_authorized"] is False

    approval = client.post(
        "/v1/approve",
        headers=approver_headers(),
        json={
            "request_id": "req-block",
            "request_hash": decision["request_hash"],
            "approved": True,
            "reason": "must remain blocked",
        },
    )
    assert approval.status_code == 409

    executed = client.post(
        "/v1/execute",
        headers=agent_headers(),
        json={
            "request_id": "req-block",
            "request_hash": decision["request_hash"],
        },
    )
    assert executed.status_code == 403


def test_identity_and_tenant_mismatch_is_rejected():
    response = client.post(
        "/v1/authorize",
        headers=agent_headers(tenant="tenant-002"),
        json=request("req-cross-tenant", "repository.read"),
    )
    assert response.status_code == 403


def test_unknown_action_fails_closed():
    response = client.post(
        "/v1/authorize",
        headers=agent_headers(),
        json=request("req-unknown", "model.decide_everything"),
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"


def test_request_id_cannot_be_reused_with_different_content():
    first = client.post(
        "/v1/authorize",
        headers=agent_headers(),
        json=request("req-idempotent", "repository.read"),
    )
    assert first.status_code == 200
    changed = request("req-idempotent", "shell.execute", "production")
    conflict = client.post(
        "/v1/authorize", headers=agent_headers(), json=changed
    )
    assert conflict.status_code == 409
