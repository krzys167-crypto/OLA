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


def request(request_id, action_type, environment="development"):
    return {
        "request_id": request_id, "agent_id": "coding-agent-01", "tenant_id": "tenant-001",
        "action": {"type": action_type, "target": environment, "parameters": {}},
        "context": {"environment": environment, "user_id": "operator-001", "reason": "E2E test"},
    }


def authorize(request_id, action, environment="development"):
    return client.post("/v1/authorize", headers=agent_headers(), json=request(request_id, action, environment))


def test_allow_executes_with_evidence_v4():
    response = authorize("req-allow", "repository.read")
    assert response.status_code == 200
    decision = response.json()
    executed = client.post("/v1/execute", headers=agent_headers(), json={
        "request_id": "req-allow", "request_hash": decision["request_hash"],
    })
    assert executed.status_code == 200
    evidence = client.get(f"/v1/evidence/{executed.json()['evidence_id']}", headers=agent_headers())
    assert evidence.status_code == 200
    body = evidence.json()
    assert body["schema"] == "ola-evidence/v0.2"
    assert body["record_type"] == "execution.firewall"
    assert body["integrity"]["algorithm"] == "HMAC-SHA-256"
    assert len(body["record_hash"]) == 64


def test_review_requires_signed_approval_then_executes():
    response = authorize("req-review", "shell.execute", "production")
    assert response.status_code == 200
    decision = response.json()
    assert decision["decision"] == "REVIEW"
    assert client.post("/v1/execute", headers=agent_headers(), json={
        "request_id": "req-review", "request_hash": decision["request_hash"],
    }).status_code == 403
    approved = client.post("/v1/approve", headers=approver_headers(), json={
        "envelope": signed_approval(decision),
    })
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "APPROVED"
    executed = client.post("/v1/execute", headers=agent_headers(), json={
        "request_id": "req-review", "request_hash": decision["request_hash"],
    })
    assert executed.status_code == 200


def test_block_never_enters_human_gate():
    response = authorize("req-block", "database.delete", "production")
    decision = response.json()
    assert decision["decision"] == "BLOCK"
    approval = client.post("/v1/approve", headers=approver_headers(), json={
        "envelope": signed_approval(decision),
    })
    assert approval.status_code == 409
    assert client.post("/v1/execute", headers=agent_headers(), json={
        "request_id": "req-block", "request_hash": decision["request_hash"],
    }).status_code == 403


def test_unknown_action_and_cross_tenant_fail_closed():
    assert authorize("req-unknown", "model.decide_everything").json()["decision"] == "BLOCK"
    mismatch = client.post("/v1/authorize", headers=agent_headers(tenant="tenant-002"), json=request("req-cross", "repository.read"))
    assert mismatch.status_code == 403
