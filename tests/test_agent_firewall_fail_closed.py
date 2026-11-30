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


def request(request_id="req-review", action="shell.execute", environment="production"):
    return {
        "request_id": request_id,
        "agent_id": "coding-agent-01",
        "tenant_id": "tenant-001",
        "action": {"type": action, "target": environment, "parameters": {}},
        "context": {"environment": environment, "user_id": "operator-001", "reason": "fail-closed test"},
    }


def create_review():
    response = client.post("/v1/authorize", headers=agent_headers(), json=request())
    assert response.status_code == 200
    return response.json()


def test_approval_requires_authenticated_approver():
    decision = create_review()
    response = client.post("/v1/approve", json={
        "request_id": "req-review",
        "request_hash": decision["request_hash"],
        "approved": True,
        "reason": "approved",
    })
    assert response.status_code == 401
    assert store.decisions["req-review"].execution_authorized is False


def test_cross_tenant_approval_is_rejected_without_state_mutation():
    decision = create_review()
    evidence_before = len(store.evidence)
    response = client.post("/v1/approve", headers=approver_headers(tenant="tenant-002"), json={
        "request_id": "req-review",
        "request_hash": decision["request_hash"],
        "approved": True,
        "reason": "wrong tenant",
    })
    assert response.status_code == 403
    assert store.decisions["req-review"].approval_status == "PENDING"
    assert store.decisions["req-review"].execution_authorized is False
    assert len(store.evidence) == evidence_before


def test_wrong_hash_never_authorizes_execution():
    create_review()
    response = client.post("/v1/approve", headers=approver_headers(), json={
        "request_id": "req-review",
        "request_hash": "sha256:" + "0" * 64,
        "approved": True,
        "reason": "wrong binding",
    })
    assert response.status_code == 409
    assert store.decisions["req-review"].execution_authorized is False


def test_denial_is_final_and_cannot_execute():
    decision = create_review()
    denied = client.post("/v1/approve", headers=approver_headers(), json={
        "request_id": "req-review",
        "request_hash": decision["request_hash"],
        "approved": False,
        "reason": "risk unacceptable",
    })
    assert denied.status_code == 200
    assert denied.json()["approval_status"] == "DENIED"
    execution = client.post("/v1/execute", headers=agent_headers(), json={
        "request_id": "req-review", "request_hash": decision["request_hash"],
    })
    assert execution.status_code == 403


def test_approval_cannot_be_replayed():
    decision = create_review()
    payload = {
        "request_id": "req-review",
        "request_hash": decision["request_hash"],
        "approved": True,
        "reason": "verified",
    }
    first = client.post("/v1/approve", headers=approver_headers(), json=payload)
    second = client.post("/v1/approve", headers=approver_headers(), json=payload)
    assert first.status_code == 200
    assert second.status_code == 409


def test_execute_requires_agent_identity_and_exact_binding():
    response = client.post("/v1/authorize", headers=agent_headers(), json=request("req-allow", "repository.read", "development"))
    decision = response.json()
    assert client.post("/v1/execute", json={
        "request_id": "req-allow", "request_hash": decision["request_hash"],
    }).status_code == 401
    assert client.post("/v1/execute", headers=agent_headers(agent="other-agent"), json={
        "request_id": "req-allow", "request_hash": decision["request_hash"],
    }).status_code == 403
    assert client.post("/v1/execute", headers=agent_headers(), json={
        "request_id": "req-allow", "request_hash": "sha256:" + "0" * 64,
    }).status_code == 409


def test_evidence_v02_is_tenant_scoped_and_hash_chained():
    decision = create_review()
    approved = client.post("/v1/approve", headers=approver_headers(), json={
        "request_id": "req-review",
        "request_hash": decision["request_hash"],
        "approved": True,
        "reason": "verified",
    })
    assert approved.status_code == 200
    chain = sorted(store.evidence.values(), key=lambda item: item["sequence"])
    assert [item["event_type"] for item in chain] == ["DECISION", "APPROVAL"]
    assert chain[0]["schema"] == "ola-evidence/v0.2"
    assert chain[0]["integrity"]["previous_hash"] is None
    assert chain[1]["integrity"]["previous_hash"] == chain[0]["integrity"]["content_hash"]
    evidence_id = chain[0]["evidence_id"]
    assert client.get(f"/v1/evidence/{evidence_id}", headers=agent_headers(tenant="tenant-002")).status_code == 403
