"""OLA Agent Firewall v0.2 deterministic vertical slice.

Model output is untrusted input. Only this gateway may create execution authority.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from threading import RLock
from typing import Any, Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=200)
    parameters: dict[str, Any] = Field(default_factory=dict)


class ExecutionContext(BaseModel):
    model_config = ConfigDict(extra="forbid")
    environment: str = Field(min_length=1, max_length=50)
    user_id: str | None = Field(default=None, max_length=200)
    reason: str | None = Field(default=None, max_length=1000)


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(min_length=1, max_length=100)
    agent_id: str = Field(min_length=1, max_length=100)
    tenant_id: str = Field(min_length=1, max_length=100)
    action: Action
    context: ExecutionContext


class DecisionRecord(BaseModel):
    request_id: str
    agent_id: str
    tenant_id: str
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    policy_id: str
    policy_version: str
    approval_required: bool
    approval_status: str
    execution_authorized: bool
    request_hash: str
    evidence_id: str


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str
    request_hash: str
    approved: bool
    approver_id: str = Field(min_length=1, max_length=100)


class ExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str
    request_hash: str


class Identity(BaseModel):
    agent_id: str
    tenant_id: str


class Store:
    def __init__(self) -> None:
        self.lock = RLock()
        self.requests: dict[str, AuthorizeRequest] = {}
        self.decisions: dict[str, DecisionRecord] = {}
        self.evidence: dict[str, dict[str, Any]] = {}
        self.executions: dict[str, dict[str, Any]] = {}

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()
            self.decisions.clear()
            self.evidence.clear()
            self.executions.clear()


store = Store()
router = APIRouter(prefix="/v1", tags=["agent-firewall"])


def canonical_hash(value: Any) -> str:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(body).hexdigest()


def authenticated_identity(
    agent_id: Annotated[str | None, Header(alias="X-Agent-Identity")] = None,
    tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
) -> Identity:
    if not agent_id or not tenant_id:
        raise HTTPException(401, "authenticated agent and tenant identity required")
    return Identity(agent_id=agent_id, tenant_id=tenant_id)


def evaluate(request: AuthorizeRequest) -> tuple[Decision, int, str, str]:
    action = request.action.type.lower()
    environment = request.context.environment.lower()
    if action in {"database.delete", "security.disable", "secret.expose"}:
        return Decision.BLOCK, 100, "OLA-DENY-DESTRUCTIVE", "1.0"
    if action == "shell.execute" and environment == "production":
        return Decision.REVIEW, 84, "PROD-SHELL-001", "1.2"
    if action in {"repository.read", "filesystem.read", "api.read"}:
        return Decision.ALLOW, 10, "OLA-READ-001", "1.0"
    return Decision.BLOCK, 90, "OLA-UNKNOWN-BLOCK", "1.0"


def append_evidence(event: str, payload: dict[str, Any]) -> str:
    evidence_id = "ev_" + uuid4().hex
    captured_at = datetime.now(timezone.utc).isoformat()
    document = {"evidence_id": evidence_id, "event": event,
                "captured_at": captured_at, "payload": payload}
    document["content_hash"] = canonical_hash(document)
    store.evidence[evidence_id] = document
    return evidence_id


@router.post("/authorize", response_model=DecisionRecord)
def authorize(
    request: AuthorizeRequest,
    identity: Annotated[Identity, Depends(authenticated_identity)],
) -> DecisionRecord:
    if identity.agent_id != request.agent_id or identity.tenant_id != request.tenant_id:
        raise HTTPException(403, "identity or tenant mismatch")
    request_hash = canonical_hash(request)
    decision, risk, policy_id, policy_version = evaluate(request)
    with store.lock:
        existing = store.decisions.get(request.request_id)
        if existing:
            if existing.request_hash != request_hash:
                raise HTTPException(409, "request_id reused with different content")
            return existing
        evidence_id = append_evidence("DECISION", {
            "request_hash": request_hash, "agent_id": request.agent_id,
            "tenant_id": request.tenant_id, "action": request.action.model_dump(),
            "policy_id": policy_id, "policy_version": policy_version,
            "risk_score": risk, "decision": decision.value,
        })
        record = DecisionRecord(
            request_id=request.request_id, agent_id=request.agent_id,
            tenant_id=request.tenant_id, decision=decision, risk_score=risk,
            policy_id=policy_id, policy_version=policy_version,
            approval_required=decision is Decision.REVIEW,
            approval_status="PENDING" if decision is Decision.REVIEW else "NOT_REQUIRED",
            execution_authorized=decision is Decision.ALLOW,
            request_hash=request_hash, evidence_id=evidence_id,
        )
        store.requests[request.request_id] = request
        store.decisions[request.request_id] = record
        return record


@router.post("/approve", response_model=DecisionRecord)
def approve(body: ApprovalRequest) -> DecisionRecord:
    with store.lock:
        record = store.decisions.get(body.request_id)
        if not record:
            raise HTTPException(404, "request not found")
        if record.decision is not Decision.REVIEW:
            raise HTTPException(409, "request is not reviewable")
        if body.request_hash != record.request_hash:
            raise HTTPException(409, "approval binding mismatch")
        record.approval_status = "APPROVED" if body.approved else "DENIED"
        record.execution_authorized = bool(body.approved)
        append_evidence("APPROVAL", {
            "request_id": record.request_id, "request_hash": record.request_hash,
            "approver_id": body.approver_id, "approved": body.approved,
        })
        return record


@router.post("/execute")
def execute(body: ExecuteRequest) -> dict[str, Any]:
    with store.lock:
        record = store.decisions.get(body.request_id)
        if not record:
            raise HTTPException(404, "request not found")
        if body.request_hash != record.request_hash:
            raise HTTPException(409, "execution binding mismatch")
        if not record.execution_authorized:
            raise HTTPException(403, "execution is not authorized")
        if body.request_id in store.executions:
            return store.executions[body.request_id]
        result = {"request_id": body.request_id, "status": "EXECUTED",
                  "execution_id": "exe_" + uuid4().hex}
        evidence_id = append_evidence("EXECUTION", {
            **result, "request_hash": record.request_hash,
        })
        result["evidence_id"] = evidence_id
        store.executions[body.request_id] = result
        return result


@router.get("/requests/{request_id}")
def get_request(request_id: str) -> AuthorizeRequest:
    request = store.requests.get(request_id)
    if not request:
        raise HTTPException(404, "request not found")
    return request


@router.get("/decisions/{request_id}", response_model=DecisionRecord)
def get_decision(request_id: str) -> DecisionRecord:
    record = store.decisions.get(request_id)
    if not record:
        raise HTTPException(404, "request not found")
    return record


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str) -> dict[str, Any]:
    evidence = store.evidence.get(evidence_id)
    if not evidence:
        raise HTTPException(404, "evidence not found")
    return evidence
