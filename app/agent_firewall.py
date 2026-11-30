"""OLA Agent Firewall v0.2 deterministic, fail-closed vertical slice."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from enum import Enum
from threading import RLock
from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .human_gate import HumanGate, ReviewDecision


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
    reason: str = Field(min_length=1, max_length=1000)


class ExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str
    request_hash: str


class Identity(BaseModel):
    subject_id: str
    tenant_id: str


class Store:
    def __init__(self) -> None:
        self.lock = RLock()
        self.requests: dict[str, AuthorizeRequest] = {}
        self.decisions: dict[str, DecisionRecord] = {}
        self.evidence: dict[str, dict[str, Any]] = {}
        self.executions: dict[str, dict[str, Any]] = {}
        self.approved_by: dict[str, str] = {}

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()
            self.decisions.clear()
            self.evidence.clear()
            self.executions.clear()
            self.approved_by.clear()


store = Store()
router = APIRouter(prefix="/v1", tags=["agent-firewall"])


def canonical_hash(value: Any) -> str:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    body = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(body).hexdigest()


def agent_identity(
    subject_id: Annotated[str | None, Header(alias="X-Agent-Identity")] = None,
    tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
) -> Identity:
    if not subject_id or not tenant_id:
        raise HTTPException(401, "authenticated agent and tenant identity required")
    return Identity(subject_id=subject_id, tenant_id=tenant_id)


def approver_identity(
    subject_id: Annotated[str | None, Header(alias="X-Approver-Identity")] = None,
    tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
) -> Identity:
    if not subject_id or not tenant_id:
        raise HTTPException(401, "authenticated approver and tenant identity required")
    return Identity(subject_id=subject_id, tenant_id=tenant_id)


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


def _scoped_record(request_id: str, identity: Identity) -> DecisionRecord:
    record = store.decisions.get(request_id)
    if not record:
        raise HTTPException(404, "request not found")
    if record.tenant_id != identity.tenant_id:
        raise HTTPException(403, "cross-tenant access denied")
    return record


def append_evidence(
    *,
    event_type: str,
    request: AuthorizeRequest,
    record: DecisionRecord,
    actor_type: str,
    authenticated_subject: str,
    approval: dict[str, Any] | None = None,
    execution: dict[str, Any] | None = None,
) -> str:
    if event_type not in {"REQUEST", "DECISION", "APPROVAL", "EXECUTION", "BLOCK", "FAILURE"}:
        raise ValueError("unsupported evidence event")
    chain = [
        item for item in store.evidence.values()
        if item["tenant_id"] == request.tenant_id
        and item["request_id"] == request.request_id
    ]
    previous_hash = chain[-1]["integrity"]["content_hash"] if chain else None
    evidence_id = "ev_" + uuid4().hex
    document = {
        "schema": "ola-evidence/v0.2",
        "evidence_id": evidence_id,
        "event_type": event_type,
        "request_id": request.request_id,
        "tenant_id": request.tenant_id,
        "sequence": len(chain),
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "system": "ola-agent-firewall",
            "component": "gateway",
            "source_commit": os.getenv("OLA_SOURCE_COMMIT", "UNKNOWN"),
            "runtime_revision": os.getenv("OLA_RUNTIME_COMMIT"),
        },
        "actor": {
            "type": actor_type,
            "authenticated_subject": authenticated_subject,
            "agent_id": request.agent_id if actor_type == "agent" else None,
            "approver_id": authenticated_subject if actor_type == "human" else None,
        },
        "action": {
            "type": request.action.type,
            "target": request.action.target,
            "environment": request.context.environment,
            "parameters_hash": canonical_hash(request.action.parameters),
            "secret_references": [],
        },
        "policy": {
            "policy_id": record.policy_id,
            "policy_version": record.policy_version,
            "policy_hash": canonical_hash({
                "policy_id": record.policy_id,
                "policy_version": record.policy_version,
            }),
        },
        "risk": {
            "score": record.risk_score,
            "band": "LOW" if record.risk_score < 30 else "MEDIUM" if record.risk_score < 70 else "HIGH",
            "reason_codes": [request.action.type.upper().replace(".", "_"), request.context.environment.upper()],
        },
        "decision": {
            "value": record.decision.value,
            "approval_required": record.approval_required,
            "execution_authorized": record.execution_authorized,
        },
        "approval": approval or {
            "status": record.approval_status,
            "approval_id": None,
            "request_hash": record.request_hash,
            "approved_by": None,
            "approved_at": None,
            "expires_at": None,
        },
        "execution": execution or {
            "status": "NOT_STARTED",
            "execution_id": None,
            "executor_identity": None,
            "result_reference": None,
        },
        "integrity": {
            "previous_hash": previous_hash,
            "content_hash": None,
            "signature": None,
            "key_id": None,
        },
    }
    preimage = json.loads(json.dumps(document))
    preimage["integrity"]["content_hash"] = None
    preimage["integrity"]["signature"] = None
    document["integrity"]["content_hash"] = canonical_hash(preimage)
    store.evidence[evidence_id] = document
    return evidence_id


@router.post("/authorize", response_model=DecisionRecord)
def authorize(
    request: AuthorizeRequest,
    identity: Annotated[Identity, Depends(agent_identity)],
) -> DecisionRecord:
    if identity.subject_id != request.agent_id or identity.tenant_id != request.tenant_id:
        raise HTTPException(403, "identity or tenant mismatch")
    request_hash = canonical_hash(request)
    decision, risk, policy_id, policy_version = evaluate(request)
    with store.lock:
        existing = store.decisions.get(request.request_id)
        if existing:
            if existing.request_hash != request_hash:
                raise HTTPException(409, "request_id reused with different content")
            return existing
        record = DecisionRecord(
            request_id=request.request_id,
            agent_id=request.agent_id,
            tenant_id=request.tenant_id,
            decision=decision,
            risk_score=risk,
            policy_id=policy_id,
            policy_version=policy_version,
            approval_required=decision is Decision.REVIEW,
            approval_status="PENDING" if decision is Decision.REVIEW else "NOT_REQUIRED",
            execution_authorized=decision is Decision.ALLOW,
            request_hash=request_hash,
            evidence_id="pending",
        )
        store.requests[request.request_id] = request
        event = "BLOCK" if decision is Decision.BLOCK else "DECISION"
        record.evidence_id = append_evidence(
            event_type=event,
            request=request,
            record=record,
            actor_type="agent",
            authenticated_subject=identity.subject_id,
        )
        store.decisions[request.request_id] = record
        return record


@router.post("/approve", response_model=DecisionRecord)
def approve(
    body: ApprovalRequest,
    identity: Annotated[Identity, Depends(approver_identity)],
) -> DecisionRecord:
    with store.lock:
        record = _scoped_record(body.request_id, identity)
        request = store.requests[body.request_id]
        if record.decision is not Decision.REVIEW:
            raise HTTPException(409, "request is not reviewable")
        if body.request_hash != record.request_hash:
            raise HTTPException(409, "approval binding mismatch")
        if record.approval_status != "PENDING":
            raise HTTPException(409, "approval is not pending")
        gate = HumanGate.evaluate(
            "VERIFIED",
            ReviewDecision(
                approved=body.approved,
                actor=identity.subject_id,
                reason=body.reason,
            ),
        )
        approved = gate.status == "VERIFIED"
        record.approval_status = "APPROVED" if approved else "DENIED"
        record.execution_authorized = approved
        approval_id = "apr_" + uuid4().hex
        store.approved_by[body.request_id] = identity.subject_id
        append_evidence(
            event_type="APPROVAL",
            request=request,
            record=record,
            actor_type="human",
            authenticated_subject=identity.subject_id,
            approval={
                "status": record.approval_status,
                "approval_id": approval_id,
                "request_hash": record.request_hash,
                "approved_by": identity.subject_id,
                "approved_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": None,
                "reason": body.reason,
            },
        )
        return record


@router.post("/execute")
def execute(
    body: ExecuteRequest,
    identity: Annotated[Identity, Depends(agent_identity)],
) -> dict[str, Any]:
    with store.lock:
        record = _scoped_record(body.request_id, identity)
        request = store.requests[body.request_id]
        if identity.subject_id != record.agent_id:
            raise HTTPException(403, "executor identity mismatch")
        if body.request_hash != record.request_hash:
            raise HTTPException(409, "execution binding mismatch")
        if not record.execution_authorized:
            raise HTTPException(403, "execution is not authorized")
        if record.decision is Decision.REVIEW and record.approval_status != "APPROVED":
            raise HTTPException(403, "approved Human Gate evidence required")
        if body.request_id in store.executions:
            return store.executions[body.request_id]
        result = {
            "request_id": body.request_id,
            "status": "SUCCESS",
            "execution_id": "exe_" + uuid4().hex,
        }
        result["evidence_id"] = append_evidence(
            event_type="EXECUTION",
            request=request,
            record=record,
            actor_type="agent",
            authenticated_subject=identity.subject_id,
            execution={
                "status": "SUCCESS",
                "execution_id": result["execution_id"],
                "executor_identity": identity.subject_id,
                "result_reference": None,
            },
        )
        store.executions[body.request_id] = result
        return result


@router.get("/requests/{request_id}")
def get_request(
    request_id: str,
    identity: Annotated[Identity, Depends(agent_identity)],
) -> AuthorizeRequest:
    _scoped_record(request_id, identity)
    return store.requests[request_id]


@router.get("/decisions/{request_id}", response_model=DecisionRecord)
def get_decision(
    request_id: str,
    identity: Annotated[Identity, Depends(agent_identity)],
) -> DecisionRecord:
    return _scoped_record(request_id, identity)


@router.get("/evidence/{evidence_id}")
def get_evidence(
    evidence_id: str,
    identity: Annotated[Identity, Depends(agent_identity)],
) -> dict[str, Any]:
    evidence = store.evidence.get(evidence_id)
    if not evidence:
        raise HTTPException(404, "evidence not found")
    if evidence["tenant_id"] != identity.tenant_id:
        raise HTTPException(403, "cross-tenant access denied")
    return evidence
