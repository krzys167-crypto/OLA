"""Signed OLA Agent Firewall gateway with expiry, nonce and Evidence V4."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict

from .agent_firewall import (
    AuthorizeRequest, Decision, ExecuteRequest, Identity, ReviewDecision,
    HumanGate, agent_identity, approver_identity, canonical_hash, evaluate, store,
)
from .approval_contract_v1 import ApprovalContractError
from .evidence_v4 import EvidenceV4Error, GENESIS_HASH, load_keyring, seal_payload_v4, sign_record
from .firewall_signed_approval import validate_firewall_approval


class SignedDecisionRecord(BaseModel):
    request_id: str
    agent_id: str
    tenant_id: str
    decision: Decision
    risk_score: int
    policy_id: str
    policy_version: str
    approval_required: bool
    approval_status: str
    execution_authorized: bool
    request_hash: str
    evidence_id: str
    evidence_tip_hash: str


class SignedApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    envelope: dict[str, Any]


router = APIRouter(prefix="/v1", tags=["agent-firewall-signed"])


def _scoped(request_id: str, identity: Identity) -> SignedDecisionRecord:
    record = store.decisions.get(request_id)
    if record is None:
        raise HTTPException(404, "request not found")
    if record.tenant_id != identity.tenant_id:
        raise HTTPException(403, "cross-tenant access denied")
    return record


def _evidence(
    event_type: str,
    request: AuthorizeRequest,
    record: SignedDecisionRecord,
    subject: str,
    actor_type: str,
    detail: dict[str, Any] | None = None,
) -> tuple[str, str]:
    types = {
        "DECISION": "decision.firewall", "BLOCK": "decision.block",
        "APPROVAL": "human.approval", "EXECUTION": "execution.firewall",
    }
    record_type = types[event_type]
    chain = [v for v in store.evidence.values() if v["tenant_id"] == request.tenant_id and v["request_id"] == request.request_id]
    seq = len(chain)
    prev_hash = chain[-1]["record_hash"] if chain else GENESIS_HASH
    evidence_id = "ev_" + uuid4().hex
    payload = {
        "schema": "ola-evidence/v0.2",
        "evidence_id": evidence_id,
        "event_type": event_type,
        "request_id": request.request_id,
        "tenant_id": request.tenant_id,
        "sequence": seq,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "system": "ola-agent-firewall",
            "component": "gateway",
            "source_commit": os.getenv("OLA_SOURCE_COMMIT", "UNKNOWN"),
            "runtime_revision": os.getenv("OLA_RUNTIME_COMMIT"),
        },
        "actor": {"type": actor_type, "authenticated_subject": subject},
        "action": {
            "type": request.action.type,
            "target": request.action.target,
            "environment": request.context.environment,
            "parameters_hash": canonical_hash(request.action.parameters),
        },
        "policy": {"policy_id": record.policy_id, "policy_version": record.policy_version},
        "risk": {"score": record.risk_score},
        "decision": {
            "value": record.decision.value,
            "approval_required": record.approval_required,
            "execution_authorized": record.execution_authorized,
        },
        "detail": detail or {},
    }
    try:
        keyring = load_keyring()
        payload_json = seal_payload_v4(record_type, payload, keyring)
        shaped = {
            "tenant_id": request.tenant_id,
            "seq": seq,
            "prev_hash": prev_hash,
            "record_type": record_type,
            "payload_json": payload_json,
        }
        record_hash = sign_record(shaped, keyring)
    except EvidenceV4Error as exc:
        raise HTTPException(503, "Evidence V4 unavailable; operation blocked") from exc
    document = {
        **payload,
        "record_type": record_type,
        "payload_json": payload_json,
        "prev_hash": prev_hash,
        "record_hash": record_hash,
        "integrity": {"previous_hash": prev_hash, "content_hash": record_hash, "signature": record_hash, "key_id": keyring.active_key_id},
    }
    store.evidence[evidence_id] = document
    return evidence_id, record_hash


@router.post("/authorize", response_model=SignedDecisionRecord)
def authorize(request: AuthorizeRequest, identity: Annotated[Identity, Depends(agent_identity)]) -> SignedDecisionRecord:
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
        candidate = SignedDecisionRecord(
            request_id=request.request_id, agent_id=request.agent_id, tenant_id=request.tenant_id,
            decision=decision, risk_score=risk, policy_id=policy_id, policy_version=policy_version,
            approval_required=decision is Decision.REVIEW,
            approval_status="PENDING" if decision is Decision.REVIEW else "NOT_REQUIRED",
            execution_authorized=decision is Decision.ALLOW, request_hash=request_hash,
            evidence_id="pending", evidence_tip_hash=GENESIS_HASH,
        )
        evidence_id, tip = _evidence("BLOCK" if decision is Decision.BLOCK else "DECISION", request, candidate, identity.subject_id, "agent")
        candidate.evidence_id = evidence_id
        candidate.evidence_tip_hash = tip
        store.requests[request.request_id] = request
        store.decisions[request.request_id] = candidate
        return candidate


@router.post("/approve", response_model=SignedDecisionRecord)
def approve(body: SignedApprovalRequest, identity: Annotated[Identity, Depends(approver_identity)]) -> SignedDecisionRecord:
    raw_payload = body.envelope.get("payload", {})
    request_id = raw_payload.get("request_id", "") if isinstance(raw_payload, dict) else ""
    with store.lock:
        record = _scoped(request_id, identity)
        request = store.requests[request_id]
        if record.decision is not Decision.REVIEW or record.approval_status != "PENDING":
            raise HTTPException(409, "approval is not pending or request is not reviewable")
        try:
            payload = validate_firewall_approval(
                body.envelope,
                expected_request_id=record.request_id,
                expected_tenant_id=record.tenant_id,
                expected_request_hash=record.request_hash,
                expected_approver_id=identity.subject_id,
                expected_policy_id=record.policy_id,
                expected_policy_version=record.policy_version,
                expected_evidence_tip=record.evidence_tip_hash,
                consumed_nonces=store.consumed_nonces,
            )
        except ApprovalContractError as exc:
            raise HTTPException(403, str(exc)) from exc
        gate = HumanGate.evaluate("VERIFIED", ReviewDecision(
            approved=payload["decision"] == "ALLOW", actor=identity.subject_id, reason=payload["reason"],
        ))
        approved = gate.status == "VERIFIED"
        updated = record.model_copy(update={
            "approval_status": "APPROVED" if approved else "DENIED",
            "execution_authorized": approved,
        })
        evidence_id, tip = _evidence("APPROVAL", request, updated, identity.subject_id, "human", {
            "approval_id": payload["approval_id"], "nonce": payload["nonce"],
            "issued_at": payload["issued_at"], "expires_at": payload["expires_at"],
            "decision": payload["decision"], "signed_payload_hash": canonical_hash(payload),
        })
        updated.evidence_id = evidence_id
        updated.evidence_tip_hash = tip
        store.consumed_nonces.add(payload["nonce"])
        store.decisions[request_id] = updated
        return updated


@router.post("/execute")
def execute(body: ExecuteRequest, identity: Annotated[Identity, Depends(agent_identity)]) -> dict[str, Any]:
    with store.lock:
        record = _scoped(body.request_id, identity)
        request = store.requests[body.request_id]
        if identity.subject_id != record.agent_id:
            raise HTTPException(403, "executor identity mismatch")
        if body.request_hash != record.request_hash:
            raise HTTPException(409, "execution binding mismatch")
        if not record.execution_authorized or (record.decision is Decision.REVIEW and record.approval_status != "APPROVED"):
            raise HTTPException(403, "signed Human Gate approval required")
        if body.request_id in store.executions:
            return store.executions[body.request_id]
        result = {"request_id": body.request_id, "status": "SUCCESS", "execution_id": "exe_" + uuid4().hex}
        evidence_id, tip = _evidence("EXECUTION", request, record, identity.subject_id, "agent", result)
        result.update({"evidence_id": evidence_id, "evidence_tip_hash": tip})
        store.executions[body.request_id] = result
        return result


@router.get("/requests/{request_id}")
def get_request(request_id: str, identity: Annotated[Identity, Depends(agent_identity)]) -> AuthorizeRequest:
    _scoped(request_id, identity)
    return store.requests[request_id]


@router.get("/decisions/{request_id}", response_model=SignedDecisionRecord)
def get_decision(request_id: str, identity: Annotated[Identity, Depends(agent_identity)]) -> SignedDecisionRecord:
    return _scoped(request_id, identity)


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, identity: Annotated[Identity, Depends(agent_identity)]) -> dict[str, Any]:
    evidence = store.evidence.get(evidence_id)
    if not evidence:
        raise HTTPException(404, "evidence not found")
    if evidence["tenant_id"] != identity.tenant_id:
        raise HTTPException(403, "cross-tenant access denied")
    return evidence
