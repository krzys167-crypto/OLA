"""Fail-closed signed approval adapter for OLA Agent Firewall v0.2."""
from __future__ import annotations

import base64
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from .approval_contract_v1 import (
    ApprovalContractError,
    MAX_APPROVAL_TTL_SECONDS,
    verify_signed_approval_envelope,
)

PUBLIC_KEYS_ENV = "OLA_APPROVAL_PUBLIC_KEYS_JSON"
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _utc(value: object, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ApprovalContractError(f"{name} must be RFC3339 UTC")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise ApprovalContractError(f"{name} is invalid") from None
    if parsed.utcoffset() != timedelta(0):
        raise ApprovalContractError(f"{name} must be UTC")
    return parsed.astimezone(timezone.utc)


def load_trusted_public_keys(environ: Mapping[str, str] | None = None) -> dict[str, bytes]:
    env = os.environ if environ is None else environ
    raw = env.get(PUBLIC_KEYS_ENV)
    if not raw:
        raise ApprovalContractError("trusted approval public keys are required")
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        raise ApprovalContractError("trusted approval public keys are invalid JSON") from None
    if not isinstance(parsed, dict) or not parsed:
        raise ApprovalContractError("trusted approval public keys must be a non-empty object")
    keys: dict[str, bytes] = {}
    for key_id, encoded in parsed.items():
        if not isinstance(key_id, str) or not isinstance(encoded, str):
            raise ApprovalContractError("trusted approval key entry is invalid")
        try:
            value = base64.b64decode(encoded, validate=True)
        except ValueError:
            raise ApprovalContractError("trusted approval public key is invalid base64") from None
        if len(value) != 32:
            raise ApprovalContractError("trusted Ed25519 public key must be 32 bytes")
        keys[key_id] = value
    return keys


def validate_firewall_approval(
    envelope: object,
    *,
    expected_request_id: str,
    expected_tenant_id: str,
    expected_request_hash: str,
    expected_approver_id: str,
    expected_policy_id: str,
    expected_policy_version: str,
    expected_evidence_tip: str,
    consumed_nonces: set[str],
    now: datetime | None = None,
    trusted_public_keys: Mapping[str, bytes] | None = None,
) -> dict[str, Any]:
    keys = trusted_public_keys or load_trusted_public_keys()
    verify_signed_approval_envelope(envelope, keys)
    assert isinstance(envelope, dict)
    payload = envelope["payload"]
    if not isinstance(payload, dict) or payload.get("schema") != "ola.signed-approval/v1":
        raise ApprovalContractError("unsupported signed approval schema")
    required = {
        "schema", "approval_id", "request_id", "tenant_id", "request_hash",
        "approver_id", "decision", "reason", "nonce", "issued_at", "expires_at",
        "policy_id", "policy_version", "evidence_tip_hash", "source_commit",
    }
    if set(payload) != required:
        raise ApprovalContractError("signed firewall approval payload shape is invalid")
    try:
        uuid.UUID(payload["approval_id"])
        nonce = str(uuid.UUID(payload["nonce"]))
    except (ValueError, TypeError, AttributeError):
        raise ApprovalContractError("approval_id and nonce must be UUIDs") from None
    if nonce != payload["nonce"] or nonce in consumed_nonces:
        raise ApprovalContractError("approval nonce is invalid or already consumed")
    if payload["request_id"] != expected_request_id:
        raise ApprovalContractError("approval request_id mismatch")
    if payload["tenant_id"] != expected_tenant_id:
        raise ApprovalContractError("approval tenant mismatch")
    if payload["request_hash"] != expected_request_hash or not _HASH_RE.fullmatch(payload["request_hash"]):
        raise ApprovalContractError("approval request hash mismatch")
    if payload["approver_id"] != expected_approver_id:
        raise ApprovalContractError("approval subject mismatch")
    if payload["policy_id"] != expected_policy_id or payload["policy_version"] != expected_policy_version:
        raise ApprovalContractError("approval policy binding mismatch")
    if payload["evidence_tip_hash"] != expected_evidence_tip:
        raise ApprovalContractError("approval evidence tip mismatch")
    if payload["decision"] not in {"ALLOW", "DENY"}:
        raise ApprovalContractError("approval decision is invalid")
    if not isinstance(payload["reason"], str) or not payload["reason"].strip():
        raise ApprovalContractError("approval reason is required")
    if not isinstance(payload["source_commit"], str) or re.fullmatch(r"[0-9a-f]{40}", payload["source_commit"]) is None:
        raise ApprovalContractError("approval source commit must be a full Git SHA")
    issued = _utc(payload["issued_at"], "issued_at")
    expires = _utc(payload["expires_at"], "expires_at")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if expires <= issued or (expires - issued).total_seconds() > MAX_APPROVAL_TTL_SECONDS:
        raise ApprovalContractError("approval expiry window is invalid")
    if current < issued or current >= expires:
        raise ApprovalContractError("approval is not current")
    return payload
