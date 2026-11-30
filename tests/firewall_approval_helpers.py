from __future__ import annotations

import base64
import os
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.approval_contract_v1 import signing_input

TEST_APPROVAL_KEY_ID = "pytest-approval-2026"
TEST_APPROVAL_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)


def signed_approval(
    decision: dict,
    *,
    approver_id: str = "security-owner",
    tenant_id: str = "tenant-001",
    verdict: str = "ALLOW",
    nonce: str | None = None,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict:
    issued = issued_at or datetime.now(timezone.utc)
    expires = expires_at or issued + timedelta(minutes=5)
    source_commit = os.getenv("OLA_SOURCE_COMMIT", "8a8392ccc229a6649f8193870499de7f817fd0b1")
    payload = {
        "schema": "ola.signed-approval/v1",
        "approval_id": str(uuid.uuid4()),
        "request_id": decision["request_id"],
        "tenant_id": tenant_id,
        "request_hash": decision["request_hash"],
        "approver_id": approver_id,
        "decision": verdict,
        "reason": "verified exact request",
        "nonce": nonce or str(uuid.uuid4()),
        "issued_at": issued.isoformat().replace("+00:00", "Z"),
        "expires_at": expires.isoformat().replace("+00:00", "Z"),
        "policy_id": decision["policy_id"],
        "policy_version": decision["policy_version"],
        "evidence_tip_hash": decision["evidence_tip_hash"],
        "source_commit": source_commit,
    }
    signature = TEST_APPROVAL_PRIVATE_KEY.sign(signing_input(payload))
    return {
        "payload": payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": TEST_APPROVAL_KEY_ID,
            "value": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
        },
    }
