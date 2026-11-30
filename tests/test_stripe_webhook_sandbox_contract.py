import hashlib
import hmac
import json
import time

import pytest
from fastapi import HTTPException

from app.stripe_webhook import process_checkout_event, verify_stripe_signature

SECRET = "whsec_test_contract"


def sign(payload: bytes, timestamp: int | None = None) -> str:
    ts = int(time.time()) if timestamp is None else timestamp
    digest = hmac.new(SECRET.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={digest}"


def test_missing_webhook_secret_fails_closed(monkeypatch):
    monkeypatch.delenv("STRIPE_WEBHOOK_SECRET", raising=False)
    payload = b'{"id":"evt_test","type":"invoice.paid","livemode":false}'
    with pytest.raises(HTTPException) as exc:
        process_checkout_event(payload, sign(payload))
    assert exc.value.status_code == 400


def test_invalid_signature_is_rejected(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    payload = b'{"id":"evt_test","type":"invoice.paid","livemode":false}'
    with pytest.raises(HTTPException) as exc:
        process_checkout_event(payload, "t=1,v1=invalid")
    assert exc.value.status_code == 400


def test_stale_signature_is_rejected():
    payload = b'{"id":"evt_test"}'
    old = int(time.time()) - 301
    assert verify_stripe_signature(payload, sign(payload, old), SECRET) is False


def test_tampered_payload_is_rejected():
    payload = b'{"id":"evt_test"}'
    header = sign(payload)
    assert verify_stripe_signature(payload + b" ", header, SECRET) is False


def test_live_event_is_rejected_in_sandbox(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    payload = json.dumps({
        "id": "evt_live_forbidden",
        "type": "checkout.session.completed",
        "livemode": True,
        "data": {"object": {"id": "cs_live_forbidden"}},
    }, separators=(",", ":")).encode()
    with pytest.raises(HTTPException) as exc:
        process_checkout_event(payload, sign(payload))
    assert exc.value.status_code == 400


def test_unhandled_sandbox_event_is_ignored_after_signature_verification(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    payload = json.dumps({
        "id": "evt_test_ignored",
        "type": "invoice.paid",
        "livemode": False,
        "data": {"object": {}},
    }, separators=(",", ":")).encode()
    assert process_checkout_event(payload, sign(payload)) == {
        "status": "IGNORED",
        "event_id": "evt_test_ignored",
        "event_type": "invoice.paid",
    }
