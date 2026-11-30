import pytest
from fastapi import HTTPException

from app import google_auth


def test_google_auth_fails_closed_without_client_id(monkeypatch):
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    with pytest.raises(HTTPException) as exc:
        google_auth.verify_google_credential("token")
    assert exc.value.status_code == 503


def test_google_auth_rejects_invalid_token(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client.apps.googleusercontent.com")
    monkeypatch.setattr(
        google_auth.id_token,
        "verify_oauth2_token",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("bad token")),
    )
    with pytest.raises(HTTPException) as exc:
        google_auth.verify_google_credential("invalid")
    assert exc.value.status_code == 401


def test_google_auth_binds_stable_subject_not_tenant_authority(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client.apps.googleusercontent.com")
    monkeypatch.setattr(
        google_auth.id_token,
        "verify_oauth2_token",
        lambda token, request, audience: {
            "sub": "google-subject-123",
            "iss": "https://<scrubbed-url-domain>",
            "aud": audience,
            "email": "person@example.com",
            "email_verified": True,
            "tenant": "attacker-claim",
            "role": "admin",
        },
    )
    result = google_auth.verify_google_credential("valid")
    assert result["subject"] == "google-subject-123"
    assert result["email"] == "person@example.com"
    assert result["tenant_authorized"] is False
    assert result["billing_authorized"] is False
    assert "role" not in result and "tenant" not in result


def test_google_auth_rejects_wrong_issuer(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client.apps.googleusercontent.com")
    monkeypatch.setattr(
        google_auth.id_token,
        "verify_oauth2_token",
        lambda *_args, **_kwargs: {"sub": "123", "iss": "https://<scrubbed-url-domain>"},
    )
    with pytest.raises(HTTPException) as exc:
        google_auth.verify_google_credential("forged")
    assert exc.value.status_code == 401
