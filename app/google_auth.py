import os
from typing import Any

from fastapi import APIRouter, HTTPException
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token

router = APIRouter(prefix="/auth/google", tags=["google-auth"])


def verify_google_credential(credential: str, *, audience: str | None = None) -> dict[str, Any]:
    client_id = (audience or os.getenv("GOOGLE_CLIENT_ID", "")).strip()
    if not client_id:
        raise HTTPException(status_code=503, detail="Google authentication is not configured")
    if not isinstance(credential, str) or not credential.strip():
        raise HTTPException(status_code=400, detail="Google credential is required")
    try:
        claims = id_token.verify_oauth2_token(
            credential.strip(), google_requests.Request(), client_id
        )
    except (ValueError, GoogleAuthError) as exc:
        raise HTTPException(status_code=401, detail="invalid Google credential") from exc
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise HTTPException(status_code=401, detail="Google credential has no subject")
    issuer = claims.get("iss")
    if issuer not in {"accounts.google.com", "https://<scrubbed-url-domain>"}:
        raise HTTPException(status_code=401, detail="invalid Google issuer")
    return {
        "provider": "google",
        "subject": subject,
        "email": claims.get("email") if claims.get("email_verified") is True else None,
        "email_verified": claims.get("email_verified") is True,
        "authenticated": True,
        "tenant_authorized": False,
        "billing_authorized": False,
    }


try:
    from google.auth.exceptions import GoogleAuthError
except ImportError:  # pragma: no cover
    GoogleAuthError = ValueError


@router.post("/verify")
def verify_google_login(body: dict):
    credential = body.get("credential") if isinstance(body, dict) else None
    return verify_google_credential(credential)
