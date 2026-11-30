import base64
import json
import pytest
import os
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

# Make the repository root explicit on sys.path so CI and local pytest use
# the same application import boundary regardless of pytest import mode.
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.firewall_approval_helpers import (
    TEST_APPROVAL_KEY_ID,
    TEST_APPROVAL_PRIVATE_KEY,
)

TEST_DB_PATH = os.path.join(tempfile.mkdtemp(prefix="ola_pytest_"), "pytest.db")
os.environ["OLA_EG_DB_PATH"] = TEST_DB_PATH
os.environ.setdefault("OLA_API_KEY_PEPPER", "test-only-api-key-pepper-not-for-production")
os.environ.setdefault("OLA_PUBLIC_BASE_URL", "http://<scrubbed-url-domain>")
os.environ.setdefault("OLA_SOURCE_COMMIT", "8a8392ccc229a6649f8193870499de7f817fd0b1")


@pytest.fixture(autouse=True)
def _functional_security_test_keys(monkeypatch, request):
    if request.node.get_closest_marker("secret_management"):
        monkeypatch.delenv("OLA_EVIDENCE_V4_KEYRING_JSON", raising=False)
        monkeypatch.delenv("OLA_EVIDENCE_V4_ACTIVE_KEY_ID", raising=False)
        monkeypatch.delenv("OLA_APPROVAL_PUBLIC_KEYS_JSON", raising=False)
        return
    monkeypatch.setenv(
        "OLA_EVIDENCE_V4_KEYRING_JSON",
        json.dumps({"pytest-v4-2026": "cHl0ZXN0LW9ubHktdjQta2V5LW1hdGVyaWFsLTMyYnl0ZXMhIQ=="}),
    )
    monkeypatch.setenv("OLA_EVIDENCE_V4_ACTIVE_KEY_ID", "pytest-v4-2026")
    public_bytes = TEST_APPROVAL_PRIVATE_KEY.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv(
        "OLA_APPROVAL_PUBLIC_KEYS_JSON",
        json.dumps({TEST_APPROVAL_KEY_ID: base64.b64encode(public_bytes).decode("ascii")}),
    )


from app.database import Base, engine
from app import models  # noqa: F401

Base.metadata.create_all(bind=engine)
