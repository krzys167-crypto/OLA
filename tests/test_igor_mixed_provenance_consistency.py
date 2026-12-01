"""Current V2 trusted-evidence regression tests for mixed provenance in one run."""

import pytest

from app.hashchain import compute_record_hash_v2, sealed_payload_json
from app.igor import IgorVerifier


TENANT_ID = "tenant-mixed-provenance"
RUN_ID = "run-mixed-provenance"
EXPECTED_COMMIT = "source-sha-expected"
EXPECTED_TASK = "Calculate 17 * 23"
EXPECTED_RESULT = "391"
EXPECTED_PROVIDER = "ollama"
EXPECTED_MODEL = "qwen2.5:0.5b-instruct"
RECORD_TYPE = "provenance.runtime"


def _payload(**overrides):
    value = {
        "run_id": RUN_ID,
        "commit": EXPECTED_COMMIT,
        "task": EXPECTED_TASK,
        "result": EXPECTED_RESULT,
        "provider": EXPECTED_PROVIDER,
        "model": EXPECTED_MODEL,
        "invocation_type": "real_llm",
        "response_ids": ["ollama:response-1"],
    }
    value.update(overrides)
    return value


def _records(*payloads):
    previous_hash = "0" * 64
    records = []
    for seq, payload in enumerate(payloads):
        payload_json = sealed_payload_json(RECORD_TYPE, payload)
        record = {
            "id": f"evidence-{seq}",
            "tenant_id": TENANT_ID,
            "seq": seq,
            "prev_hash": previous_hash,
            "record_type": RECORD_TYPE,
            "payload_json": payload_json,
        }
        record["record_hash"] = compute_record_hash_v2(
            TENANT_ID,
            seq,
            previous_hash,
            RECORD_TYPE,
            "ola_runtime",
            payload_json,
        )
        records.append(record)
        previous_hash = record["record_hash"]
    return records


def _verify(records):
    return IgorVerifier().verify_records(
        records,
        EXPECTED_COMMIT,
        EXPECTED_TASK,
        EXPECTED_RESULT,
        expected_provider=EXPECTED_PROVIDER,
        expected_model=EXPECTED_MODEL,
        expected_run_id=RUN_ID,
    )


@pytest.mark.parametrize(
    ("field", "conflict", "expected_reason"),
    [
        ("commit", "attacker-source-sha", "commit provenance mismatch"),
        ("provider", "untrusted-provider", "provider provenance mismatch"),
        ("model", "untrusted-model", "model provenance mismatch"),
    ],
    ids=("mixed-commit", "mixed-provider", "mixed-model"),
)
def test_igor_blocks_contradictory_trusted_provenance_in_same_run(
    field, conflict, expected_reason
):
    records = _records(_payload(), _payload(**{field: conflict, "response_ids": ["ollama:response-2"]}))

    verdict = _verify(records)

    assert verdict.status == "BLOCK"
    assert verdict.reason == expected_reason
    assert verdict.checks["chain"] is True


def test_igor_verifies_multiple_records_with_consistent_current_run_provenance():
    records = _records(
        _payload(),
        _payload(response_ids=["ollama:response-2"]),
    )

    verdict = _verify(records)

    assert verdict.status == "VERIFIED"
    assert verdict.checks["chain"] is True
    assert verdict.checks["commit"] is True
    assert verdict.checks["provider"] is True
    assert verdict.checks["model"] is True
    assert verdict.evidence_ids == ("evidence-0", "evidence-1")
