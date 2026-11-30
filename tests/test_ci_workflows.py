from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIX = ROOT / "fixtures/workflows"
DEPLOY = (FIX / "deploy-azure-container-apps.yml").read_text(encoding="utf-8")
EVIDENCE = (FIX / "evidence-pack-validation.yml").read_text(encoding="utf-8")
ROLLBACK = (FIX / "azure_rollback.sh").read_text(encoding="utf-8")


def test_exact_source_and_final_gate():
    assert "workflow_dispatch:" in DEPLOY
    assert "source_sha:" in DEPLOY
    assert 'test "$SOURCE_SHA" = "$main_sha"' in DEPLOY
    assert "final-production" in DEPLOY


def test_protected_environment_and_oidc():
    assert "environment: production" in DEPLOY
    assert "id-token: write" in DEPLOY
    assert "azure/login@v2" in DEPLOY


def test_readiness_and_rollback():
    assert "/readyz" in DEPLOY
    condition = "if: failure() && steps.deploy.outcome == 'success'"
    assert condition in DEPLOY
    assert "bash scripts/azure_rollback.sh" in DEPLOY
    assert "deployment-evidence.txt" in DEPLOY


def test_evidence_validation_read_only_and_checksum_bound():
    assert "permissions:\n  contents: read" in EVIDENCE
    assert "validate_evidence_pack.py" in EVIDENCE
    assert "--checksum" in EVIDENCE
    assert "if-no-files-found: error" in EVIDENCE


def test_checkout_is_commit_pinned():
    for text in (DEPLOY, EVIDENCE):
        refs = [
            line.split("@", 1)[1].strip()
            for line in text.splitlines()
            if "uses: actions/checkout@" in line
        ]
        assert refs
        assert all(
            len(ref) == 40
            and all(char in "0123456789abcdef" for char in ref.lower())
            for ref in refs
        )


def test_rollback_order_and_exclusive_readback():
    show = ROLLBACK.index("revision show")
    set_traffic = ROLLBACK.index("ingress traffic set")
    readback = ROLLBACK.index("ingress traffic show")
    assert show < set_traffic < readback
    assert "${PREVIOUS_REVISION}=100" in ROLLBACK
    assert "ROLLBACK_VERIFIED=PASS" in ROLLBACK
