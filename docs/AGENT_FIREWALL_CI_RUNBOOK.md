# Agent Firewall CI runbook

## Automatic execution
The workflow `.github/workflows/agent-firewall-transactional.yml` runs on matching pushes and pull requests. The exact commit under test is provided by GitHub as `github.sha` and passed to `OLA_SOURCE_COMMIT`.

## Manual execution in GitHub
1. Open the repository Actions tab.
2. Select **Agent Firewall Transactional Gate**.
3. Select **Run workflow**.
4. Choose `feat/aurora-unified-workspace-20261130` or the target branch.
5. Run the workflow.
6. Record the tested commit SHA and job URL in the Evidence pack.

## Local equivalent
```bash
python -m pip install -r requirements.txt
python -m pip check
export OLA_AGENT_FIREWALL_DATABASE_URL='sqlite:///./agent-firewall-local-ci.db'
export OLA_SOURCE_COMMIT="$(git rev-parse HEAD)"
python -m pytest -q \
  tests/test_agent_firewall_process_restart.py \
  tests/test_agent_firewall_transaction_rollback.py \
  tests/test_agent_firewall_e2e.py \
  tests/test_agent_firewall_fail_closed.py
python -m pytest -q
```

## PASS criteria
- dependency check exits 0;
- targeted transactional/restart/security tests exit 0;
- full suite exits 0;
- tested SHA equals expected source SHA;
- no test is reported as unexpectedly skipped;
- workflow conclusion is success.

Any failure, cancellation, timeout, SHA mismatch or unavailable Evidence is NO-GO.
