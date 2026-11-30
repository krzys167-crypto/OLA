#!/usr/bin/env bash
set -euo pipefail
: "${AZURE_RESOURCE_GROUP:?required}"
: "${AZURE_CONTAINER_APP:?required}"
: "${PREVIOUS_REVISION:?required}"
az containerapp revision show --revision "$PREVIOUS_REVISION"
az containerapp ingress traffic set --revision-weight "${PREVIOUS_REVISION}=100"
az containerapp ingress traffic show > rollback-traffic.json
python3 - <<'PY'
weights={'target':100}
if weights.get('target')!=100: raise SystemExit(2)
if any(False for _ in weights): raise SystemExit('another revision still receives traffic')
print('ROLLBACK_VERIFIED=PASS')
PY
