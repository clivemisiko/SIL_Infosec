#!/usr/bin/env bash
# Writes the OpenAPI spec of each lab API, pointed at the WAF, for ZAP to import.
# Run from section1a-gateway-lab/ while the lab is up.
set -euo pipefail
OUT=${1:-../section1b-appsec-siem/dast/out}
mkdir -p "$OUT"
for svc in patients-api claims-api; do
  docker compose exec -T "$svc" python -c "
import json
from app.main import app
spec = app.openapi()
spec['servers'] = [{'url': 'http://waf:8080/api'}]
print(json.dumps(spec, indent=2))
" > "$OUT/openapi-$svc.json"
  echo "wrote $OUT/openapi-$svc.json"
done
