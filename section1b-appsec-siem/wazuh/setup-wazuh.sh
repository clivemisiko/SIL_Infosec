#!/usr/bin/env bash
# Deploys Wazuh 4.14.11 single-node (official compose files) with the SIL
# rules, log sources and simulators. Run from this directory.
set -euo pipefail
WAZUH_TAG=v4.14.11
cd "$(dirname "$0")"

if [ ! -d wazuh-docker ]; then
  git clone --depth 1 --branch "$WAZUH_TAG" https://github.com/wazuh/wazuh-docker.git
fi
cp docker-compose.override.yml wazuh-docker/single-node/

# The Wazuh indexer (OpenSearch) needs this kernel setting on Linux hosts.
if [ "$(uname -s)" = "Linux" ]; then
  sudo sysctl -w vm.max_map_count=262144
fi

# The AI audit volume comes from the Section 1A lab; create it if that lab has not run yet.
docker volume inspect sil-lab_ai-audit-logs >/dev/null 2>&1 || docker volume create sil-lab_ai-audit-logs

cd wazuh-docker/single-node
[ -f config/wazuh_indexer_ssl_certs/root-ca.pem ] || docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
echo "Wazuh is starting. Dashboard: https://localhost:8443 (admin / SecretPassword). Allow 2-3 minutes."
