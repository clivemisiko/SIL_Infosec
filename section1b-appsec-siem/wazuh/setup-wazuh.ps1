# Windows (PowerShell + Docker Desktop on WSL 2) version of setup-wazuh.sh.
$ErrorActionPreference = "Stop"
$WazuhTag = "v4.14.11"
Set-Location $PSScriptRoot

if (-not (Test-Path wazuh-docker)) {
  git clone --depth 1 --branch $WazuhTag https://github.com/wazuh/wazuh-docker.git
}
Copy-Item docker-compose.override.yml wazuh-docker/single-node/ -Force

# OpenSearch needs vm.max_map_count >= 262144 inside the Docker Desktop VM.
wsl -d docker-desktop sysctl -w vm.max_map_count=262144

docker volume inspect sil-lab_ai-audit-logs *> $null
if ($LASTEXITCODE -ne 0) { docker volume create sil-lab_ai-audit-logs | Out-Null }

Set-Location wazuh-docker/single-node
if (-not (Test-Path config/wazuh_indexer_ssl_certs/root-ca.pem)) {
  docker compose -f generate-indexer-certs.yml run --rm generator
}
docker compose up -d
Write-Host "Wazuh is starting. Dashboard: https://localhost:8443 (admin / SecretPassword). Allow 2-3 minutes."
