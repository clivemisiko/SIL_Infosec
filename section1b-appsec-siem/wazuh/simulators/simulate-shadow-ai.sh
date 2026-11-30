#!/bin/bash
# Writes synthetic egress-proxy records (JSON lines) that the Wazuh manager
# reads as the "sil-egress-proxy" log source. Run inside the manager:
#   docker compose exec wazuh.manager bash /opt/sil-simulators/simulate-shadow-ai.sh
set -euo pipefail
LOG=/var/log/sil-sim/egress-proxy.jsonl
mkdir -p "$(dirname "$LOG")"

emit() { # account host src dest method path bytes_out verdict
  printf '{"ts":"%s","log_type":"egress_proxy","account":"%s","host_name":"%s","src_ip":"%s","dest_host":"%s","method":"%s","url_path":"%s","bytes_out":"%s","bytes_in":"1024","verdict":"%s","category":"generative_ai"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" >> "$LOG"
}

echo "1) A finance user browses ChatGPT, then uploads a 2.4 MB file (rules 100201, 100203)"
emit jmwangi FIN-LT-0231 10.20.4.31 chatgpt.com GET / 912 allowed
sleep 1
emit jmwangi FIN-LT-0231 10.20.4.31 chatgpt.com POST /backend-api/files 2483112 allowed

echo "2) A developer workstation calls the OpenAI API directly with a personal key (rule 100204)"
emit akibet ENG-WS-0117 10.20.7.17 api.openai.com POST /v1/chat/completions 5120 allowed

echo "3) The sanctioned AI gateway calls a provider API: must NOT alert"
emit svc-ai-gateway ai-guardrail-proxy-7d9f 10.30.1.12 api.openai.com POST /v1/chat/completions 3011 allowed

echo "4) A clinician hits a blocked consumer AI site (rule 100202)"
emit nachieng CLN-LT-0410 10.20.9.40 claude.ai GET /new 640 blocked

echo "5) Sustained use: 12 requests in a row from one user (rule 100210)"
for i in $(seq 1 12); do emit pomondi OPS-LT-0088 10.20.2.88 gemini.google.com POST /app 2048 allowed; sleep 0.3; done

echo "Done. Check: Wazuh dashboard > Threat Hunting, filter rule.groups: shadow_ai"
