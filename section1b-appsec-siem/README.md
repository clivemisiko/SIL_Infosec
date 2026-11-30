# Section 1B lab: SAST, DAST, secrets, SCA and SIEM

| Folder / file | Question | What it does |
|---|---|---|
| `../.pre-commit-config.yaml`, `../.gitleaks.toml` | 1B.2 | Pre-commit secret scanning (gitleaks + custom rules) and dependency checks on every commit |
| `scripts/check_dependencies.py` | 1B.2 | Blocks AI-hallucinated, brand-new or look-alike packages (PyPI and npm) |
| `semgrep/ai-logic-flaws.yaml` (+ `.py` test fixture) | 1B.1, 1B.6 | 11 custom SAST rules for flaws AI assistants introduce |
| `dast/` | 1B.6 | ZAP pass/fail policy and OpenAPI export for authenticated API scans |
| `../.github/workflows/security.yml` | 1B.1, 1B.2, 1B.6 | The CI pipeline that runs all of the above |
| `wazuh/` | 1B.3 | Wazuh SIEM with ransomware and Shadow AI rules, and the AI gateway onboarded as a new log source |

## 1. Pre-commit hooks (secrets and dependencies)

```bash
pip install pre-commit
pre-commit install          # once per clone
pre-commit run --all-files  # try it on the whole repo
```

Try the secret hook: put a fake database URL in a file, stage it, commit.

```bash
echo 'DB = "postgresql://svc:Xk29vLq7Pz@10.0.0.5/claims"' > leak_test.py   # gitleaks:allow (example only)
git add leak_test.py && git commit -m "test"     # blocked by gitleaks
git reset leak_test.py && rm leak_test.py
```

Try the dependency hook:

```bash
python section1b-appsec-siem/scripts/check_dependencies.py --all
echo "fastapi-security-middleware-pro" > /tmp/requirements.txt   # a name an assistant might invent
python section1b-appsec-siem/scripts/check_dependencies.py /tmp/requirements.txt   # FAIL: does not exist
```

## 2. SAST (Semgrep)

```bash
pip install semgrep
semgrep --test section1b-appsec-siem/semgrep/                       # rule self-test
semgrep --config section1b-appsec-siem/semgrep/ai-logic-flaws.yaml section1b-appsec-siem/semgrep/ai-logic-flaws.py
semgrep --config section1b-appsec-siem/semgrep/ai-logic-flaws.yaml \
        --config p/python --config p/owasp-top-ten .                 # the product code
```

On the product code, expect one WARNING: `sil-object-fetched-by-id-without-owner-check`
on `get_patient`. That is a real design point: any clinician can open any
patient record. See the report for how it was triaged.

## 3. DAST (OWASP ZAP) against the running Section 1A lab

```bash
cd section1a-gateway-lab
WAF_MODE=DetectionOnly docker compose up -d waf      # scan the app, not the WAF
../section1b-appsec-siem/dast/export_openapi.sh
TOKEN=$(docker compose run --rm -T -e CLIENT_ID=dast-scanner toolbox get_token.py alice)
docker run --rm --network sil-lab_edge -v "$PWD/../section1b-appsec-siem/dast:/zap/wrk:rw" \
  -e ZAP_AUTH_HEADER=Authorization -e ZAP_AUTH_HEADER_VALUE="Bearer $TOKEN" -e ZAP_AUTH_HEADER_SITE=waf \
  ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py -t /zap/wrk/out/openapi-claims-api.json -f openapi \
  -c /zap/wrk/zap-rules.tsv -I -r out/zap-claims-api.html -J out/zap-claims-api.json
docker compose up -d waf                              # back to blocking mode
```

On Linux, run `chmod -R a+rwx ../section1b-appsec-siem/dast` first so the ZAP
container can write its reports. Reports land in `dast/out/`.

## 4. SIEM (Wazuh 4.14)

Start the Section 1A lab first: it creates the volume the AI gateway writes its
audit log to, which the SIEM reads.

```bash
cd section1b-appsec-siem/wazuh
./setup-wazuh.sh            # Windows: .\setup-wazuh.ps1
```

Dashboard: https://localhost:8443 (user `admin`, password `SecretPassword`: the
upstream lab default; change it for anything beyond a demo). The indexer needs
about 2-3 minutes to start.

### Test the rules without generating traffic

```bash
cd wazuh-docker/single-node
docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
```

Paste any line from `samples/ai-guardrail.jsonl` or `samples/egress-proxy.jsonl`.
Phase 3 of the output shows the rule id, level and description that fired.

### Generate real events

```bash
# Shadow AI: consumer chatbots, a 2.4 MB upload, a direct API call with a personal key
docker compose exec wazuh.manager bash /opt/sil-simulators/simulate-shadow-ai.sh

# Ransomware: harmless simulation on the monitored share (30 files "encrypted", ransom note)
docker compose exec wazuh.manager bash /opt/sil-simulators/simulate-ransomware.sh

# AI gateway: run the Section 1A demo; its blocked prompts become SIEM alerts
(cd ../../../../section1a-gateway-lab && docker compose run --rm toolbox demo.py)
```

In the dashboard open **Threat Hunting** and filter `rule.groups: sil`.

### Rules

| Rule | Level | Detects |
|---|---|---|
| 100110 / 100120 | 10 / 13 | Prompt injection blocked / repeated by one user in 10 min |
| 100111 / 100121 | 12 / 14 | Patient data stopped at the AI gateway / repeated by one user in an hour |
| 100112 | 12 | Credential pasted into an AI prompt (starts the Duty to Report process) |
| 100113, 100114 | 8, 10 | Unapproved model; unsafe model output (prompt leak) |
| 100201 / 100210 | 8 / 10 | Consumer AI service used / sustained use by one user |
| 100203 | 12 | Upload of 100 KB+ to a consumer AI service (possible exfiltration) |
| 100204 | 10 | LLM API called directly, bypassing the AI gateway |
| 100300 / 100302 | 10 / 15 | File with ransomware extension / 8+ in 60 s (mass encryption) |
| 100301 | 12 | Ransom note created |
| 100303, 100304 | 12, 10 | Mass deletion / mass modification on the clinical file share |
| 100310, 100311 | 14, 12 | Windows: shadow copies or backups deleted; backup/DB services stopped |

### How the new log source was onboarded

1. **Agree the format with the owner.** One JSON object per line; fields
   `service`, `event`, `outcome`, `reason`, `actor`, `username`, `request_id`;
   never prompt text (hashes only). Written by `sil_common/audit.py`.
2. **Collect.** `localfile` blocks in `config/wazuh_manager.conf` read
   `/var/log/sil/*.jsonl` with `log_format json`. The path is a wildcard so a
   file created after the manager starts is still picked up (a plain path
   that is missing at startup is never retried: found while testing). In production the
   Wazuh agent on the node or a log router (Cloud Logging sink) does this.
3. **Decode.** Wazuh's built-in JSON decoder extracts every field, so no custom
   decoder is needed; rules match on the JSON field names.
4. **Detect.** Rules 100100-100121 in `rules/sil_rules.xml`: a level-0 parent
   for the source, then child rules per outcome and correlation rules.
5. **Test.** `wazuh-logtest` with the lines in `samples/`, then live events
   from the 1A demo.
6. **Operate.** Dashboard saved search, alert routing by level, retention set
   by the data owner, and a check that the source is still sending (see report).
