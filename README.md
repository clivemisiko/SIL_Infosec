# Savannah Informatics: Information Security Analyst technical assessment

Clive Misiko Mutende

This repository holds the hands-on parts of the assessment. The written
answers are in the accompanying report, which links back to the files here.

| Section | Folder | Contents |
|---|---|---|
| 1A: API gateway and AI guardrails | [`section1a-gateway-lab/`](section1a-gateway-lab/) | WAF (OWASP CRS) → API gateway (Apache APISIX) → two sample APIs and an AI egress proxy with input/output guardrails, Keycloak, PostgreSQL. One `docker compose up`. |
| 1B: SAST, DAST, SIEM, secure AI SDLC | [`section1b-appsec-siem/`](section1b-appsec-siem/) | Custom Semgrep rules for AI-introduced flaws, hallucinated-dependency checker, gitleaks rules, ZAP policy, Wazuh rules for ransomware and Shadow AI |
| CI/CD | [`.github/workflows/security.yml`](.github/workflows/security.yml) | Secrets, SAST (Semgrep, CodeQL), SCA (OSV, dependency review, slopsquatting check), unit tests, abuse-case tests and ZAP DAST |
| Developer hooks | [`.pre-commit-config.yaml`](.pre-commit-config.yaml), [`.gitleaks.toml`](.gitleaks.toml) | Secret and dependency checks before code leaves a laptop |

Everything runs locally with Docker and open-source tools. Images and actions
are pinned to specific versions (actions to commit SHAs).

## Quick start

```bash
cd section1a-gateway-lab
cp .env.example .env
docker compose up -d --build
docker compose --profile tools build toolbox
docker compose run --rm toolbox demo.py
```

Then see [`section1b-appsec-siem/README.md`](section1b-appsec-siem/README.md) for the SIEM and scanners.
