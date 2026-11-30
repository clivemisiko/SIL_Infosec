# Section 1A lab: API gateway, WAF and AI guardrails

A working, local version of the architecture in the report. Two sample APIs
and an AI egress proxy sit behind an API gateway, and all traffic passes a
WAF first.

```
client ──► WAF (ModSecurity + OWASP CRS 4) ──► API gateway (Apache APISIX)
              :8080, only published port            │  OIDC token check, rate limits,
                                                     │  request ids, security headers
                       ┌─────────────────────────────┼──────────────────────────────┐
                       ▼                             ▼                              ▼
                 patients-api                   claims-api                ai-guardrail-proxy ──► LLM provider
                       │                             │                     (input/output         (mock-llm here)
                       └──────────► PostgreSQL ◄─────┘                      guardrails)
                                                                              only container
          Keycloak (OIDC identity provider) signs the tokens                  with egress
```

| Component | Image | Role |
|---|---|---|
| `waf` | `owasp/modsecurity-crs:4.25.2-nginx-lts` | Edge WAF: OWASP Core Rule Set 4 (LTS) in blocking mode, plus custom rules in `waf/` |
| `apisix` | `apache/apisix:3.21.0-debian` | API gateway in standalone mode (`gateway/apisix.yaml`): JWT validation, rate limiting, routing |
| `keycloak` | `quay.io/keycloak/keycloak:26.7.2` | Identity provider: realm `sil`, roles, demo users (`keycloak/realm-sil.json`) |
| `postgres` | `postgres:17-alpine` | One database and one login per service |
| `patients-api` | built from `services/` | Sample API 1: encrypted, masked patient identifiers |
| `claims-api` | built from `services/` | Sample API 2: object-level authorisation, segregation of duties |
| `ai-guardrail-proxy` | built from `services/` | The only path to an LLM: prompt-injection, PHI and secret checks |
| `mock-llm` | built from `services/` | Stand-in LLM provider so the lab needs no API key |
| `toolbox` | built from `services/toolbox` | Gets tokens and runs the end-to-end demo |

## Demo users

All four share the password set as `LAB_USER_PASSWORD` in `.env`.

| User | Roles | Used to show |
|---|---|---|
| alice | clinician, ai-user | normal clinician and AI user |
| dave | clinician | a second clinician (IDOR test), no AI access |
| bob | claims-officer | cannot read patient records; cannot approve his own claim |
| carol | claims-officer | the second officer who can approve bob's claim |

## Run it

You need Docker Desktop (or Docker Engine with Compose v2) and about 4 GB of free RAM.

```bash
cd section1a-gateway-lab
cp .env.example .env              # PowerShell: Copy-Item .env.example .env
docker compose up -d --build
docker compose --profile tools build toolbox
docker compose ps                 # wait until keycloak, postgres and the APIs show "healthy" (1-2 min)
```

Run the end-to-end demo and keep its output as evidence:

```bash
docker compose run --rm toolbox demo.py
docker compose run --rm -T toolbox demo.py > evidence/demo-results.txt
```

The rate-limit check uses up a minute of quota. If you run the demo twice in a
row, wait 60 seconds in between.

Get a token to try requests by hand (the gateway only accepts tokens issued by
`http://keycloak:8080/realms/sil`, so request them through the toolbox):

```bash
TOKEN=$(docker compose run --rm -T toolbox get_token.py alice)
curl -s http://localhost:8080/api/patients -H "Authorization: Bearer $TOKEN"
```

```powershell
$TOKEN = docker compose run --rm -T toolbox get_token.py alice
curl.exe -s http://localhost:8080/api/patients -H "Authorization: Bearer $TOKEN"
```

## Prove the network boundaries

Only the AI proxy can reach the outside world. The APIs cannot, so even a
compromised API container cannot call a consumer AI service:

```bash
# Fails: the backend network is internal (no route out)
docker compose exec patients-api python -c "import urllib.request; urllib.request.urlopen('https://api.openai.com', timeout=5)"

# Works: the AI proxy is on the egress network and reaches the provider
docker compose exec ai-guardrail-proxy python -c "import urllib.request; print(urllib.request.urlopen('http://mock-llm:8000/health', timeout=5).read())"

# The gateway has no published port: this connection is refused
curl -s -m 5 http://localhost:9080/ || echo "gateway not reachable directly: good"
```

## Where to look

| What | Command |
|---|---|
| WAF blocks (JSON audit records) | `docker compose logs waf` |
| Gateway access log | `docker compose logs apisix` |
| Service audit events (ids only, no PHI) | `docker compose logs patients-api claims-api` |
| AI audit events (the SIEM log source in Section 1B) | `docker compose exec ai-guardrail-proxy cat /var/log/sil/ai-guardrail.jsonl` |
| What the "provider" actually received (redacted text) | `docker compose logs mock-llm` |
| Keycloak admin console | http://localhost:8081 (user and password from `.env`) |

Guardrail unit tests run without Docker:

```bash
cd services/ai-guardrail-proxy
pip install -r requirements-dev.txt
python -m pytest -q
```

## Stop and clean up

```bash
docker compose down        # keep data
docker compose down -v     # also delete the database and log volumes
```

## Lab shortcuts that production does not take

| Lab | Production (GCP) |
|---|---|
| Plain HTTP between containers | TLS at the load balancer, mTLS between services (service mesh) |
| Secrets in `.env` | Secret Manager, Cloud KMS envelope encryption, Workload Identity |
| Password grant for scripted tokens | Authorization Code + PKCE for people, client credentials or workload identity for services |
| Keycloak `start-dev`, H2 database | Keycloak in production mode on PostgreSQL, or Google Cloud Identity / Entra ID via SSO |
| In-memory rate limit counters | Redis-backed counters shared by all gateway nodes |
| Mock LLM | Vertex AI (Gemini or Claude) inside a VPC Service Controls perimeter |
