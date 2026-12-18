# AI Policy Enforcement Platform

NovaRetail intercepts AI prompts, tool calls, and model responses, evaluates
versioned policy-as-code, and enforces `ALLOW`, `REDACT`, `DENY`, or `ESCALATE`.

## Architecture

```mermaid
flowchart LR
  Client[AI client / SDK] --> PEP[Policy Enforcement Point]
  PEP --> PDP[Policy Decision Point]
  PDP --> YAML[Versioned YAML policies]
  PDP --> OPA[OPA Rego / Python fallback]
  PEP --> Provider[Mock or LiteLLM provider]
  PDP --> Audit[Append-only decision chain]
  PDP --> Exceptions[Time-bounded exceptions]
  Audit --> Console[Admin console]
  Exceptions --> Console
```

## Clean-checkout quick start

Windows PowerShell:

```powershell
py -3.14 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -e ".[dev,pii]"
copy .env.example .env
python -m backend.app.seed
uvicorn backend.app.main:app --reload
```

Set every `SEED_*_PASSWORD` in `.env`, then open:

- Console: `http://127.0.0.1:8000/console`
- OpenAPI: `http://127.0.0.1:8000/docs`
- Health: `http://127.0.0.1:8000/health`

Docker demo:

```powershell
docker compose up --build
docker compose exec api python -m backend.app.seed
docker compose exec api python docker/demo_traffic.py
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./policy.db` | SQLAlchemy database |
| `JWT_SECRET` | required | JWT signing key |
| `JWT_EXPIRY_MINUTES` | 60 | Login-token lifetime |
| `OPA_URL` | empty | OPA server URL |
| `PDP_TIMEOUT_MS` | 2000 | PDP timeout |
| `FAIL_MODE` | `closed` | Closed or open evaluator failure |
| `DEFAULT_EFFECT` | `DENY` | No-match policy fallback |
| `MODEL_PROVIDER` | `mock` | `mock` or `litellm` |
| `MODEL_REGISTRY` | documented models | Allowed model names |
| `MAX_REQUEST_BODY_BYTES` | 1048576 | Gateway request limit |
| `SHADOW_DRIFT_THRESHOLD` | 0.02 | Safe-publish drift threshold |
| `EXCEPTION_MAX_DURATION_HOURS` | 168 | Maximum exception window |
| `TEST_CLOCK_ENABLED` | false | Enables test-only clock endpoint |

## API reference

FastAPI generates the authoritative contract at `/openapi.json` and `/docs`.
The main route families are authentication, policy sets and versions, `/decide`,
chat completions, tool checks, decisions, shadow runs, exceptions, escalations,
dashboard summaries, and compliance reports.

## Run, test and package

```powershell
make run
make test
make lint
make policy-test
make demo
make e2e
docker compose up --build
```

See [tests/README.md](./tests/README.md), [docs/policies.md](./docs/policies.md),
and [docs/DEMO.md](./docs/DEMO.md).

## Policy authoring

Create or edit YAML with metadata, `default_effect`, and ordered rules:

```yaml
metadata:
  name: Marketing data protection
  description: Protect PII in Marketing.
default_effect: DENY
rules:
  - id: redact-marketing-pii
    description: Redact PII for Marketing prompts
    priority: 80
    effect: REDACT
    reason: Marketing prompts containing PII must be redacted.
    match:
      departments: [Marketing]
      actions: [prompt]
      data_classes_any: [PII]
    exceptions_allowed: true
```

Validate before publishing:

```powershell
python -m backend.app.policies.test policies/*.yaml --cases tests/policy/cases.yaml
```

## Operations

### Shadow mode

Start a candidate run only after approval. Poll reports every five seconds,
review the transition matrix and drift, stop completed runs, and publish only
after a completed run or a logged policy-admin override.

### Exception runbook

Users submit rule-scoped, time-bounded requests. Approvers may shorten the
window and reject or revoke. Lazy expiry applies at decision time. Escalation
approve-once creates a fingerprint-bound single use exception.

## Security and privacy

Never persist raw prompt content. Decision previews are redacted and sensitive
payload values are hashed. SQLite triggers block decision updates and deletes;
the decision chain verifies predecessor and row hashes. Secrets come only from
environment variables. In production, restrict CORS, use a persistent database,
configure HTTPS, rotate JWT/API-key secrets, and disable test-clock endpoints.

## Known limitations

- SQLite is best suited for local/demo deployment.
- Presidio availability depends on the optional analyzer and language model.
- The test clock is a process memory offset, not a durable system clock.
- OPA bundle reload depends on the mounted bundle and policy file update.
