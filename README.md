# Vulnora-AI

An evidence-driven, AI-assisted security testing platform for **authorized** web
applications, APIs, JavaScript-heavy front ends and LLM-powered systems.

Vulnora-AI does not replace Burp Suite, OWASP ZAP, Nuclei or a skilled tester. It
orchestrates them, collects reliable data, keeps evidence attached to every
result, and separates AI suggestions from deterministic validation.

## Status — v0.3.0

Implemented:

- Project, scope and authorization management, with an audit trail
- Safe passive crawler (GET/HEAD only, scope re-checked on every redirect hop)
- Browser crawler with Playwright (JavaScript-rendered routes, screenshots)
- Burp XML, HAR and raw HTTP parsing with parameter classification
- OpenAPI import, ZAP XML import and Nuclei JSON/JSONL import
- JavaScript analysis: endpoint candidates (AST with esprima, lexical
  fallback), secret candidates, source-map decode, source/sink patterns,
  library fingerprints
- Deterministic web checks: security headers, cookies, CORS
- Approval-gated active tests: BOLA cross-account check, SQL injection
  (error-based), reflected XSS (canary marker), SSRF (canary host). Active
  tests need `VULNORA_ACTIVE_TESTS_ENABLED=true` **and** an approved,
  unexpired Approval row. The AI model can never approve its own test.
- LLM test suite with a four-stage cause trace (model intent, tool request,
  authorization decision, actual side effect) against the lab LLM target
- Evidence storage, findings with lifecycle states, retest snapshots and
  regression comparison, schedules with alerts
- Login authentication with roles (admin / analyst / viewer), API keys,
  failed-login rate limit (5 tries per 15 minutes per IP + user)
- Reports: HTML, JSON, PDF and SARIF 2.1.0 (for CI upload)
- Local (Ollama) and cloud AI explanation through one provider interface
- Streamlit dashboard over the FastAPI API
- Database migrations with Alembic (baseline revision 0001); local lab mode
  still auto-creates tables and adds missing columns with no migration run
- API security headers on every response, request id echo
- Tests, including security tests for Vulnora-AI itself

Not implemented yet: PostgreSQL and a job queue for multi-worker scale-out
(the data layer already takes a database URL), a hosted scheduler service,
and DNS pinning in the fetcher (scope decisions record resolved addresses;
the HTTP client still re-resolves — a known limitation, see
`docs/threat-model.md`).

## Install

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows
# source .venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
cp .env.example .env
```

## Run

```bash
# API (http://127.0.0.1:8000, docs at /docs)
uvicorn app.main:app --reload

# Dashboard (http://127.0.0.1:8501)
streamlit run dashboard/app.py
```

The first start creates `data/vulnora.db` and the artefact folders.

## Docker

```bash
docker compose up --build          # API + dashboard
docker compose --profile lab up    # also the lab web (8080) and lab LLM (8081)
docker compose --profile ai up     # also a local Ollama service
```

## Database migrations

Local lab mode needs no migration: tables are created automatically and
missing columns are added. For versioned schema changes:

```bash
alembic upgrade head                       # create or update the schema
alembic stamp 0001                         # mark an old create_all database
VULNORA_RUN_MIGRATIONS_ON_STARTUP=true     # or run them on every API start
```

## Use

1. Create a project. Enter the authorized root URLs and record who authorized
   the assessment. Scope rules are created for each root host and path.
2. Review the scope. Add deny rules for paths that must not be touched.
3. Start a passive crawl, or a browser crawl for JavaScript-heavy apps. The
   crawler uses GET only, re-checks scope on every redirect, and stops at the
   configured depth, page, asset and rate limits.
4. Import Burp XML or HAR traffic, an OpenAPI spec, a ZAP report or Nuclei
   findings. Endpoints, parameters and authentication hints are extracted;
   cookie and authorization values are redacted.
5. Analyze JavaScript assets that the crawl stored. Decode source maps when a
   map is exposed.
6. Review findings. Each one is `suspected` until an analyst confirms it.
7. Write the HTML, JSON, PDF or SARIF report.
8. For retesting, take a snapshot now and compare it with a later snapshot.
   Schedules take snapshots automatically and alert on new High/Critical
   findings.

Passive checks only read. No form is submitted and no state-changing method is
used. Active testing needs the flag above plus a human approval (Approvals
page or `POST /api/projects/{id}/approvals`).

## Authentication

Off by default for the local lab (a synthetic `local-admin` principal). Turn it
on before the API is reachable from anyone else:

```bash
VULNORA_AUTH_ENABLED=true
VULNORA_AUTH_SECRET=<long random string>
VULNORA_ADMIN_USERNAME=admin
VULNORA_ADMIN_PASSWORD=<strong password>
```

`POST /api/auth/login` returns a bearer token. Users also get API keys
(`vk_...`, stored hashed) for scripts and CI. Roles: `admin` manages users
and approvals, `analyst` runs tests and edits findings, `viewer` is
read-only. Failed logins are rate limited: 5 failures per IP + username in
15 minutes returns HTTP 429.

## Local AI

```bash
ollama pull llama3.1
ollama serve
```

Set `VULNORA_OLLAMA_MODEL` in `.env`. With `VULNORA_AI_MODE=local`, all prompts
stay on the machine.

## Cloud AI

Set `VULNORA_CLOUD_BASE_URL`, `VULNORA_CLOUD_API_KEY`, `VULNORA_CLOUD_MODEL` and
`VULNORA_AI_MODE=cloud`. Content is redacted before it leaves the machine when
`VULNORA_AI_REDACT_BEFORE_CLOUD=true` (the default).

Model output is stored as a suggestion. It cannot confirm a finding, change
scope or run a command.

## Safety rules in code

- Scope is checked on every request and on every redirect hop.
- Private, loopback, link-local and reserved addresses are denied unless the
  project explicitly targets an isolated lab.
- DNS is resolved before each request; a host that resolves to a forbidden
  address is denied (DNS rebinding defence).
- Nested redirects are limited; loops are stopped.
- Response and asset sizes, crawl depth, page count, rate and time are bounded.
- Non-text content is not downloaded.
- `POST`, `PUT`, `PATCH`, `DELETE` are refused in passive scope.
- A kill switch stops every running job.
- Uploads are limited to 25 MB and to `.xml`, `.har`, `.json`, `.yaml`, `.yml`.
- Artefact file names are generated; a crawled URL cannot cause path traversal.
- Every state-changing action is written to the audit trail.
- Active tests cannot run without a human approval row.
- Failed logins are rate limited per IP + username.
- Every API response carries security headers and a request id.

## Tests

```bash
pytest -q
```

Tests use a temporary database, a mocked HTTP transport and stub DNS. No real
target is contacted.

## Layout

```text
app/         FastAPI app, config, schemas, services, middleware
core/        Scope, URL policy, jobs, evidence, audit, login limiter
crawler/     Fetcher, HTML/link/form extraction, dedup, sitemap, crawler,
             browser crawler (Playwright)
engines/     traffic/ javascript/ web/ api/ (OpenAPI, BOLA) llm/ (trace tests)
ai/          Provider interface, Ollama, cloud, redaction, orchestration
integrations/  ZAP and Nuclei importers
validation/  Active web tests (SQLi, XSS, SSRF), approval gate
reporting/   HTML, JSON, PDF and SARIF reports
database/    SQLAlchemy models, session, Alembic migrations
dashboard/   Streamlit UI
lab/         Deliberately vulnerable local targets for demos
tests/       unit, integration, security, regression
docs/        Architecture, install, methodology, threat model, responsible use
```

## Limitations

- The fetcher does not pin DNS resolutions; scope decisions record the
  resolved addresses, but the HTTP client re-resolves the host (a known
  limitation in `docs/threat-model.md`). Browser crawls have the same limit.
- Header, cookie and CORS checks describe configuration. They do not prove
  exploitability.
- Secret detection returns candidates. A match does not mean the credential is
  live.
- Rule-based detection has false positives and false negatives. See
  `docs/research.md`.
- The scheduler and job runner are in-process. Multi-worker scale-out needs
  PostgreSQL and a queue (planned).

## Responsible use

Use Vulnora-AI only on systems you are authorized to test. Read
`docs/responsible-use.md` before your first run. Never commit assessment data,
credentials or customer traffic.

## License

MIT. See `LICENSE`.
