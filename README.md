# Vulnora-AI

An evidence-driven, AI-assisted security testing platform for **authorized** web
applications, APIs, JavaScript-heavy front ends and LLM-powered systems.

Vulnora-AI does not replace Burp Suite, OWASP ZAP, Nuclei or a skilled tester. It
orchestrates them, collects reliable data, keeps evidence attached to every
result, and separates AI suggestions from deterministic validation.

## Status

This repository contains the **first implementation sprint** described in the
project plan:

- Project, scope and authorization management
- Safe passive crawler with strict scope enforcement
- Burp XML, HAR and raw HTTP parsing with parameter classification
- JavaScript static analysis: endpoint candidates, secret candidates, source
  maps, source/sink patterns, library fingerprints
- Deterministic web checks: security headers, cookies, CORS
- Evidence storage, findings with lifecycle states, audit trail
- Local (Ollama) and cloud AI explanation through one provider interface
- HTML and JSON reports
- Streamlit dashboard over the FastAPI API
- Tests, including security tests for Vulnora-AI itself

Not implemented yet: active exploitation, ZAP/Nuclei integration, Playwright
browser workflows, multi-account BOLA execution, LLM test suites, retesting and
regression comparison. `engines/api/`, `engines/llm/`, `integrations/` and
`validation/` exist as placeholders for those milestones. See
`docs/methodology.md` for the roadmap.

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

## Use

1. Create a project. Enter the authorized root URLs and record who authorized
   the assessment. Scope rules are created for each root host and path.
2. Review the scope. Add deny rules for paths that must not be touched.
3. Start a passive crawl. The crawler uses GET only, re-checks scope on every
   redirect, and stops at the configured depth, page, asset and rate limits.
4. Import Burp XML or HAR traffic. Endpoints, parameters and authentication
   hints are extracted; cookie and authorization values are redacted.
5. Analyze JavaScript assets that the crawl stored.
6. Review findings. Each one is `suspected` until an analyst confirms it.
7. Write the HTML or JSON report.

Passive checks only read. No form is submitted and no state-changing method is
used. Active testing is a later milestone and needs explicit approval.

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
- Uploads are limited to 25 MB and to `.xml`, `.har`, `.json`.
- Artefact file names are generated; a crawled URL cannot cause path traversal.
- Every state-changing action is written to the audit trail.

## Tests

```bash
pytest -q
```

Tests use a temporary database, a mocked HTTP transport and stub DNS. No real
target is contacted.

## Layout

```text
app/         FastAPI app, config, schemas, services
core/        Scope, URL policy, jobs, evidence, audit
crawler/     Fetcher, HTML/link/form extraction, dedup, sitemap, crawler
engines/     traffic/ javascript/ web/ (api/ and llm/ are placeholders)
ai/          Provider interface, Ollama, cloud, redaction, orchestration
database/    SQLAlchemy models, session, Alembic migrations
reporting/   HTML and JSON reports
dashboard/   Streamlit UI
lab/         Deliberately vulnerable local targets for demos
tests/       unit, integration, security, regression
docs/        Architecture, install, methodology, threat model, responsible use
```

## Limitations

- Crawling is HTTP-based; JavaScript-rendered routes are not discovered yet
  (Playwright is a later milestone).
- JavaScript analysis is lexical, not a full AST. Tree-sitter integration is
  planned; until then, string extraction is comment-aware but not semantic.
- Header, cookie and CORS checks describe configuration. They do not prove
  exploitability.
- Secret detection returns candidates. A match does not mean the credential is
  live.
- Rule-based detection has false positives and false negatives. See
  `docs/research.md`.

## Responsible use

Use Vulnora-AI only on systems you are authorized to test. Read
`docs/responsible-use.md` before your first run. Never commit assessment data,
credentials or customer traffic.

## License

MIT. See `LICENSE`.
