# Architecture

```text
Analyst
  |
Streamlit dashboard (thin client, HTTP)
  |
FastAPI  ->  services (workflow)  ->  audit log
  |
Scope manager + URL/destination policy  (checked on every request and redirect)
  |
Job manager (in-process threads, stop signal, kill switch)
  |
Crawler -> HTML/link/form extraction -> page and asset inventory
  |
Traffic parsers (Burp XML, HAR, raw HTTP) -> endpoint inventory
  |
Engines: javascript (static), web (headers, cookies, CORS)
  |
AI orchestrator -> local (Ollama) or cloud provider -> validated JSON only
  |
Evidence artefacts + findings + reports (HTML, JSON)
  |
SQLite (SQLAlchemy, Alembic-ready)
```

## Modules

| Module | Responsibility | Must not |
| --- | --- | --- |
| `app/` | HTTP API, request schemas, workflow services | contain scope logic |
| `core/url_policy.py` | absolute URL normalisation, host matching, address policy | perform requests |
| `core/scope_manager.py` | allow/deny decisions, method policy, DNS check | write to the database |
| `crawler/` | passive discovery, limits, cancellation | submit forms or use unsafe methods |
| `engines/traffic/` | parse captures, classify parameters | send requests |
| `engines/javascript/` | static analysis with file/line evidence | execute JavaScript |
| `engines/web/` | deterministic configuration checks | claim exploitability |
| `ai/` | provider routing, redaction, structured output | change scope, confirm findings, run commands |
| `database/` | models, session, migrations | hold secrets or raw credentials |
| `reporting/` | HTML and JSON output | render unescaped target content |

## Data flow of one crawl

1. `POST /api/projects/{id}/crawl` validates limits and creates a `CrawlJob`.
2. The job manager starts a worker thread with a stop event.
3. The worker builds a `ScopeManager` from stored rules.
4. The crawler normalises each URL, asks scope, fetches, parses, records.
5. Pages, assets, forms and endpoints are written to the database.
6. Web checks and JavaScript analysis create findings with evidence artefacts.
7. Job status, stats and an audit event are committed.

Asset bodies are analysed in memory during the crawl. The database keeps URL,
size, MIME type and SHA-256, not the file body.

## Trust boundaries

- Target content is untrusted input. It is redacted before any cloud call and
  is never treated as an instruction.
- Model output is untrusted too: it must validate against a Pydantic schema
  before use, and is stored as a suggestion.
- The dashboard is a client of the API, so a UI bug cannot bypass scope.

## Extension points

- `CrawlStore` protocol: write crawl output anywhere.
- `Provider` abstract class: add model back-ends without touching callers.
- `JobManager`: replace threads with a durable queue.
- `ScopeRuleSpec`: add rule types, keeping deny-wins ordering.
