# Threat model

Vulnora-AI is a security tool that holds sensitive data. It is also a network
client with a database, an upload path and a model integration. Each part is
analysed as an attack surface.

## Assets

- Assessment data: target URLs, responses, findings, evidence artefacts.
- Credentials: model API keys, test-account secrets, `.env`.
- Host integrity: the machine that runs the crawler.
- Reputation: unauthorized traffic sent from the analyst's network.

## Threats and controls

| ID | Threat | Control | Where |
| --- | --- | --- | --- |
| T1 | Out-of-scope request | allow/deny rules, deny wins, method policy | `core/scope_manager.py` |
| T2 | Redirect escape | every hop re-evaluated, blocked hops recorded | `crawler/fetcher.py` |
| T3 | DNS rebinding / SSRF to internal services | resolve before request, reject private, loopback, link-local, reserved, metadata address | `core/url_policy.py` |
| T4 | Unbounded crawling / DoS of the target | depth, page, asset, size, rate, timeout limits; stop event | `crawler/crawler.py`, `core/job_manager.py` |
| T5 | Destructive action by mistake | GET/HEAD only in passive scope; forms not submitted | `core/scope_manager.py` |
| T6 | Credential leakage into findings or AI calls | redaction of secrets, headers, emails; redacted context | `ai/redaction.py`, `engines/traffic/request_analyzer.py` |
| T7 | Prompt injection from target content | delimited untrusted block, system policy, schema validation, no tool execution | `ai/prompts/`, `ai/structured_output.py` |
| T8 | Model output treated as truth | suggestions only, `is_suggestion_only`, analyst confirmation | `ai/orchestrator.py` |
| T9 | Path traversal in artefacts | generated file names, containment check on read and write | `core/evidence_manager.py` |
| T10 | Malicious upload | suffix allowlist, 25 MB cap, parse-only handling | `app/api/traffic.py` |
| T11 | Report injection | Jinja2 autoescape for HTML and XML | `reporting/html_report.py` |
| T12 | Cross-project data access | every query filtered by `project_id`; foreign keys with cascade | `database/models.py`, `app/services.py` |
| T13 | Silent activity | audit events for project, scope, crawl, import, finding changes | `core/audit_logger.py` |
| T14 | Runaway job | per-job stop, global kill switch, blocked new jobs | `core/job_manager.py` |

## Residual risks

- **No authentication yet.** The API binds to localhost by default and is meant
  for a single analyst. Do not expose it to a network before adding
  authentication and role-based access control.
- **Lexical JavaScript analysis.** Obfuscated or generated code can hide
  strings. False negatives are expected.
- **Rule-based detection.** Header and cookie checks do not model every
  framework default; false positives are expected.
- **DNS race.** The address is checked before the request, but not pinned for
  the connection, so a very fast rebinding window remains. Pinning resolved
  addresses is a later hardening item.
- **Cloud AI.** Redaction reduces but does not eliminate disclosure. Choose
  `local` mode for sensitive engagements.
- **TLS verification** follows the HTTPX default. Lab targets with self-signed
  certificates need an explicit, documented exception later.

## Out of scope for this release

- Multi-user tenancy and SSO.
- Autonomous exploitation.
- Internet-wide scanning.
