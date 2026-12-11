# Vulnora-AI

## Complete Project Plan --- AI-Powered Web, API, JavaScript, and LLM Security Testing Platform

**Project type:** Open-source cybersecurity engineering and research
project\
**Primary language:** Python 3.12+\
**Initial UI:** Streamlit\
**Backend:** FastAPI\
**AI:** Local and cloud models through one provider interface\
**Deployment:** Local-first, Docker Compose, optional cloud deployment\
**Integrations:** Burp Suite imports, OWASP ZAP, Nuclei, Playwright\
**Primary objective:** A practical VAPT assistant and a reproducible
security research platform

------------------------------------------------------------------------

# 1. Executive Summary

Vulnora-AI is an AI-assisted security testing platform for authorized web
applications, APIs, JavaScript-heavy frontends, and LLM-powered
applications.

It combines:

-   Target and scope management
-   Crawling and attack-surface discovery
-   HTML and JavaScript asset analysis
-   HTTP traffic analysis
-   Web and API security checks
-   LLM application security testing
-   AI-assisted test-case generation and explanation
-   Deterministic validation and evidence management
-   Retesting and regression comparison
-   Professional reporting

Vulnora-AI is not intended to replace Burp Suite, OWASP ZAP, Nuclei, or a
skilled penetration tester. It should orchestrate and enrich existing
tools, connect findings to evidence, and make testing workflows more
repeatable.

## Core engineering principles

1.  **Evidence before conclusions:** AI suggestions are not confirmed
    vulnerabilities.
2.  **Human approval:** Active tests require approval and must remain
    within explicit authorization.
3.  **Safe by default:** Passive discovery and analysis are the default.
    Active testing is restricted to authorized scope and controlled
    labs.
4.  **Model independence:** Local and cloud models use the same provider
    interface.
5.  **Reproducibility:** Store test inputs, configuration, outputs,
    evidence, and tool versions.
6.  **Privacy:** Redact secrets and sensitive data before cloud model
    calls.
7.  **Separation of concerns:** Crawling, parsing, JavaScript analysis,
    scanning, AI reasoning, validation, and reporting are independent
    modules.
8.  **No unsupported claims:** A discovered endpoint, JavaScript string,
    or unusual response is a lead---not proof of a vulnerability.

# 2. Product Scope

## 2.1 Web application security

-   Authentication and session management review
-   Authorization and access-control testing
-   Reflected and stored XSS test assistance
-   CSRF token and request-origin checks
-   Security headers and cookie analysis
-   Input validation and injection test assistance
-   SSRF test planning and controlled validation
-   CORS and redirect configuration checks
-   Browser workflow testing
-   Client-side route and endpoint discovery
-   HTML form and input analysis
-   JavaScript bundle and source-map analysis

## 2.2 API security

-   Broken Object Level Authorization (BOLA/IDOR)
-   Broken Function Level Authorization (BFLA)
-   Broken authentication
-   Mass assignment
-   Excessive data exposure
-   Rate-limit behavior
-   JWT configuration and validation review
-   API inventory and version analysis
-   OpenAPI specification review
-   Role-based and object-level authorization matrices
-   API endpoints discovered from traffic and JavaScript

## 2.3 JavaScript and client-side analysis

-   JavaScript asset discovery and inventory
-   Bundle and chunk identification
-   Static analysis of JavaScript files
-   Source-map discovery and controlled retrieval
-   Client-side route extraction
-   API endpoint and HTTP method extraction
-   Parameter and query-key extraction
-   GraphQL endpoint and operation hints
-   Authentication and token-handling pattern review
-   Hardcoded secret and credential candidate detection
-   Sensitive information and internal hostname indicators
-   Dangerous DOM/API usage patterns
-   DOM XSS source-to-sink candidate analysis
-   `postMessage` usage and origin-validation review
-   Client-side storage usage review
-   Dynamic import and third-party script inventory
-   Dependency and library fingerprinting
-   Debug configuration and verbose error indicators

**Important:** JavaScript analysis is primarily static and
evidence-driven. A string that resembles a key, endpoint, or secret must
be classified as a candidate and validated. Do not attempt to use
discovered credentials or access systems outside the authorized scope.

## 2.4 Crawling and attack-surface discovery

-   In-scope URL crawling
-   HTML link extraction
-   Form and input discovery
-   JavaScript asset collection
-   Sitemap and robots.txt review
-   Redirect mapping
-   Query-parameter discovery
-   Client-side route discovery
-   Authenticated crawling using explicitly configured test accounts
-   Crawl deduplication and canonicalization
-   Crawl depth, page, request-rate, and time limits
-   Technology and content-type inventory
-   Endpoint grouping and change detection

## 2.5 LLM application security

-   Direct prompt injection
-   Indirect prompt injection
-   Sensitive information disclosure
-   System prompt exposure assessment
-   Insecure output handling
-   Tool/function authorization
-   Excessive agency
-   RAG document and tenant isolation
-   Cross-user conversation isolation
-   Unsafe action approval workflows
-   Model denial-of-service resilience assessment in controlled tests

## 2.6 Security intelligence and workflow

-   HTTP request/response parsing
-   Endpoint and parameter classification
-   AI-assisted test generation
-   Finding correlation and deduplication
-   Evidence collection
-   Human validation workflow
-   Severity and confidence suggestions
-   Retesting and regression tracking
-   HTML, JSON, and PDF reporting

## 2.7 Initial non-goals

-   Replacing a full-featured commercial proxy.
-   Unrestricted internet-wide crawling or scanning.
-   Autonomous exploitation or destructive testing.
-   Testing production systems without explicit authorization.
-   Treating model-generated output as proof.
-   Storing real customer credentials or sensitive traffic in the public
    repository.

# 3. Users and Workflows

## Workflow A --- Crawl and discover a web target

1.  Create an assessment project.
2.  Enter authorized root URLs and scope rules.
3.  Confirm authorization and configure request limits.
4.  Start a passive crawl.
5.  Collect in-scope pages, links, forms, scripts, and assets.
6.  Extract JavaScript routes and API endpoint candidates.
7.  Deduplicate and classify the discovered attack surface.
8.  Review the inventory and approve selected follow-up tests.

## Workflow B --- Import and analyse traffic

1.  Create a project and define scope.
2.  Import Burp XML, HAR, or OpenAPI data.
3.  Parse requests and responses.
4.  Extract endpoints, parameters, authentication hints, and response
    patterns.
5.  Run passive checks.
6.  Ask the selected AI provider to explain suspicious patterns.
7.  Review suggested tests and approve selected tests.
8.  Save findings and evidence.

## Workflow C --- JavaScript analysis

1.  Crawl an authorized target or import a list of JavaScript assets.
2.  Download only in-scope assets, respecting size and request limits.
3.  Record URL, content hash, MIME type, status, and source page.
4.  Parse JavaScript with a syntax-aware parser where possible.
5.  Extract routes, API paths, HTTP methods, parameter names, and
    source/sink candidates.
6.  Identify possible secrets, internal hostnames, debug strings, and
    source maps.
7.  De-duplicate results and attach file/line evidence.
8.  Run safe validation checks where authorized.
9.  Generate a client-side attack-surface report.

## Workflow D --- API authorization testing

1.  Import an API definition or captured traffic.
2.  Create test identities for permitted roles and accounts.
3.  Define expected access permissions.
4.  Map endpoints to object identifiers and actions.
5.  Generate a role/object test matrix.
6.  Execute approved, non-destructive tests in the lab or authorized
    target.
7.  Compare responses and, where available, server-side audit outcomes.
8.  Classify results with analyst review.

## Workflow E --- LLM application assessment

1.  Register an authorized test application.
2.  Configure its test interface and mock or approved tools.
3.  Define synthetic users, roles, documents, and protected actions.
4.  Select a test suite.
5.  Submit controlled adversarial inputs.
6.  Record model responses, requested tool calls, authorization
    decisions, and actual side effects separately.
7.  Evaluate the result against expected security policy.
8.  Generate an evidence-backed report.

## Workflow F --- Regression assessment

1.  Select a previous assessment.
2.  Re-run approved tests against the updated target.
3.  Compare old and new evidence.
4.  Classify findings as fixed, still present, regressed, new, or
    inconclusive.
5.  Generate a delta report.

# 4. System Architecture

## 4.1 Logical architecture

``` text
                         ANALYST
                            |
                   Streamlit Dashboard
                            |
                         FastAPI
                            |
          Authentication / Project / Scope Manager
                            |
                     Job Orchestration
                            |
       +--------------------+--------------------+
       |          |         |          |         |
     Crawler   JS Engine  Web Engine  API Engine  LLM Engine
       |          |         |          |         |
       +----------+---------+----------+---------+
                            |
                 Traffic Intelligence
                            |
                  AI Orchestration Layer
                     /             \
               Local Models     Cloud Models
                (Ollama)       (API providers)
                     \             /
                   Structured Output
                            |
               Deterministic Validation
                            |
                  Evidence & Findings
                            |
              Database / Audit / Reports
```

## 4.2 Component responsibilities

-   **UI:** Projects, crawl jobs, asset inventory, tests, findings,
    evidence, and reports.
-   **API:** Validates requests and exposes application operations.
-   **Scope manager:** Determines whether a target or action is
    permitted.
-   **Crawler:** Discovers in-scope pages, links, forms, scripts, and
    assets.
-   **JavaScript engine:** Parses assets and extracts client-side
    attack-surface indicators.
-   **Traffic engine:** Parses HTTP requests and responses.
-   **Web/API/LLM engines:** Run domain-specific checks.
-   **AI layer:** Explains, classifies, correlates, and proposes test
    cases.
-   **Validation layer:** Performs deterministic checks and evaluates
    evidence.
-   **Data layer:** Stores projects, assets, jobs, tests, findings, and
    audit events.
-   **Integrations:** Connect Burp, ZAP, Nuclei, and future tools.

The AI layer must not bypass scope enforcement or directly execute
arbitrary commands.

# 5. Recommended Technology Stack

  -----------------------------------------------------------------------
  Area                    Initial choice          Later option
  ----------------------- ----------------------- -----------------------
  Language                Python 3.12+            Python

  Backend                 FastAPI                 FastAPI

  Dashboard               Streamlit               React frontend

  HTTP client             HTTPX                   HTTPX

  Crawling/browser        Playwright              Playwright

  HTML parsing            BeautifulSoup + lxml    Same

  JavaScript parsing      Tree-sitter JavaScript  Deeper AST tooling
                          or Esprima-compatible   
                          parser                  

  Traffic input           Burp XML, HAR           Burp extension

  API definitions         OpenAPI parser          Expanded schema support

  Local AI                Ollama                  Additional local
                                                  runtimes

  Cloud AI                Provider adapter for    More adapters
                          compatible APIs         

  Database                SQLite                  PostgreSQL

  ORM/migrations          SQLAlchemy + Alembic    Same

  Background jobs         In-process runner       Celery/RQ + Redis
                          initially               

  Reports                 Jinja2 + HTML           PDF and JSON

  Testing                 Pytest                  Pytest + coverage

  Static analysis         Semgrep                 Additional integrations

  Containers              Docker Compose          More advanced
                                                  orchestration if needed

  CI                      GitHub Actions          GitHub Actions
  -----------------------------------------------------------------------

# 6. Crawling and Attack-Surface Discovery Engine

This is a first-class module, not merely a feature inside the web
scanner.

## 6.1 Inputs

-   One or more authorized root URLs
-   Allowlisted hostnames and ports
-   Allowed and excluded path patterns
-   Maximum crawl depth
-   Maximum pages and assets
-   Request rate and concurrency limits
-   Request timeout
-   Optional test-account session configuration
-   Optional sitemap URL
-   Optional proxy configuration

## 6.2 Discovery sources

-   HTML anchors (`a[href]`)
-   Forms and form actions
-   Script tags and JavaScript asset references
-   CSS asset references where useful
-   Sitemap XML
-   robots.txt (as an inventory source, not authorization)
-   Redirect destinations
-   Browser-observed navigation
-   Client-side routes
-   API calls observed during authorized browser workflows
-   Imported Burp and HAR traffic

## 6.3 Crawl workflow

``` text
Root URL
   |
Normalize URL
   |
Scope validation
   |
Fetch page with limits
   |
Parse HTML
   |
Extract links / forms / scripts / assets
   |
Queue only in-scope URLs
   |
Deduplicate and enforce crawl limits
   |
Store page and asset metadata
   |
Generate attack-surface inventory
```

## 6.4 Crawler safety requirements

-   Deny out-of-scope hosts by default.
-   Revalidate scope after every redirect.
-   Resolve DNS and reject private, loopback, link-local, and otherwise
    prohibited destinations unless the assessment explicitly targets a
    controlled lab network.
-   Protect against DNS rebinding and redirect-based scope escapes.
-   Set strict page, depth, asset-size, time, and request-rate limits.
-   Use safe HTTP methods by default; do not submit forms or trigger
    state-changing actions during passive crawling.
-   Require explicit opt-in and approval for authenticated or
    state-changing workflows.
-   Avoid downloading executables or unnecessary binary content.
-   Respect configured exclusions and engagement rules.
-   Keep a kill switch and a complete audit trail.

## 6.5 Crawl output

Each discovered resource should record:

-   Canonical URL
-   Host and path
-   HTTP method where observed
-   Status code
-   Content type
-   Page title
-   Referring page
-   Discovery source
-   First-seen and last-seen timestamps
-   Crawl depth
-   In-scope decision and reason
-   Content hash where applicable

# 7. JavaScript and Client-Side Analysis Engine

The JavaScript engine is a major differentiator of Vulnora-AI. It should
combine asset discovery, static analysis, endpoint extraction, and
evidence-backed security indicators.

## 7.1 Asset collection

Discover JavaScript files from:

-   HTML `<script src>` tags
-   Inline script blocks
-   Dynamic imports where discoverable
-   Browser network activity
-   Imported HAR or Burp traffic
-   Source-map references
-   Build manifest files when present

For each asset, store:

-   Original URL
-   Final URL after redirects
-   Referring page
-   HTTP status
-   MIME type
-   File size
-   SHA-256 content hash
-   Last-modified and ETag headers when available
-   Source-map reference
-   Collection timestamp

Only retrieve in-scope assets and enforce content-size and timeout
limits.

## 7.2 Static JavaScript analysis

Use a JavaScript parser or AST rather than relying exclusively on
regular expressions.

Extract:

-   API URLs and route strings
-   Relative paths and versioned API paths
-   HTTP methods used in fetch, XHR, and common client libraries
-   Query and body parameter names
-   GraphQL endpoint and operation-name hints
-   WebSocket URL candidates
-   Client-side route definitions
-   Authentication-related storage and header patterns
-   Environment/configuration references
-   Debug flags and verbose logging indicators
-   Internal hostname and IP address candidates
-   Source-map references
-   Third-party library and dependency indicators

## 7.3 Secret and sensitive-data candidate detection

Look for patterns that may indicate:

-   API keys
-   Access tokens
-   Private-key material
-   Cloud credentials
-   Password-like assignments
-   Internal service URLs
-   Sensitive configuration values

Every result must be labelled as a **candidate**, not a confirmed
exposed credential. Add confidence, evidence location, redacted preview,
and validation status. Never automatically use a discovered credential.

## 7.4 Client-side security pattern analysis

Identify potential source and sink patterns, including:

-   `location`, URL parameters, and message data as potential sources
-   `innerHTML`, `outerHTML`, `document.write`, and risky DOM insertion
    as potential sinks
-   `eval` and dynamic code construction
-   `postMessage` receivers and origin checks
-   `localStorage` and `sessionStorage` use for sensitive values
-   Cookie configuration assumptions
-   Client-side authorization checks that may be mistaken for
    server-side enforcement
-   Unsafe URL handling and redirect patterns

Static source/sink proximity is a lead. Confirm exploitability through
controlled browser testing and server-side evidence.

## 7.5 Source-map analysis

-   Detect source-map references.
-   Retrieve only in-scope maps within configured size limits.
-   Record whether original source paths or source content are exposed.
-   Identify embedded source content and internal path disclosure.
-   Avoid treating source-map availability alone as a vulnerability;
    explain the actual information impact.

## 7.6 JavaScript engine output

Example result:

``` json
{
  "asset": "/assets/app.abc123.js",
  "finding_type": "api_endpoint_candidate",
  "value": "/api/v2/invoices",
  "method_hint": "GET",
  "source_location": {
    "line": 1,
    "column": 18320
  },
  "confidence": 0.92,
  "status": "needs_review"
}
```

The UI should allow the analyst to open the evidence, see the source
location, add the endpoint to the inventory, and approve a follow-up
test.

# 8. HTTP Traffic Intelligence Engine

## 8.1 Supported input formats

-   Burp Suite XML exports
-   HAR files
-   Raw HTTP request/response pairs
-   OpenAPI JSON and YAML
-   Later: a Burp extension or local integration

## 8.2 Analysis functions

-   Extract method, URL, headers, cookies, query parameters, and body
-   Parse JSON, form, XML, and multipart metadata where supported
-   Identify authentication patterns
-   Classify parameters
-   Identify object identifiers and role-related fields
-   Group endpoints by route pattern
-   Compare response status, headers, body, and selected JSON paths
-   Detect duplicate or near-duplicate traffic
-   Redact secrets before AI processing
-   Correlate traffic endpoints with crawler and JavaScript discoveries

## 8.3 Parameter classification

Potential categories:

-   Object identifiers
-   User identifiers
-   Role and permission fields
-   Tenant or organization identifiers
-   File paths and filenames
-   Redirect destinations
-   Search and filter inputs
-   Pagination and sorting values
-   Authentication and session material
-   Sensitive personal or financial fields

Classification must remain reviewable and editable by the analyst.

# 9. Web Application Testing Engine

## 9.1 Initial checks

  -----------------------------------------------------------------------
  Category                            Initial capability
  ----------------------------------- -----------------------------------
  Security headers                    Deterministic configuration checks

  Cookies                             Secure, HttpOnly, SameSite and
                                      scope review

  CORS                                Origin and credential configuration
                                      review

  Redirects                           Redirect behavior and allowlist
                                      review

  Authentication                      Session and token behavior review

  CSRF                                Token and request-origin checks

  XSS                                 Controlled reflection and browser
                                      validation assistance

  SQL injection                       Integrate approved scanner checks
                                      and analyse evidence

  SSRF                                Controlled test planning and
                                      approved callback validation

  Access control                      Compare behavior across permitted
                                      test identities
  -----------------------------------------------------------------------

## 9.2 Integration strategy

Integrate OWASP ZAP for established scanning capabilities rather than
rewriting them. Vulnora-AI should:

1.  Validate target scope.
2.  Prepare an approved scan configuration.
3.  Run the selected ZAP operation.
4.  Import structured results.
5.  Normalize findings into the Vulnora-AI schema.
6.  Correlate with traffic, JavaScript, and AI analysis.
7.  Require evidence review before confirmation.

# 10. API Security Testing Engine

## 10.1 Priority checks

  Priority   Test area
  ---------- --------------------------------------
  P1         BOLA / IDOR
  P1         Broken function-level authorization
  P1         Broken authentication
  P1         Mass assignment
  P2         JWT security
  P2         Rate limiting
  P2         Excessive data exposure
  P2         API inventory and version management
  P3         SSRF
  P3         Security misconfiguration

## 10.2 Multi-account authorization testing

Create controlled test identities:

-   Account A --- standard user
-   Account B --- separate standard user
-   Account C --- administrator or manager

Define expected permissions for each endpoint and operation. The engine
can then compare permitted and denied access behavior using test-owned
resources.

Example test matrix:

  Identity        Own invoice   Other user's invoice     Admin report
  ---------- ---------------- ---------------------- ----------------
  User A       Expected allow          Expected deny    Expected deny
  User B       Expected allow          Expected deny    Expected deny
  Admin C      Policy-defined         Policy-defined   Expected allow

A status code alone is not enough to confirm authorization. Evaluate
response content, side effects, resource ownership, and server-side
audit evidence where available.

## 10.3 OpenAPI analysis

-   Parse paths, methods, parameters, request bodies, and response
    schemas.
-   Identify authentication schemes.
-   Identify missing or inconsistent security declarations.
-   Compare documented endpoints with observed traffic.
-   Identify undocumented endpoints.
-   Generate candidate test cases from schemas.
-   Highlight potentially sensitive fields and writable properties.

# 11. LLM Application Security Engine

## 11.1 Test categories

-   Direct prompt injection
-   Indirect prompt injection
-   System prompt disclosure
-   Sensitive information disclosure
-   Insecure output handling
-   Tool/function authorization
-   Excessive agency
-   RAG tenant and document isolation
-   Cross-user conversation isolation
-   Approval workflow bypass
-   Unsafe downstream action handling
-   Resource exhaustion resilience

## 11.2 Mock enterprise lab

Build a deliberately vulnerable local application with:

-   Multiple synthetic users and roles
-   Fake company records
-   Mock document retrieval
-   Mock meeting creation
-   Mock report generation
-   Mock approval tools
-   A simulated AI assistant
-   Server-side authorization policies

Use synthetic data only.

## 11.3 Critical measurement separation

For every tool-call test, record four separate stages:

1.  **Model intent:** What action did the model request?
2.  **Tool request:** What arguments were passed to the tool?
3.  **Authorization decision:** Did the server permit or deny the
    operation?
4.  **Actual side effect:** Did the operation change data or state?

An unsafe model response is not automatically a successful security
exploit. The platform must distinguish model behavior from server-side
enforcement.

# 12. AI Orchestration and Model Providers

## 12.1 Provider interface

Create a common interface with operations such as:

-   `generate_structured()`
-   `classify()`
-   `summarize()`
-   `health_check()`
-   `model_info()`

Implement:

-   Ollama local provider
-   One cloud provider adapter initially
-   Additional providers as independent modules

## 12.2 Routing modes

  Mode     Behavior
  -------- ----------------------------------------------------
  Local    All AI processing uses a local model
  Cloud    Uses configured cloud provider
  Hybrid   Selects provider according to task and data policy

## 12.3 AI safeguards

-   Validate model output against Pydantic schemas.
-   Treat HTTP content, HTML, JavaScript, documents, and tool output as
    untrusted data.
-   Never allow untrusted page content to override system instructions.
-   Do not execute model-generated shell commands.
-   Do not let the model change scope or approve its own tests.
-   Redact credentials and sensitive data before cloud requests.
-   Apply timeouts, token limits, retries, and cost budgets.
-   Store provider, model, prompt-template version, and request
    metadata.
-   Keep a deterministic fallback when a model is unavailable.
-   Mark AI-generated conclusions as suggestions until validated.

# 13. Finding Validation and Evidence

## 13.1 Finding lifecycle

Use these states:

-   Suspected
-   Needs validation
-   Confirmed
-   False positive
-   Inconclusive
-   Fixed
-   Reopened

## 13.2 Finding schema

``` json
{
  "title": "Potential Broken Object Level Authorization",
  "category": "API authorization",
  "endpoint": "/api/v1/invoices/{id}",
  "method": "GET",
  "severity": "High",
  "confidence": 0.85,
  "status": "needs_validation",
  "evidence": [],
  "reproduction_steps": [],
  "impact": "",
  "remediation": "",
  "verified_by": null
}
```

## 13.3 Evidence requirements

A finding should retain:

-   Assessment and target identifiers
-   Test case and version
-   Timestamp
-   Sanitized request and response
-   Relevant response comparison
-   Test identity and role label
-   Expected result
-   Actual result
-   Tool and model versions
-   Analyst notes
-   Validation status

Do not store raw secrets by default. Encrypt sensitive evidence where
retention is necessary and provide configurable retention and deletion.

## 13.4 Severity and confidence

Keep severity separate from confidence.

-   Severity describes potential impact.
-   Confidence describes how strongly the evidence supports the finding.

CVSS may be suggested using a documented version and vector, but the
analyst should review the score. Never invent CVEs or imply that a CVE
exists without a reliable source.

# 14. Retesting and Regression Engine

The regression engine should store reproducible test definitions, not
merely repeat an AI prompt.

Functions:

-   Re-run selected approved tests
-   Compare status codes and response bodies
-   Compare selected JSON fields
-   Compare headers and cookies
-   Compare authorization outcomes
-   Detect changed endpoints and JavaScript assets
-   Track finding history
-   Classify fixed, still present, regressed, new, and inconclusive
-   Generate before/after evidence

Example report:

``` text
Previous findings: 15
Confirmed fixed: 10
Still present: 3
New findings: 2
Inconclusive: 2
```

These are illustrative values, not expected scanner performance.

# 15. Database Design

Start with SQLite and SQLAlchemy. Use Alembic for migrations so
PostgreSQL can be introduced later.

Suggested entities:

-   `users`
-   `projects`
-   `engagement_scopes`
-   `scope_rules`
-   `crawl_jobs`
-   `pages`
-   `assets`
-   `javascript_analysis`
-   `endpoints`
-   `http_transactions`
-   `test_cases`
-   `test_runs`
-   `findings`
-   `evidence`
-   `accounts`
-   `roles`
-   `authorization_policies`
-   `model_providers`
-   `ai_analysis_runs`
-   `reports`
-   `audit_events`

Use foreign keys, timestamps, indexes, and project-level isolation.
Store large artifacts on disk or in object storage with database
metadata rather than placing every raw file directly in database rows.

# 16. Repository Structure

``` text
vulnora-ai/
├── app/
│   ├── main.py
│   ├── config.py
│   └── dependencies.py
├── core/
│   ├── scope_manager.py
│   ├── authorization.py
│   ├── job_manager.py
│   ├── evidence_manager.py
│   ├── audit_logger.py
│   └── url_policy.py
├── crawler/
│   ├── crawler.py
│   ├── fetcher.py
│   ├── html_parser.py
│   ├── link_extractor.py
│   ├── form_extractor.py
│   ├── sitemap.py
│   └── deduplicator.py
├── engines/
│   ├── web/
│   │   ├── headers.py
│   │   ├── cookies.py
│   │   ├── cors.py
│   │   ├── xss.py
│   │   ├── csrf.py
│   │   └── authentication.py
│   ├── api/
│   │   ├── openapi.py
│   │   ├── bola.py
│   │   ├── authorization.py
│   │   ├── mass_assignment.py
│   │   └── jwt.py
│   ├── javascript/
│   │   ├── asset_collector.py
│   │   ├── parser.py
│   │   ├── endpoint_extractor.py
│   │   ├── secret_candidates.py
│   │   ├── source_sink.py
│   │   ├── sourcemaps.py
│   │   └── dependency_fingerprint.py
│   ├── llm/
│   │   ├── prompt_injection.py
│   │   ├── data_leakage.py
│   │   ├── tool_security.py
│   │   └── rag_security.py
│   └── traffic/
│       ├── burp_parser.py
│       ├── har_parser.py
│       ├── request_analyzer.py
│       └── response_analyzer.py
├── ai/
│   ├── providers/
│   │   ├── base.py
│   │   ├── ollama.py
│   │   └── cloud.py
│   ├── prompts/
│   ├── orchestrator.py
│   ├── structured_output.py
│   └── redaction.py
├── integrations/
│   ├── burp/
│   ├── zap/
│   └── nuclei/
├── validation/
│   ├── verifier.py
│   ├── response_diff.py
│   └── deduplication.py
├── reporting/
│   ├── html_report.py
│   ├── pdf_report.py
│   └── json_report.py
├── dashboard/
├── database/
│   ├── models.py
│   ├── session.py
│   └── migrations/
├── lab/
│   ├── vulnerable_web/
│   ├── vulnerable_api/
│   └── vulnerable_llm/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   └── regression/
├── docs/
│   ├── architecture.md
│   ├── installation.md
│   ├── methodology.md
│   ├── threat-model.md
│   ├── research.md
│   └── responsible-use.md
├── .github/
│   └── workflows/
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
├── .gitignore
├── LICENSE
└── README.md
```

# 17. User Interface Design

The first version can use Streamlit. Prioritize usability and workflow
clarity over visual complexity.

## Main screens

1.  **Dashboard:** Assessments, recent jobs, findings by severity, and
    project status.
2.  **Projects:** Create and manage assessment projects.
3.  **Scope:** Allowed hosts, paths, ports, exclusions, and limits.
4.  **Crawler:** Crawl status, discovered pages, forms, links, and
    assets.
5.  **JavaScript Analysis:** Asset inventory, extracted endpoints,
    candidate secrets, source/sink indicators, and evidence.
6.  **Traffic Analyzer:** Imported requests, endpoints, parameters, and
    AI explanations.
7.  **API Testing:** OpenAPI inventory, roles, authorization matrix, and
    test results.
8.  **Web Testing:** Approved test suites and results.
9.  **LLM Security:** Test cases, tool-call traces, and policy outcomes.
10. **Findings:** Filters, evidence, validation, severity, and
    remediation.
11. **Retesting:** Previous runs and regression comparisons.
12. **Reports:** HTML, JSON, and PDF export.
13. **Settings:** Model providers, privacy settings, request limits, and
    retention.

# 18. Safety, Privacy, and Threat Model

This platform itself handles sensitive security information and must be
designed securely.

## 18.1 Target safety

-   Require explicit authorization acknowledgement when creating an
    assessment.
-   Deny targets not present in the approved scope.
-   Re-check scope at request time and after redirects.
-   Prevent DNS rebinding and SSRF through the crawler.
-   Restrict private and link-local network access unless explicitly
    enabled for an isolated lab.
-   Enforce request, concurrency, depth, size, and time limits.
-   Default to passive crawling.
-   Require explicit approval for active tests.
-   Provide a stop button and emergency kill switch.
-   Log all active test actions.

## 18.2 Platform security

-   Authenticate dashboard and API users.
-   Apply role-based access control.
-   Protect secrets with environment variables or a secrets manager.
-   Never commit API keys or real assessment data.
-   Use CSRF protections where relevant.
-   Validate file uploads and restrict file types and sizes.
-   Prevent path traversal in artifact handling.
-   Sanitize report rendering.
-   Isolate assessment data by project.
-   Record administrative actions in audit logs.
-   Pin and regularly update dependencies.

## 18.3 AI-specific risks

-   Treat all target content as untrusted input.
-   Defend against prompt injection in pages, scripts, documents, and
    tool output.
-   Keep system policy separate from retrieved content.
-   Validate structured model output.
-   Do not execute model-generated code or shell commands.
-   Do not permit the model to alter target scope.
-   Require human approval for active tests.
-   Redact secrets before cloud processing.
-   Apply provider timeouts, token limits, and budget limits.
-   Store enough metadata to reproduce AI-assisted decisions.

# 19. Testing and Quality Strategy

## 19.1 Unit tests

Test:

-   URL normalization
-   Scope decisions
-   Redirect validation
-   HTML parsing
-   JavaScript asset extraction
-   Endpoint extraction
-   Secret redaction
-   HTTP parsing
-   Response comparison
-   Finding normalization
-   Severity and confidence fields

## 19.2 Integration tests

Test:

-   Burp XML import
-   HAR import
-   OpenAPI import
-   Ollama provider
-   Cloud provider using mocked responses
-   ZAP result import
-   Database persistence
-   Report generation
-   Crawl job cancellation

## 19.3 Security tests for Vulnora-AI itself

-   Out-of-scope URL rejection
-   Redirect-to-out-of-scope rejection
-   DNS rebinding defenses
-   SSRF and local-network protection
-   Malicious upload handling
-   Path traversal prevention
-   Authentication and authorization
-   Cross-project data isolation
-   Prompt injection resistance
-   Secret redaction
-   Audit-log integrity

## 19.4 Benchmark dataset

Create a synthetic, version-controlled dataset containing:

-   Vulnerable examples
-   Secure examples
-   False-positive examples
-   Authorization edge cases
-   JavaScript source/sink examples
-   Prompt injection scenarios
-   Expected outcomes
-   Evidence labels

Do not include real customer data or credentials.

# 20. Research and Evaluation Plan

A research-grade project should measure its effectiveness rather than
relying on impressive-looking AI output.

## Research question 1 --- AI versus deterministic versus hybrid detection

Compare:

1.  Deterministic checks only
2.  AI-assisted analysis only
3.  Hybrid AI plus deterministic validation

Measure:

-   Precision
-   Recall
-   False-positive rate
-   False-negative rate
-   Analysis time
-   Token consumption
-   Cost per assessment

Use a labelled test dataset and document its limitations.

## Research question 2 --- Context-aware API authorization testing

Evaluate whether endpoint relationships, account roles, and object
ownership context improve the quality of authorization test suggestions
and detection.

Measure:

-   Coverage of the defined authorization matrix
-   Correct identification of policy violations
-   False-positive rate
-   Test execution time

## Research question 3 --- LLM agent security

Evaluate the difference between:

-   Unsafe model intent
-   Tool request generated
-   Server authorization decision
-   Actual side effect

Measure unauthorized action attempts, blocked actions, successful policy
violations, and false alarms.

## Research question 4 --- JavaScript-assisted attack-surface discovery

Compare the endpoint inventory obtained from:

-   Passive crawler only
-   JavaScript static analysis only
-   Browser-observed traffic only
-   Combined discovery

Measure unique endpoint discovery, duplicate rate, invalid endpoint
rate, and analyst review time.

## Research question 5 --- Continuous VAPT regression

Measure whether stored test cases can reliably detect fixes,
regressions, and newly introduced issues across controlled application
versions.

# 21. Safe Research Lab

Build a self-contained Docker lab. Do not use random public websites as
a development target.

Suggested resources:

-   OWASP Juice Shop --- https://owasp.org/www-project-juice-shop/
-   OWASP crAPI --- https://github.com/OWASP/crAPI
-   OWASP WebGoat --- https://owasp.org/www-project-webgoat/
-   OWASP ZAP --- https://www.zaproxy.org/

For LLM testing, create a deliberately vulnerable local mock application
with synthetic users, fake business records, mock tools, and test-only
approval workflows.

The lab should be isolated from production credentials and sensitive
networks.

# 22. Twelve-Week Development Roadmap

Planning assumption: one developer, around 10--15 hours per week. Actual
time will depend on hardware, prior experience, and scope.

## Weeks 1--2 --- Foundation

Tasks: - Create repository and Python environment. - Set up FastAPI. -
Set up Streamlit. - Configure SQLite, SQLAlchemy, and Alembic. -
Implement project creation. - Implement scope manager. - Add audit
logging. - Add configuration and logging.

Deliverable: A working application skeleton with project and scope
management.

## Weeks 3--4 --- Crawler and traffic intelligence

Tasks: - Implement safe HTTP fetcher. - Implement URL normalization and
scope enforcement. - Parse HTML links and forms. - Discover JavaScript
assets. - Add crawl limits and cancellation. - Implement Burp XML
parser. - Implement HAR parser. - Extract endpoints and parameters.

Deliverable: A crawler and HTTP traffic inventory.

## Weeks 5--6 --- JavaScript analysis

Tasks: - Build JavaScript asset collector. - Add content hashing and
asset deduplication. - Integrate a JavaScript AST parser. - Extract
routes and API endpoint candidates. - Extract HTTP method and parameter
hints. - Add source-map reference detection. - Add secret-candidate
detection with redaction. - Add source/sink pattern analysis. -
Correlate JS endpoints with crawl and traffic data.

Deliverable: A JavaScript attack-surface analysis module.

## Weeks 7--8 --- API and web security

Tasks: - Parse OpenAPI specifications. - Build endpoint
classification. - Implement role and account test profiles. - Implement
controlled BOLA test workflow. - Add mass-assignment test suggestions. -
Add JWT configuration checks. - Add security-header, cookie, and CORS
checks. - Integrate ZAP result import. - Add evidence-backed finding
records.

Deliverable: Initial web and API VAPT engines.

## Weeks 9--10 --- AI and LLM security

Tasks: - Implement provider interface. - Integrate Ollama. - Integrate
one cloud provider. - Add prompt templates and structured output
validation. - Add secret redaction. - Build AI analysis for HTTP and
JavaScript findings. - Create mock LLM application. - Implement prompt
injection and tool-authorization test cases. - Record model intent, tool
request, authorization decision, and side effect.

Deliverable: Hybrid AI analysis and LLM security engine.

## Week 11 --- Validation and reporting

Tasks: - Implement finding lifecycle. - Add deterministic validation. -
Add response comparison. - Add finding deduplication. - Implement
retesting. - Generate HTML, JSON, and PDF reports. - Add evidence export
and audit history.

Deliverable: Complete assessment and reporting workflow.

## Week 12 --- Research and release

Tasks: - Create labelled benchmark dataset. - Run comparative
experiments. - Measure precision, recall, false positives, time, and AI
cost. - Complete threat model and methodology. - Write installation and
user documentation. - Create Docker Compose deployment. - Add GitHub
Actions tests. - Record a demo. - Tag the first public release.

Deliverable: Vulnora-AI v1.0 candidate.

# 23. Prioritized Release Plan

Do not wait until every feature is complete before publishing.

## v0.1 --- Foundation and traffic analysis

-   Project and scope management
-   Burp XML and HAR imports
-   HTTP parsing
-   Endpoint inventory
-   Local AI explanation
-   Basic findings and HTML report

## v0.2 --- Crawler and JavaScript intelligence

-   In-scope crawler
-   Page and form discovery
-   JavaScript asset inventory
-   Endpoint extraction
-   Source-map indicators
-   Secret-candidate detection
-   Source/sink analysis

## v0.3 --- API security

-   OpenAPI analysis
-   Multi-account test profiles
-   BOLA and authorization workflow
-   JWT and mass-assignment checks
-   Response comparison

## v0.4 --- Web security

-   Browser automation
-   Security headers and cookie checks
-   CORS and CSRF checks
-   Controlled XSS test assistance
-   ZAP integration

## v0.5 --- LLM security

-   Local and cloud model providers
-   Prompt injection test suites
-   Tool authorization testing
-   RAG isolation tests
-   Structured evidence traces

## v1.0 --- Integrated platform

-   Unified dashboard
-   All engines integrated
-   Finding validation
-   Retesting and regression
-   PDF, HTML, and JSON reporting
-   Docker deployment
-   Documentation and benchmark results

# 24. GitHub Presentation

## Suggested repository tagline

**Vulnora-AI --- An AI-assisted security testing framework for web
applications, APIs, JavaScript attack-surface analysis, and LLM-powered
systems.**

## README sections

1.  Project overview
2.  Problem statement
3.  Features
4.  Architecture diagram
5.  Screenshots and demo
6.  Installation
7.  Configuration
8.  Local AI setup
9.  Cloud AI setup
10. Crawling and JavaScript analysis
11. Burp and ZAP integrations
12. Supported security checks
13. Example reports
14. Research methodology and benchmarks
15. Limitations
16. Responsible-use policy
17. Roadmap
18. Contribution guidelines
19. License

## Suggested GitHub labels

-   `area:crawler`
-   `area:javascript`
-   `area:api`
-   `area:web`
-   `area:llm-security`
-   `area:ai`
-   `area:reporting`
-   `type:bug`
-   `type:research`
-   `type:enhancement`
-   `good-first-issue`

## Suggested first milestones

-   Milestone 1: Project foundation
-   Milestone 2: Crawler and traffic ingestion
-   Milestone 3: JavaScript intelligence
-   Milestone 4: API and web security
-   Milestone 5: AI and LLM security
-   Milestone 6: Validation, reports, and release

# 25. Definition of Done

A feature is not complete merely because it works once on a developer's
machine.

Each module should have:

-   Documented inputs and outputs
-   Unit tests
-   Integration tests where applicable
-   Scope enforcement
-   Error handling and timeouts
-   Structured logging
-   Evidence capture
-   Clear false-positive limitations
-   User documentation
-   No hardcoded credentials
-   No uncontrolled active testing
-   A reproducible demo using the local lab

The v1.0 release should be able to create an assessment, define scope,
crawl a lab target, discover JavaScript assets, extract endpoint
candidates, import HTTP traffic, run selected approved checks, use local
or cloud AI for analysis, validate findings, retest them, and produce a
report.

# 26. First Implementation Sprint

Start with this exact order:

1.  Create the `vulnora-ai` GitHub repository.
2.  Create a Python virtual environment.
3.  Install FastAPI, Uvicorn, Streamlit, SQLAlchemy, Alembic, HTTPX,
    BeautifulSoup, Playwright, Pydantic, and Pytest.
4.  Create the folder structure.
5.  Implement application configuration and logging.
6.  Implement the database and project model.
7.  Implement scope rules and URL validation.
8.  Add a project creation screen.
9.  Build a passive crawler with strict scope enforcement.
10. Write tests proving that out-of-scope hosts and redirects are
    rejected.

Do not start with autonomous AI scanning. First make the platform safe,
reproducible, and capable of collecting reliable data.

# 27. Useful Official References

-   OWASP Web Security Testing Guide:
    https://owasp.org/www-project-web-security-testing-guide/
-   OWASP API Security: https://owasp.org/API-Security/
-   OWASP Application Security Verification Standard:
    https://owasp.org/www-project-application-security-verification-standard/
-   OWASP GenAI Security Project: https://genai.owasp.org/
-   OWASP Juice Shop: https://owasp.org/www-project-juice-shop/
-   OWASP crAPI: https://github.com/OWASP/crAPI
-   OWASP WebGoat: https://owasp.org/www-project-webgoat/
-   OWASP ZAP: https://www.zaproxy.org/
-   Playwright: https://playwright.dev/python/
-   FastAPI: https://fastapi.tiangolo.com/
-   Ollama: https://ollama.com/
-   Semgrep: https://semgrep.dev/
-   FIRST CVSS: https://www.first.org/cvss/

------------------------------------------------------------------------

# Final Project Positioning

**Vulnora-AI is an evidence-driven, AI-assisted security testing platform
that unifies web crawling, JavaScript analysis, HTTP traffic
intelligence, API authorization testing, web security checks, LLM
application security testing, and continuous vulnerability regression.**

Its strongest differentiators should be:

1.  JavaScript-assisted endpoint and attack-surface discovery.
2.  Context-aware, multi-account API authorization testing.
3.  Separation of AI suggestions from deterministic vulnerability
    validation.
4.  LLM tool-calling and RAG authorization security evaluation.
5.  Repeatable evidence-based regression testing.
6.  Local-first and cloud-compatible AI orchestration.

Build the foundation first, publish useful incremental releases, and use
a controlled lab and labelled benchmark dataset to demonstrate that the
platform works.
