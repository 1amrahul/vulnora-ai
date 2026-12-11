# Methodology

## Principle

**Evidence before conclusions.** A page, a string, a header or a model answer is
data. Only a deterministic check with retained evidence, reviewed by an analyst,
becomes a confirmed finding.

## Phases

### 1. Engagement setup

- Written authorization is recorded in the project.
- Root URLs define the allow rules.
- Deny rules are added for systems that must not be touched.
- Limits are set: depth, pages, rate, timeout, size.

### 2. Passive discovery

- HTML anchors, forms, scripts, stylesheets, sitemap and robots inventory.
- GET and HEAD only. Forms are recorded, never submitted.
- Scope is re-checked on every URL and every redirect hop.
- Out-of-scope URLs are stored as skipped, with the reason.

### 3. Traffic intelligence

- Burp XML, HAR and raw HTTP are parsed into transactions.
- Endpoints are grouped by method and path; parameters are classified as
  identifiers, role fields, redirect targets, auth material and so on.
- Cookie and authorization values are redacted before storage.

### 4. JavaScript analysis

- Assets are collected in scope, with size and timeout limits.
- String literals are extracted with a comment-aware lexer (no execution).
- Candidates: API paths, routes, GraphQL and WebSocket endpoints, method hints,
  secrets, source maps, source/sink pairs, `postMessage` receivers without
  origin checks, library versions.
- Each result carries a file, line, column, confidence and redacted preview.

### 5. Deterministic checks

- Security headers, cookie flags, CORS and information disclosure are evaluated
  against documented expectations.
- A configuration weakness is reported as such; it is not described as an
  exploit.

### 6. AI assistance

- The model receives redacted, clearly delimited untrusted content.
- It returns JSON that must validate against a schema.
- It cannot approve a test, alter scope or create a confirmed finding.
- Provider, model, prompt version and redaction count are recorded.

### 7. Review and reporting

- Every finding starts as `suspected`.
- Statuses: suspected, needs validation, confirmed, false positive,
  inconclusive, fixed, reopened.
- Severity (impact) and confidence (strength of evidence) are separate values.
- HTML and JSON reports keep the limitations section.

## Finding quality bar

Before a finding is marked `confirmed`, the analyst needs:

1. A reproducible request or source location.
2. Sanitized request and response, or the code excerpt with line numbers.
3. The expected and actual result.
4. The test identity and its role, when authorization is involved.
5. Tool and model versions.
6. A statement of what is *not* proven.

## Not yet implemented

- Active web tests (XSS, SQL injection, SSRF callbacks) — needs an approval
  workflow first.
- Multi-account authorization execution (BOLA/BFLA matrices).
- ZAP and Nuclei result import.
- Playwright crawling and browser validation.
- LLM application test suites and the four-stage tool-call trace.
- Retesting and regression classification.

Roadmap order and rough sizing are in the project plan, sections 22 and 23.
