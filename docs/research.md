# Research and evaluation

The platform is built to be measured. This file records the research design and
the current state; numbers are added only when a labelled run exists.

## RQ1 — AI versus deterministic versus hybrid detection

Compare three configurations on the same labelled dataset:

1. Deterministic checks only.
2. AI explanation and triage only.
3. Hybrid: deterministic checks, with AI used to explain and prioritise.

Metrics: precision, recall, false-positive rate, false-negative rate, analysis
time, tokens used, cost per assessment.

Status: harness not implemented. Candidate dataset: findings from the local lab
plus synthetic header/cookie/CORS matrices.

## RQ2 — Context-aware API authorization testing

Question: do endpoint relationships, roles and object ownership improve the
quality of authorization test suggestions?

Metrics: coverage of the authorization matrix, correct policy-violation
identification, false-positive rate, execution time.

Status: design only. Requires multi-account profiles and an approval workflow.

## RQ3 — LLM agent security

Measure four separate stages for each tool-call test:

1. Model intent.
2. Tool request and arguments.
3. Server authorization decision.
4. Actual side effect.

An unsafe model answer is not a successful exploit. Metrics: unauthorized
action attempts, blocked actions, real policy violations, false alarms.

Status: mock LLM application exists in `lab/vulnerable_llm/`; the test suite and
trace storage are not implemented.

## RQ4 — JavaScript-assisted attack-surface discovery

Compare endpoint inventory from:

1. Passive crawler only.
2. JavaScript static analysis only.
3. Browser-observed traffic only.
4. Combined discovery.

Metrics: unique endpoints, duplicate rate, invalid endpoint rate, analyst review
time.

Status: crawler and static analysis exist; browser capture awaits Playwright.

## RQ5 — Continuous VAPT regression

Can stored, reproducible test definitions reliably detect fixes, regressions and
new issues across controlled application versions?

Status: design only. Needs test definitions that are not just prompts, plus
before/after evidence.

## Benchmark dataset rules

- Synthetic and version controlled.
- Vulnerable and secure variants, plus false-positive traps.
- Expected outcome and evidence label per item.
- No real customer data, no live credentials.
- Every limitation documented next to the result.

## Current limitations to report with any result

- Lexical JavaScript scanning, not full AST.
- HTTP crawling, no JavaScript-rendered routes yet.
- No active tests, so recall for exploitable-only issues is zero by design.
- Findings are configuration observations until an analyst confirms them.
