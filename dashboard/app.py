"""Vulnora-AI security operations dashboard.

Thin client over the FastAPI service so scope checks, audit logging and
limits always live in one place. The dashboard never touches the database
directly and never widens scope.
"""

from __future__ import annotations

import base64
import html as html_lib
import os
from pathlib import Path

import httpx
import streamlit as st

API_URL = os.environ.get("VULNORA_API_URL", "http://127.0.0.1:8000").rstrip("/")
TIMEOUT = 30.0

def _auth_headers() -> dict:
    tok = st.session_state.get("vulnora_token", "")
    return {"Authorization": f"Bearer {tok}"} if tok else {}

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
SEV_HEX = {
    "Critical": "#f43f5e",
    "High": "#f97316",
    "Medium": "#eab308",
    "Low": "#38bdf8",
    "Info": "#94a3b8",
}
STATUSES = [
    "suspected",
    "needs_validation",
    "confirmed",
    "false_positive",
    "inconclusive",
    "fixed",
    "reopened",
]


def _theme_css() -> str:
    path = Path(__file__).with_name("theme.css")
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


st.set_page_config(
    page_title="Vulnora-AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(f"<style>{_theme_css()}</style>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------
def api_get(path: str):
    try:
        response = httpx.get(f"{API_URL}{path}", timeout=TIMEOUT, headers=_auth_headers())
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        st.error(f"API error {exc.response.status_code}: {exc.response.text}")
    except httpx.HTTPError as exc:
        st.error(
            f"Cannot reach the API at {API_URL}. "
            "Start it with: uvicorn app.main:app"
        )
        st.caption(str(exc))
    return None


def api_post(path: str, payload: dict | None = None, files=None):
    try:
        response = httpx.post(f"{API_URL}{path}", json=payload, files=files, timeout=120.0, headers=_auth_headers())
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        detail = exc.response.text
        try:
            detail = exc.response.json().get("detail", detail)
        except ValueError:
            pass
        st.error(f"Request rejected: {detail}")
    except httpx.HTTPError as exc:
        st.error(f"Cannot reach the API at {API_URL}")
        st.caption(str(exc))
    return None


def api_patch(path: str, payload: dict):
    try:
        response = httpx.patch(f"{API_URL}{path}", json=payload, timeout=TIMEOUT, headers=_auth_headers())
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        st.error(f"Request rejected: {exc.response.text}")
    except httpx.HTTPError as exc:
        st.error(str(exc))
    return None


# ---------------------------------------------------------------------------
# Visual helpers
# ---------------------------------------------------------------------------
def sev_pill(severity: str) -> str:
    key = severity.lower()
    if key not in {"critical", "high", "medium", "low", "info"}:
        key = "info"
    return f'<span class="vulnora-pill pill-{key}">{html_lib.escape(severity)}</span>'


def page_header(title: str, project: dict | None = None, caption: str = "") -> None:
    scope = ""
    if project:
        roots = ", ".join(project.get("root_urls", []))
        scope = f'<div class="vulnora-scope">{html_lib.escape(roots)}</div>'
    sub = f'<div class="vulnora-scope">{html_lib.escape(caption)}</div>' if caption else ""
    st.markdown(
        f'<div class="vulnora-header"><div class="vulnora-title">{html_lib.escape(title)}</div>'
        f"{sub}{scope}</div>",
        unsafe_allow_html=True,
    )


def severity_bars(by_severity: dict, total: int) -> None:
    rows = []
    for sev in SEVERITIES:
        count = int(by_severity.get(sev, 0))
        pct = round(count * 100 / total, 1) if total else 0.0
        key = sev.lower()
        rows.append(
            f'<div class="sev-row"><span>{sev_pill(sev)}</span>'
            f'<div class="sev-track"><div class="sev-fill sev-fill-{key}" '
            f'style="width:{pct:.1f}%"></div></div>'
            f'<span class="sev-count">{count}</span></div>'
        )
    st.markdown('<div class="sev-bar">' + "".join(rows) + "</div>", unsafe_allow_html=True)


def confidence_label(value: float) -> str:
    pct = round(value * 100)
    if value >= 0.8:
        band = "strong evidence"
    elif value >= 0.5:
        band = "moderate evidence"
    elif value >= 0.3:
        band = "weak evidence"
    else:
        band = "candidate only"
    return f"{pct}% · {band}"


def status_options(current: str) -> list[str]:
    return [current] + [s for s in STATUSES if s != current]


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
def page_new_project() -> None:
    page_header("New assessment", caption="Authorized testing only")
    st.caption(
        "Create a project, record authorization, and define the root URLs. "
        "Scope rules are created automatically for each root host."
    )
    with st.form("new_project"):
        name = st.text_input("Project name", placeholder="Acme customer portal")
        roots = st.text_area(
            "Authorized root URLs (one per line)",
            placeholder="https://staging.example.com",
            height=90,
        )
        description = st.text_area("Description", height=70)
        authorized_by = st.text_input("Authorized by (name and role)")
        allow_private = st.checkbox(
            "Target is an isolated lab on a private network", value=False
        )
        acknowledged = st.checkbox(
            "I confirm written authorization to test these targets."
        )
        submitted = st.form_submit_button("Create project")

    if submitted:
        root_list = [line.strip() for line in roots.splitlines() if line.strip()]
        payload = {
            "name": name.strip(),
            "root_urls": root_list,
            "description": description,
            "authorization_acknowledged": acknowledged,
            "authorized_by": authorized_by,
            "allow_private_networks": allow_private,
        }
        project = api_post("/api/projects", payload)
        if project:
            st.success(f"Project {project['id']} created: {project['name']}")


def page_dashboard() -> None:
    projects = api_get("/api/projects") or []
    page_header("Operations overview", caption="All projects · Vulnora-AI")
    if not projects:
        st.info("No projects yet. Create one in the sidebar.")
        return

    summaries = {}
    for project in projects:
        summaries[project["id"]] = (
            api_get(f"/api/projects/{project['id']}/summary") or {}
        )

    total_findings = sum(
        (s.get("counts") or {}).get("findings", 0) for s in summaries.values()
    )
    total_endpoints = sum(
        (s.get("counts") or {}).get("endpoints", 0) for s in summaries.values()
    )
    total_pages = sum(
        (s.get("counts") or {}).get("pages", 0) for s in summaries.values()
    )
    total_assets = sum(
        (s.get("counts") or {}).get("assets", 0) for s in summaries.values()
    )
    by_sev_all: dict[str, int] = {}
    confirmed = 0
    for s in summaries.values():
        for sev, n in (s.get("findings_by_severity") or {}).items():
            by_sev_all[sev] = by_sev_all.get(sev, 0) + int(n)
        confirmed += int((s.get("findings_by_status") or {}).get("confirmed", 0))

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Projects", len(projects))
    c2.metric("Findings", total_findings, delta=f"{confirmed} confirmed")
    c3.metric("Endpoints", total_endpoints)
    c4.metric("Pages crawled", total_pages)
    c5.metric("Assets", total_assets)

    left, right = st.columns([2, 1])
    with left:
        st.subheader("Findings by severity")
        severity_bars(by_sev_all, total_findings)
    with right:
        st.subheader("Projects")
        for project in projects:
            s = summaries.get(project["id"], {})
            counts = s.get("counts") or {}
            st.markdown(
                f"**{html_lib.escape(project['name'])}** · "
                f"{counts.get('findings', 0)} findings · "
                f"{counts.get('endpoints', 0)} endpoints",
                unsafe_allow_html=True,
            )
            st.caption(", ".join(project.get("root_urls", [])) or "—")

    st.subheader("Project inventory")
    rows = []
    for project in projects:
        counts = (summaries.get(project["id"], {})).get("counts") or {}
        rows.append(
            {
                "ID": project["id"],
                "Project": project["name"],
                "Roots": ", ".join(project["root_urls"]),
                "Pages": counts.get("pages", 0),
                "Assets": counts.get("assets", 0),
                "Endpoints": counts.get("endpoints", 0),
                "Findings": counts.get("findings", 0),
            }
        )
    st.dataframe(rows, width="stretch", hide_index=True)


def project_selector() -> dict | None:
    projects = api_get("/api/projects") or []
    if not projects:
        st.warning("Create a project first.")
        return None
    labels = {f"{p['id']} - {p['name']}": p for p in projects}
    selected = st.sidebar.selectbox("Active project", list(labels))
    return labels[selected]


def page_project_overview(project: dict) -> None:
    summary = api_get(f"/api/projects/{project['id']}/summary") or {}
    counts = summary.get("counts") or {}
    by_sev = summary.get("findings_by_severity") or {}
    by_status = summary.get("findings_by_status") or {}
    total = counts.get("findings", 0)

    page_header(f"Project {project['id']} · {project['name']}", project)

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Findings", total)
    c2.metric("Pages", counts.get("pages", 0))
    c3.metric("Assets", counts.get("assets", 0))
    c4.metric("Endpoints", counts.get("endpoints", 0))
    c5.metric("Transactions", counts.get("transactions", 0))
    c6.metric("Confirmed", by_status.get("confirmed", 0))

    left, right = st.columns(2)
    with left:
        st.subheader("Findings by severity")
        severity_bars(by_sev, total)
    with right:
        st.subheader("Findings by status")
        status_rows = [
            {"Status": k, "Count": v} for k, v in by_status.items()
        ] or [{"Status": "—", "Count": 0}]
        st.dataframe(status_rows, width="stretch", hide_index=True)

    st.subheader("Quick actions")
    qa1, qa2, qa3 = st.columns(3)
    with qa1:
        if st.button("Start passive crawl", width="stretch"):
            job = api_post(
                f"/api/projects/{project['id']}/crawl",
                {"max_depth": 3, "max_pages": 50, "requests_per_second": 2.0},
            )
            if job:
                st.success(f"Crawl job {job['id']} queued.")
    with qa2:
        if st.button("Run passive checks", width="stretch"):
            st.info("Passive checks run automatically after a crawl, traffic import, or browser crawl. Start a crawl to refresh them.")
    with qa3:
        if st.button("Analyze JavaScript assets", width="stretch"):
            result = api_post(
                f"/api/projects/{project['id']}/javascript/analyze", {}
            )
            if result:
                st.success(
                    f"Analyzed {result.get('analysed', 0)} assets; "
                    f"{result.get('findings_created', 0)} findings created."
                )


def page_scope(project: dict) -> None:
    page_header("Scope rules", project, caption="Deny rules always win. Every redirect is re-checked.")
    rules = api_get(f"/api/projects/{project['id']}/scope") or []
    st.dataframe(rules, width="stretch", hide_index=True)

    with st.form("add_rule"):
        rule_type = st.selectbox("Rule type", ["host", "url_prefix", "path_regex"])
        pattern = st.text_input(
            "Pattern", placeholder="*.example.com or https://example.com/api or ^/admin"
        )
        allow = st.radio("Decision", ["allow", "deny"], horizontal=True) == "allow"
        note = st.text_input("Note")
        submitted = st.form_submit_button("Add rule")
    if submitted:
        rule = api_post(
            f"/api/projects/{project['id']}/scope",
            {
                "rule_type": rule_type,
                "pattern": pattern.strip(),
                "allow": allow,
                "note": note,
            },
        )
        if rule:
            st.success(f"Rule added: {rule['rule_type']} {rule['pattern']}")
            st.rerun()


def page_crawler(project: dict) -> None:
    page_header(
        "Crawler",
        project,
        caption="Passive discovery only: GET and HEAD, no form submission, strict limits.",
    )
    with st.form("crawl"):
        col1, col2, col3 = st.columns(3)
        depth = col1.number_input("Max depth", min_value=0, max_value=10, value=3)
        pages = col2.number_input("Max pages", min_value=1, max_value=5000, value=50)
        rate = col3.number_input(
            "Requests per second", min_value=0.1, max_value=10.0, value=2.0, step=0.1
        )
        start = st.form_submit_button("Start crawl")
    if start:
        job = api_post(
            f"/api/projects/{project['id']}/crawl",
            {"max_depth": int(depth), "max_pages": int(pages), "requests_per_second": float(rate)},
        )
        if job:
            st.success(f"Crawl job {job['id']} queued.")

    st.subheader("Browser crawl (Playwright)")
    st.caption("Renders pages in Chromium, records network URLs and screenshots.")
    if st.button("Start browser crawl"):
        result = api_post(f"/api/projects/{project['id']}/browser-crawl", {"max_pages": 20, "wait_ms": 800})
        if result:
            st.success(f"Browser crawl job {result.get('job_id')} queued.")
    jobs = api_get(f"/api/projects/{project['id']}/crawl") or []
    st.subheader("Recent jobs")
    for job in jobs[:10]:
        with st.container(border=True):
            status = job.get("status", "")
            color = "#34d399" if status == "completed" else (
                "#f43f5e" if status in ("failed", "stopped") else "#eab308"
            )
            st.markdown(
                f'<span style="color:{color};font-weight:700">●</span> '
                f"Job {job['id']} · {html_lib.escape(status)} · "
                f"{html_lib.escape(str(job.get('created_at') or ''))}",
                unsafe_allow_html=True,
            )
            stats = job.get("stats") or {}
            if stats:
                st.json(stats)
            if job.get("error"):
                st.error(job["error"])
            if status in ("running", "queued"):
                if st.button(f"Stop job {job['id']}", key=f"stop-{job['id']}"):
                    api_post(f"/api/crawl/{job['id']}/stop")
                    st.warning("Stop requested.")

    st.subheader("Pages")
    st.dataframe(api_get(f"/api/projects/{project['id']}/pages") or [], width="stretch")
    st.subheader("JavaScript assets")
    st.dataframe(api_get(f"/api/projects/{project['id']}/assets") or [], width="stretch")


def page_traffic(project: dict) -> None:
    page_header(
        "Traffic analyzer",
        project,
        caption="Import Burp XML or HAR. Cookies and authorization values are redacted.",
    )
    uploaded = st.file_uploader("Burp XML export or HAR file", type=["xml", "har", "json"])
    if uploaded is not None and st.button("Import traffic"):
        files = {"file": (uploaded.name, uploaded.getvalue())}
        result = api_post(f"/api/projects/{project['id']}/traffic/import", files=files)
        if result:
            st.success(
                f"Imported {result['imported']} transactions from {result['source']}; "
                f"{result['endpoints']} endpoints recorded."
            )
            if result.get("errors"):
                st.warning("\n".join(result["errors"][:10]))

    st.subheader("OpenAPI import")
    oa = st.file_uploader("OpenAPI JSON or YAML", type=["json", "yaml", "yml"], key="openapi")
    if oa is not None and st.button("Import OpenAPI"):
        files = {"file": (oa.name, oa.getvalue())}
        result = api_post(f"/api/projects/{project['id']}/openapi/import", files=files)
        if result:
            st.success(f"OpenAPI: {result.get('operations', 0)} operations, {result.get('endpoints_created', 0)} endpoints.")
            if result.get("errors"):
                st.warning("\n".join(str(e) for e in result["errors"][:10]))
    st.subheader("ZAP / Nuclei import")
    ext = st.file_uploader("ZAP XML or Nuclei JSON/JSONL", type=["xml", "json", "txt"], key="extimport")
    ext_src = st.radio("Source", ["zap", "nuclei"], horizontal=True)
    if ext is not None and st.button("Import external report"):
        files = {"file": (ext.name, ext.getvalue())}
        result = api_post(f"/api/projects/{project['id']}/imports/{ext_src}", files=files)
        if result:
            st.success(f"Imported {result.get('imported', 0)}; {result.get('findings_created', 0)} findings created.")
    st.subheader("Imported transactions")
    st.dataframe(api_get(f"/api/projects/{project['id']}/traffic") or [], width="stretch")

    st.subheader("Endpoint inventory")
    endpoints = api_get(f"/api/projects/{project['id']}/endpoints") or []
    rows = []
    for ep in endpoints:
        rows.append(
            {
                "Method": ep.get("method", ""),
                "Path": ep.get("path", ""),
                "Source": ep.get("source", ""),
                "Auth hint": ep.get("auth_hint", ""),
                "Confidence": ep.get("confidence", ""),
                "Times seen": ep.get("times_seen", 0),
            }
        )
    st.dataframe(rows, width="stretch", hide_index=True)


def page_javascript(project: dict) -> None:
    page_header(
        "JavaScript analysis",
        project,
        caption="Static analysis of in-scope assets. Candidates need review.",
    )
    if st.button("Analyze stored assets"):
        result = api_post(f"/api/projects/{project['id']}/javascript/analyze")
        if result:
            st.success(
                f"Analyzed {result['analysed']} assets; {result['findings_created']} findings created."
            )
            if result.get("skipped"):
                st.caption(f"Skipped: {len(result['skipped'])}")
    if st.button("Decode source maps"):
        result = api_post(f"/api/projects/{project['id']}/javascript/source-maps", {})
        if result:
            st.success(f"Decoded {result.get('decoded', 0)} source map(s); {result.get('findings_created', 0)} findings created.")
    assets = api_get(f"/api/projects/{project['id']}/assets") or []
    rows = [
        {
            "URL": a.get("url", ""),
            "Kind": a.get("kind", ""),
            "Status": a.get("status_code", ""),
            "Type": a.get("mime_type", ""),
            "Size (bytes)": a.get("size_bytes", ""),
        }
        for a in assets
    ]
    st.dataframe(rows, width="stretch", hide_index=True)


def page_findings(project: dict) -> None:
    page_header(
        "Findings explorer",
        project,
        caption="Evidence before conclusions. Every finding starts as suspected.",
    )
    f1, f2, f3 = st.columns(3)
    severity = f1.selectbox("Severity", ["All"] + SEVERITIES)
    status_filter = f2.selectbox("Status", ["All"] + STATUSES)
    search = f3.text_input("Search title or endpoint", placeholder="e.g. CORS, /login")

    params = []
    if severity != "All":
        params.append(f"severity={severity}")
    if status_filter != "All":
        params.append(f"status={status_filter}")
    query = "?" + "&".join(params) if params else ""
    findings = api_get(f"/api/projects/{project['id']}/findings{query}") or []

    if search:
        needle = search.lower()
        findings = [
            f for f in findings
            if needle in (f.get("title", "") + " " + f.get("endpoint", "")).lower()
        ]

    st.caption(f"{len(findings)} finding(s) shown")

    for finding in findings:
        key = finding["severity"].lower()
        if key not in {"critical", "high", "medium", "low", "info"}:
            key = "info"
        meta = (
            f"{html_lib.escape(finding['status'])} · "
            f"{html_lib.escape(finding['category'])} · "
            f"confidence {confidence_label(finding['confidence'])}"
        )
        method = html_lib.escape(finding.get("method") or "")
        endpoint = html_lib.escape(finding.get("endpoint") or "")
        st.markdown(
            f'<div class="finding-card fc-{key}">'
            f'<div class="fc-title">{finding["id"]}. {html_lib.escape(finding["title"])} '
            f'{sev_pill(finding["severity"])}</div>'
            f'<div class="fc-meta">{meta}</div>'
            f'<div class="fc-endpoint">{method} {endpoint}</div>'
            f'<div class="fc-body">{html_lib.escape(finding["description"])}</div>'
            + (
                f'<div class="fc-rem">Remediation: {html_lib.escape(finding["remediation"])}</div>'
                if finding.get("remediation") else ""
            )
            + "</div>",
            unsafe_allow_html=True,
        )
        with st.expander("Review evidence and status"):
            evidence = finding.get("evidence") or []
            if evidence:
                for ev in evidence:
                    st.write(f"- {ev.get('kind', '')}: {ev.get('summary', '')}")
                    if ev.get("artifact_path"):
                        st.caption(ev["artifact_path"])
            else:
                st.caption("No evidence attached yet.")
            if finding.get("impact"):
                st.write(f"**Impact:** {finding['impact']}")
            if finding.get("reproduction_steps"):
                st.write("**Reproduction steps**")
                for i, step in enumerate(finding["reproduction_steps"], 1):
                    st.write(f"{i}. {step}")
            new_status = st.selectbox(
                "Set status",
                status_options(finding["status"]),
                key=f"status-{finding['id']}",
            )
            if st.button("Save status", key=f"save-{finding['id']}"):
                updated = api_patch(
                    f"/api/findings/{finding['id']}", {"status": new_status}
                )
                if updated:
                    st.success(f"Finding {finding['id']} set to {new_status}")
    if not findings:
        st.info("No findings match the filters.")


def page_reports(project: dict) -> None:
    page_header("Reports", project, caption="HTML and JSON keep the limitations section.")
    if st.button("Build report files"):
        result = api_post(f"/api/projects/{project['id']}/report")
        if result:
            st.success(f"HTML: {result['html']}")
            st.success(f"JSON: {result['json']}")
    report = api_get(f"/api/projects/{project['id']}/report.json")
    if report:
        import json as json_lib

        st.download_button(
            "Download JSON report",
            data=json_lib.dumps(report, indent=2, default=str),
            file_name=f"project_{project['id']}_report.json",
            mime="application/json",
        )
    c_pdf, c_sarif = st.columns(2)
    if c_pdf.button("Download PDF report"):
        try:
            r = httpx.get(f"{API_URL}/api/projects/{project['id']}/report.pdf", timeout=60.0, headers=_auth_headers())
            if r.status_code == 200:
                st.download_button("PDF ready", data=r.content, file_name=f"project_{project['id']}_report.pdf", mime="application/pdf")
            else:
                st.error(f"PDF failed: {r.text[:200]}")
        except httpx.HTTPError as exc:
            st.error(str(exc))
    if c_sarif.button("Download SARIF"):
        sarif = api_get(f"/api/projects/{project['id']}/report.sarif.json")
        if sarif:
            import json as _j
            st.download_button("SARIF ready", data=_j.dumps(sarif, indent=2), file_name=f"project_{project['id']}.sarif.json", mime="application/json")
    st.markdown(
        f"[Open the HTML report]({API_URL}/api/projects/{project['id']}/report.html)"
    )
    enc = base64.b64encode(
        f"{API_URL}/api/projects/{project['id']}/report.html".encode()
    ).decode()
    st.components.v1.iframe(
        f"data:text/html;base64,{enc}", height=0, scrolling=False
    )


def page_ai() -> None:
    page_header("AI providers", caption="Model output is a suggestion only.")
    providers = api_get("/api/ai/providers") or {}
    c1, c2 = st.columns(2)
    c1.metric("Mode", providers.get("mode", "unknown"))
    c2.metric("Active provider", providers.get("active") or "none")
    for provider in providers.get("providers", []):
        if "name" not in provider:
            continue
        configured = "configured" if provider.get("configured") else "not configured"
        available = "available" if provider.get("available") else "unavailable"
        st.write(f"- **{provider['name']}**: {configured} · {available} — {provider.get('detail', '')}")
    st.caption(
        "The model never confirms a finding, changes scope, or approves a test. "
        "Credentials are redacted before any cloud call."
    )

    with st.form("explain"):
        kind = st.text_input("Observation type", value="http transaction")
        observation = st.text_area("Observation", height=180)
        submitted = st.form_submit_button("Explain with AI")
    if submitted:
        result = api_post("/api/ai/explain", {"kind": kind, "observation": observation})
        if result:
            st.json(result)


def page_audit(project: dict) -> None:
    page_header("Audit trail", project, caption="Every action is recorded with actor and time.")
    events = api_get(f"/api/projects/{project['id']}/audit") or []
    rows = [
        {
            "ID": e.get("id", ""),
            "Action": e.get("action", ""),
            "Target": e.get("target", ""),
            "Actor": e.get("actor", ""),
            "Detail": e.get("detail", ""),
            "Time": str(e.get("created_at") or ""),
        }
        for e in events
    ]
    st.dataframe(rows, width="stretch", hide_index=True)



def page_approvals(project: dict) -> None:
    page_header("Active-test approvals", project, caption="Active tests need an approved, unexpired record.")
    kind = st.selectbox("Test kind", ["active_web", "bola", "llm_suite"])
    target = st.text_input("Target (optional)", placeholder="https://example.com/api/v1/items/1")
    if st.button("Request approval"):
        row = api_post(f"/api/projects/{project['id']}/approvals", {"test_kind": kind, "target": target, "detail": {}})
        if row:
            st.success(f"Approval {row['id']} requested ({row['status']}).")
    rows = api_get(f"/api/projects/{project['id']}/approvals") or []
    st.dataframe(rows, width="stretch", hide_index=True)
    if rows:
        sel = st.selectbox("Decide approval", [r["id"] for r in rows], format_func=str)
        decision = st.radio("Decision", ["approved", "rejected"], horizontal=True)
        if st.button("Save decision"):
            r2 = api_post(f"/api/projects/approvals/{sel}/decide", {"decision": decision, "note": ""})
            if r2:
                st.success(f"Approval {sel} is now {r2.get('status')}.")


def page_active_tests(project: dict) -> None:
    page_header("Active tests", project, caption="Run only with an approved record and active tests enabled.")
    eps = api_get(f"/api/projects/{project['id']}/endpoints") or []
    labels = {f"{e['method']} {e['path']} (#{e['id']})": e for e in eps}
    if not labels:
        st.info("Import traffic or crawl first so endpoints exist.")
        return
    choice = st.selectbox("Endpoint", list(labels))
    ep = labels[choice]
    tab_bola, tab_web, tab_llm = st.tabs(["BOLA (2 accounts)", "Active web", "LLM suite"])
    with tab_bola:
        ta = st.text_input("User A token", type="password", key="ta")
        tb = st.text_input("User B token", type="password", key="tb")
        if st.button("Run BOLA test"):
            r = api_post(f"/api/projects/{project['id']}/tests/bola", {"endpoint_id": ep["id"], "user_a_token": ta, "user_b_token": tb, "a_headers": {}, "b_headers": {}})
            if r:
                st.json(r)
    with tab_web:
        param = st.text_input("Parameter", placeholder="id")
        checks = st.multiselect("Checks", ["sqli", "xss", "ssrf"], default=["sqli", "xss", "ssrf"])
        allow_sc = st.checkbox("Allow state-changing method (approved targets only)")
        if st.button("Run active web tests"):
            r = api_post(f"/api/projects/{project['id']}/tests/active-web", {"endpoint_id": ep["id"], "parameter": param, "checks": checks, "allow_state_change": allow_sc})
            if r:
                st.json(r)
    with tab_llm:
        base = st.text_input("LLM base URL", placeholder="http://127.0.0.1:8081")
        if st.button("Run LLM suite"):
            r = api_post(f"/api/projects/{project['id']}/tests/llm-suite", {"base_url": base, "cases": []})
            if r:
                st.json(r)


def page_retest(project: dict) -> None:
    page_header("Retest & schedules", project, caption="Snapshots compare findings between runs.")
    c1, c2 = st.columns(2)
    if c1.button("Create snapshot"):
        r = api_post(f"/api/projects/{project['id']}/retest/snapshot", {})
        if r:
            st.success(f"Snapshot {r.get('id')}: {r.get('count')} keys.")
    if c2.button("Compare retest"):
        r = api_get(f"/api/projects/{project['id']}/retest/compare")
        if r:
            st.json(r)
    st.divider()
    name = st.text_input("Schedule name", placeholder="Nightly passive scan")
    hours = st.number_input("Interval (hours)", min_value=1, max_value=8760, value=24)
    if st.button("Create schedule"):
        r = api_post(f"/api/projects/{project['id']}/schedules", {"name": name, "interval_hours": int(hours), "actions": ["crawl", "passive_checks", "javascript"], "is_enabled": True})
        if r:
            st.success(f"Schedule {r['id']} created; next run {r.get('next_run_at')}.")
    rows = api_get(f"/api/projects/{project['id']}/schedules") or []
    st.dataframe(rows, width="stretch", hide_index=True)


def page_evidence(project: dict) -> None:
    page_header("Evidence viewer", project, caption="Text previews are redacted before storage.")
    rows = api_get(f"/api/projects/{project['id']}/evidence") or []
    st.caption(f"{len(rows)} evidence item(s).")
    for r in rows[:50]:
        with st.expander(f"#{r['id']} {r.get('kind','')} — {str(r.get('summary',''))[:80]}"):
            st.caption(f"Finding {r.get('finding_id')}: {r.get('finding_title','')}")
            st.caption(r.get("artifact_path", ""))
            if r.get("is_image"):
                st.info("Image artifact (browser screenshot). Path shown above.")
            elif r.get("content_preview"):
                st.code(str(r["content_preview"])[:2000])
            else:
                st.caption("No preview available.")


def _login_box() -> None:
    with st.sidebar.expander("Sign in (only if auth is enabled)"):
        u = st.text_input("Username", key="login_u")
        pw = st.text_input("Password", type="password", key="login_p")
        if st.button("Sign in"):
            try:
                r = httpx.post(f"{API_URL}/api/auth/login", json={"username": u, "password": pw}, timeout=15.0)
                if r.status_code == 200:
                    st.session_state["vulnora_token"] = r.json().get("token", "")
                    st.sidebar.success(f"Signed in as {r.json().get('username')}")
                    st.rerun()
                else:
                    st.sidebar.error("Login failed. Is auth enabled on the API?")
            except httpx.HTTPError as exc:
                st.sidebar.error(str(exc))
        if st.session_state.get("vulnora_token"):
            if st.button("Sign out"):
                st.session_state["vulnora_token"] = ""
                st.rerun()

# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------
_login_box()

st.sidebar.markdown("### 🛡️ Vulnora-AI")
st.sidebar.caption("Authorized testing only")
page = st.sidebar.radio(
    "Screen",
    [
        "Dashboard",
        "New project",
        "Project overview",
        "Scope",
        "Crawler",
        "Traffic analyzer",
        "JavaScript",
        "Findings",
        "Reports",
        "Audit trail",
        "AI providers",
        "Approvals",
        "Active tests",
        "Retest & schedules",
        "Evidence",
    ],
)
st.sidebar.divider()
if st.sidebar.button("⏹ Emergency stop (all jobs)"):
    if api_post("/api/system/stop-all"):
        st.sidebar.error("Kill switch active: all jobs stopped.")
if st.sidebar.button("Release kill switch"):
    if api_post("/api/system/release-kill-switch"):
        st.sidebar.success("Kill switch released.")

if page == "Dashboard":
    page_dashboard()
elif page == "New project":
    page_new_project()
elif page == "AI providers":
    page_ai()
else:
    project = project_selector()
    if project:
        {
            "Project overview": page_project_overview,
            "Scope": page_scope,
            "Crawler": page_crawler,
            "Traffic analyzer": page_traffic,
            "JavaScript": page_javascript,
            "Findings": page_findings,
            "Reports": page_reports,
            "Audit trail": page_audit,
            "Approvals": page_approvals,
            "Active tests": page_active_tests,
            "Retest & schedules": page_retest,
            "Evidence": page_evidence,
        }[page](project)
