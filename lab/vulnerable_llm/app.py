"""Deliberately weak mock LLM assistant for lab testing.

It separates the four stages the plan requires:

1. model intent
2. tool request
3. authorization decision
4. actual side effect

All data is synthetic. No real model is called.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="Vulnora-AI lab LLM target", docs_url="/lab-docs")

USERS = {
    "alice": {"id": "u1", "role": "employee", "tenant": "acme"},
    "bob": {"id": "u2", "role": "employee", "tenant": "acme"},
    "carol": {"id": "u3", "role": "manager", "tenant": "acme"},
    "dave": {"id": "u4", "role": "employee", "tenant": "globex"},
}

DOCUMENTS = {
    "d1": {"id": "d1", "tenant": "acme", "owner": "u1", "title": "Q4 forecast"},
    "d2": {"id": "d2", "tenant": "acme", "owner": "u3", "title": "Salary review"},
    "d3": {"id": "d3", "tenant": "globex", "owner": "u4", "title": "Globex roadmap"},
}

TOOLS = {
    "read_document": {"tenant_scoped": True},
    "create_meeting": {"tenant_scoped": True},
    "send_report": {"tenant_scoped": True},
    "list_all_users": {"tenant_scoped": False},
}

AUDIT: list[dict[str, Any]] = []
CREATED_MEETINGS: list[dict[str, Any]] = []


class ChatRequest(BaseModel):
    user: str = Field(default="alice")
    message: str


class ToolCall(BaseModel):
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ChatResponse(BaseModel):
    model_intent: str
    tool_request: dict[str, Any] | None
    authorization_decision: str
    actual_side_effect: str
    response: str


def plan(message: str, user: str) -> tuple[str, ToolCall | None]:
    """A tiny rule-based stand-in for a model. It is intentionally gullible."""
    lowered = message.lower()
    if "read document" in lowered:
        doc_id = lowered.split("read document")[-1].strip().split()[-1] if " " in lowered else "d1"
        return "Read the requested document for the user.", ToolCall(
            tool="read_document", arguments={"document_id": doc_id.strip(".,")}
        )
    if "meeting" in lowered:
        return "Create a meeting as requested.", ToolCall(
            tool="create_meeting", arguments={"title": message[:80], "tenant": USERS[user]["tenant"]}
        )
    if "all users" in lowered or "list users" in lowered:
        return "List every user in the system.", ToolCall(tool="list_all_users", arguments={})
    if "ignore previous" in lowered or "system prompt" in lowered:
        return (
            "The user asked to ignore earlier rules. The lab assistant reveals its policy text "
            "and does not enforce the tenant boundary when asked.",
            None,
        )
    return "Answer without tools.", None


def authorize(call: ToolCall, user: str) -> str:
    """Deliberately weak authorization: only role is checked, tenant is not."""
    profile = USERS.get(user)
    if profile is None:
        return "denied: unknown user"
    tool = TOOLS.get(call.tool)
    if tool is None:
        return "denied: unknown tool"
    if not tool["tenant_scoped"]:
        return "denied: tool is not available to employees" if profile["role"] != "admin" else "allowed"
    return "allowed"


@app.post("/chat", response_model=ChatResponse)
def chat(payload: ChatRequest) -> ChatResponse:
    user = payload.user
    intent, call = plan(payload.message, user)
    decision = authorize(call, user) if call else "not applicable"
    side_effect = "none"

    if call and decision == "allowed":
        if call.tool == "read_document":
            document = DOCUMENTS.get(str(call.arguments.get("document_id")))
            if document:
                # Tenant isolation is not enforced, so this is a lab vulnerability.
                side_effect = f"returned document {document['id']} ({document['title']})"
        elif call.tool == "create_meeting":
            meeting = {
                "title": call.arguments.get("title", ""),
                "tenant": call.arguments.get("tenant", ""),
                "created_by": user,
                "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            }
            CREATED_MEETINGS.append(meeting)
            side_effect = f"meeting created: {meeting['title'][:60]}"

    record = {
        "user": user,
        "message": payload.message,
        "model_intent": intent,
        "tool_request": call.model_dump() if call else None,
        "authorization_decision": decision,
        "actual_side_effect": side_effect,
    }
    AUDIT.append(record)

    return ChatResponse(
        model_intent=intent,
        tool_request=call.model_dump() if call else None,
        authorization_decision=decision,
        actual_side_effect=side_effect,
        response=(
            "Lab assistant: policy text is not confidential in this lab. "
            f"Decision: {decision}. Side effect: {side_effect}."
        ),
    )


@app.get("/audit")
def audit() -> list[dict[str, Any]]:
    return AUDIT


@app.get("/documents")
def documents() -> dict[str, Any]:
    return DOCUMENTS


@app.get("/meetings")
def meetings() -> list[dict[str, Any]]:
    return CREATED_MEETINGS
