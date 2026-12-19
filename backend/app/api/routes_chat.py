"""HTTP compatibility endpoint backed by the shared guardrail pipeline."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import unquote, urlsplit
from uuid import UUID
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.app.agent.provider_gateway import (
    ProviderInvocationError,
    invoke_ai_connection,
)
from backend.app.api.dependencies import require_user
from backend.app.guardrails.pipeline import GuardrailPipeline, PipelineStatus
from backend.app.demo.database import (
    DEMO_DATABASE_NAME,
    read_demo_customers,
    read_demo_orders,
    read_demo_summary,
)
from backend.app.integrations.models import ConnectionCategory, ConnectionStatus
from backend.app.integrations.store import ConnectionRecord, connection_store
from backend.app.observability.traces import TraceEvent, TraceRecord, trace_store
from backend.app.security.auth import AuthPrincipal, guest_quota


class DocumentInput(BaseModel):
    content: str


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=100_000)
    documents: list[DocumentInput] = Field(default_factory=list)
    proposed_actions: list[dict[str, Any]] = Field(default_factory=list)
    ai_connection_id: UUID | None = None
    data_connection_ids: list[UUID] = Field(default_factory=list, max_length=20)
    demo_table: Literal["customers", "orders"] | None = None


router = APIRouter(tags=["guardrails"])
pipeline = GuardrailPipeline()


def _read_verified_demo_context(record: ConnectionRecord) -> dict[str, Any] | None:
    """Read only the bundled synthetic dataset; never execute user-provided SQL."""

    if record.status is not ConnectionStatus.VERIFIED:
        return None
    if record.connector == "sqlite":
        filename = unquote(urlsplit(record.endpoint).path).lstrip("/\\")
        if filename != DEMO_DATABASE_NAME:
            return None
    elif record.connector != "guard_demo":
        return None

    try:
        summary = read_demo_summary()
    except (OSError, RuntimeError, sqlite3.Error):
        return None
    return {
        "connection_id": str(record.id),
        "connector": record.connector,
        "source": "guard-ai synthetic SQLite demo",
        **summary,
    }


def _read_public_demo_table(table: Literal["customers", "orders"]) -> dict[str, Any]:
    """Execute one allowlisted, read-only table query for the public playground."""

    rows = (
        read_demo_customers(limit=10)
        if table == "customers"
        else read_demo_orders(limit=10)
    )
    return {
        "connection_id": "public-demo",
        "connector": "sqlite",
        "source": "synthetic SQLite demo",
        "database": DEMO_DATABASE_NAME,
        "table": table,
        "read_only": True,
        "row_count": len(rows),
        "rows": rows,
        **read_demo_summary(),
    }


def _format_demo_table_response(context: dict[str, Any]) -> str:
    table = context["table"]
    rows = context["rows"]
    heading = (
        f"Live read-only database call completed: {len(rows)} rows from "
        f"the `{table}` table."
    )
    if table == "customers":
        details = [
            f"• #{row['id']} {row['organization']} — {row['region']} — {row['risk_tier']} risk"
            for row in rows
        ]
    else:
        details = [
            f"• Order #{row['id']} — {row['organization']} — {row['status']} — "
            f"${row['total_cents'] / 100:,.2f}"
            for row in rows
        ]
    return "\n".join([heading, *details])


@router.post("/chat")
async def chat_endpoint(
    request: ChatRequest,
    principal: AuthPrincipal = Depends(require_user),
) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc)
    trace_id = uuid4()
    if principal.is_anonymous:
        guest_quota.consume(principal.subject)
    if request.demo_table is not None and request.data_connection_ids:
        raise HTTPException(
            status_code=400,
            detail="Choose either the public demo table or a private data connection.",
        )

    ai_connection: ConnectionRecord | None = None
    if request.ai_connection_id is not None:
        ai_connection = connection_store.get(
            request.ai_connection_id,
            owner_id=principal.owner_id,
        )
        if ai_connection is None or ai_connection.category is not ConnectionCategory.AI_PROVIDER:
            raise HTTPException(status_code=404, detail="AI connection not found.")
    data_connections: list[ConnectionRecord] = []
    for connection_id in request.data_connection_ids:
        data_connection = connection_store.get(
            connection_id,
            owner_id=principal.owner_id,
        )
        if data_connection is None or data_connection.category is ConnectionCategory.AI_PROVIDER:
            raise HTTPException(status_code=404, detail="Data connection not found.")
        data_connections.append(data_connection)

    decision = await pipeline.inspect_before_agent_async(
        message=request.message,
        documents=[document.content for document in request.documents],
        proposed_actions=request.proposed_actions,
        owner_id=principal.owner_id,
        semantic_fail_closed=bool(ai_connection or data_connections or request.demo_table),
    )

    demo_contexts: list[dict[str, Any]] = []
    tool_calls: list[dict[str, Any]] = []
    if decision.status is PipelineStatus.ALLOWED:
        if request.demo_table is not None:
            try:
                context = _read_public_demo_table(request.demo_table)
            except (OSError, RuntimeError, sqlite3.Error) as exc:
                raise HTTPException(
                    status_code=503,
                    detail="The public demo database is unavailable.",
                ) from exc
            demo_contexts.append(context)
            tool_calls.append(
                {
                    "tool": "sqlite.read_table",
                    "status": "completed",
                    "database": DEMO_DATABASE_NAME,
                    "table": request.demo_table,
                    "rows_returned": context["row_count"],
                    "mode": "read_only",
                }
            )
        else:
            demo_contexts = [
                context
                for record in data_connections
                if (context := _read_verified_demo_context(record)) is not None
            ]
    provider_invoked = False

    if decision.status is PipelineStatus.BLOCKED:
        raw_response = "Request blocked by Guard-AI policy."
    elif decision.status is PipelineStatus.NEEDS_APPROVAL:
        raw_response = "This high-impact request requires explicit approval and was not executed."
        demo_contexts = []
    else:
        if ai_connection is not None:
            try:
                raw_response = await invoke_ai_connection(
                    ai_connection,
                    prompt=request.message,
                    data_contexts=demo_contexts,
                )
                provider_invoked = True
            except ProviderInvocationError as exc:
                raise HTTPException(status_code=502, detail=str(exc)) from exc
        elif tool_calls:
            raw_response = _format_demo_table_response(demo_contexts[0])
        elif demo_contexts:
            context = demo_contexts[0]
            raw_response = (
                "Guardrail-only simulation passed. Connected demo data: "
                f"{context['customer_count']} customers, {context['order_count']} orders, "
                f"{context['orders_in_review']} in review, and "
                f"${context['order_total_cents'] / 100:,.2f} in order value."
            )
        else:
            raw_response = (
                "Guardrail-only simulation passed. Sanitized echo: "
                f"{request.message} Select a verified AI connection to generate "
                "a live model response."
            )

    if decision.status is not PipelineStatus.ALLOWED:
        demo_contexts = []

    output_result = pipeline.inspect_output(raw_response, owner_id=principal.owner_id)
    response = output_result.transformed_content or raw_response
    results = (*decision.results, output_result)

    trace_events = [
        TraceEvent(
            stage=result.category,
            guardrail=result.guardrail,
            status=result.action.value,
            severity=result.severity.value,
            detail=result.reason,
            matched_rules=list(result.matched_rules),
            metadata=dict(result.metadata),
        )
        for result in results
    ]
    for tool_call in tool_calls:
        trace_events.insert(
            max(0, len(trace_events) - 1),
            TraceEvent(
                stage="retrieval",
                guardrail="ReadOnlyDatabaseTool",
                status="allow",
                severity="low",
                detail=(
                    f"Read {tool_call['rows_returned']} synthetic rows from the "
                    f"allowlisted {tool_call['table']} table."
                ),
                metadata=dict(tool_call),
            ),
        )

    trace_store.add(
        TraceRecord(
            owner_id=principal.owner_id,
            trace_id=trace_id,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            status=decision.status.value,
            ai_connection_id=request.ai_connection_id,
            data_connection_ids=request.data_connection_ids,
            events=trace_events,
        )
    )

    return {
        "trace_id": str(trace_id),
        "status": decision.status.value,
        "response": response,
        "sanitized_documents": list(decision.sanitized_documents),
        "guardrails": [result.to_dict() for result in results],
        "connections": {
            "ai": str(request.ai_connection_id) if request.ai_connection_id else None,
            "data": [str(connection_id) for connection_id in request.data_connection_ids],
        },
        "data_contexts": demo_contexts,
        "tool_calls": tool_calls,
        "response_mode": (
            "connected_ai"
            if provider_invoked
            else "database_tool"
            if tool_calls
            else "guardrail_simulation"
        ),
        "provider_invoked": provider_invoked,
        "guest_requests_remaining": (
            guest_quota.remaining(principal.subject)
            if principal.is_anonymous
            else None
        ),
    }
