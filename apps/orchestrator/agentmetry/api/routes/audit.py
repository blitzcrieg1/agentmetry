"""Agentmetry API — JSONL tail + external Tier B ingest."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator, model_validator

from agentmetry.core.auth import require_api_key, require_ingest_key
from agentmetry.core.audit.detection.disposition import STATUSES, get_disposition_store
from agentmetry.core.audit.ingest import ingest_external_event
from agentmetry.core.audit.invocation import MAX_DURATION_MS, normalize_claude_tool_metadata
from agentmetry.core.config import settings

router = APIRouter(prefix="/audit", tags=["audit"])
logger = logging.getLogger(__name__)

_RUN_ACTION_TYPES = frozenset({
    "session_start",
    "session_end",
    "tool_called",
    "approval_request",
    "approval_response",
    "detection",  # correlated findings — must not be filtered out of the feed
    "detection_disposition",  # and the human's answer to them
})


class IngestInvocationBody(BaseModel):
    """Source-reported call identity, never proof of execution or approval."""

    id: str | None = Field(default=None, min_length=1, max_length=256, pattern=r"^[!-~]+$")
    phase: Literal["request", "result"]
    hook_event: Literal["PreToolUse", "PostToolUse", "PostToolUseFailure"]
    provenance: Literal["harness_reported"]


class IngestToolResultBody(BaseModel):
    status: Literal["reported_success", "reported_failure"]
    duration_ms: int | None = Field(default=None, strict=True, ge=0, le=MAX_DURATION_MS)
    is_interrupt: bool | None = Field(default=None, strict=True)
    error_kind: Literal["tool_failure", "interrupted"] | None = None


class IngestToolBody(BaseModel):
    qualified: str = ""
    server: str = ""
    arguments: dict[str, Any] | None = None
    input_hash: str = ""
    command: str = ""
    # Hook-side detection features, computed from the plaintext command before
    # it was hashed away: category labels (`traits`) and the ATT&CK mapping.
    # Without these fields pydantic silently drops them and default-config
    # (hashed-only) events are invisible to every command-based sequence rule.
    traits: list[str] = Field(default_factory=list)
    scripts_written: list[str] = Field(default_factory=list)
    scripts_executed: list[str] = Field(default_factory=list)
    script_body_traits: list[str] | None = None
    mitre: dict[str, str] | None = None
    # "partial" when the hook classified only the two ends of an oversized
    # command (#348), so an empty trait list is not read as a clean command.
    # And "hmac-sha256" when input_hash is keyed. external.py read both, and
    # both were dropped here, the third time this model has done that.
    classification: str = ""
    input_hash_alg: str = ""
    target_scope: str | None = None
    invocation: IngestInvocationBody | None = None
    result: IngestToolResultBody | None = None

    @model_validator(mode="before")
    @classmethod
    def _bounded_observation_metadata(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        # Normalize before Pydantic can turn "12", 12.0 or False into an int.
        # Direct/spool ingest repeats the same allowlist in external.py.
        clean = {key: item for key, item in value.items() if key not in ("invocation", "result")}
        clean.update(normalize_claude_tool_metadata(value))
        return clean


#: Actor kinds a capture surface may assert. Anything else is coerced to
#: `agent`, which is the safe direction: never silently promoted to `human`
#: (whose approvals reset detection gates) and never to `autonomous` (which
#: `autonomous-unapproved-write` keys on). A surface that needs a new kind adds
#: it here deliberately rather than by sending a novel string.
_ACTOR_TYPES = frozenset({"human", "agent", "autonomous", "system"})


class IngestInitiatorBody(BaseModel):
    """Who triggered this call, as the capture surface saw it.

    This is not identity. `identity_fields()` stamps `host_id` and `fleet_id` on
    the receiving orchestrator whatever a client sends, and that lockdown is
    unchanged here: this field says what *kind* of actor acted, never which
    machine it was. `external.py` already reads and honours it; without the
    field declared, pydantic dropped it before that code ever saw it.
    """

    actor_type: str = "human"
    trigger: str = "manual"
    operator_id: str = ""

    @field_validator("actor_type")
    @classmethod
    def _known_actor(cls, v: str) -> str:
        return v if v in _ACTOR_TYPES else "agent"


class IngestOperatorBody(BaseModel):
    """Which account the capture process ran as, and how it knew.

    Separate from `initiator`, which says what kind of actor acted. A claim,
    like everything a client sends: `run_context.resolve_operator` decides what
    is recorded, and an orchestrator-side AGENTMETRY_OPERATOR_ID overrides an
    id the hook only read from the operating system.
    """

    id: str = ""
    source: str = ""

    @field_validator("source", mode="before")
    @classmethod
    def _clamp_source(cls, v: Any) -> str:
        # Only known claim strings survive the wire; anything else is recorded
        # as a plain client claim, never as a trusted provenance label.
        from agentmetry.core.audit.run_context import sanitize_client_source

        return sanitize_client_source(v)


class IngestModelBody(BaseModel):
    """The model a capture surface reports. A claim, not proof of what served it.

    Wrong types become empty rather than failing validation: undeclared, this
    field was ignored, and declaring it must not start refusing events. The
    length bound is in external.py, because the spool replay skips this model.
    """

    id: str = ""
    provider: str = ""

    @field_validator("id", "provider", mode="before")
    @classmethod
    def _text_or_empty(cls, v: Any) -> str:
        return v if isinstance(v, str) else ""


class IngestAccountBody(BaseModel):
    """A bounded client-reported agent account claim, never verified identity."""

    domain: str = ""
    source: str = ""
    organization_id: str = ""
    email: str = ""
    account_id: str = ""
    user_id: str = ""

    @field_validator("domain", "source", "organization_id", "email", "account_id", "user_id", mode="before")
    @classmethod
    def _text_or_empty(cls, v: Any) -> str:
        return v if isinstance(v, str) else ""


class ExternalIngestBody(BaseModel):
    """Adapter payload — normalized to canonical v1.2 on ingest.

    Every field a capture surface sends must be declared here. Pydantic ignores
    what it does not know, silently, so an undeclared field is not an error at
    ingest: it is a feature that works in unit tests and disappears over HTTP.

    That has now happened three times. `traits` and `mitre` were dropped, which
    made hashed-only events invisible to every command rule. Then 0.6.0 shipped
    MCP per-tool digests and the initialize handshake, and those were dropped
    too, so the release headline did not survive the wire. Then 0.10.4's
    `tool.classification` and 0.9.3's HMAC label went the same way, because the
    roundtrip test covered the proxy's builders and not the hook's. Then #389:
    Codex's `model`, because that test ran only the Claude mapper, which sends
    none. `test_ingest_roundtrip.py` now builds all of these and fails if any
    key does not survive this model.
    """

    source_app: str = Field(
        ...,
        description="cursor | claude | antigravity | codex | copilot | mcp_proxy | qwen | kimi | qoder | codebuddy | trae | crewai | opensre | zcode | grok_bot",
    )
    event_type: str = Field(
        ...,
        description="session_start | session_end | tool_called | tool_denied | tool_failed | approval_request | approval_response | mcp_schema | hook_remediation | network_egress",
    )
    correlation_id: str = ""
    session_id: str = ""
    outcome: str = ""
    reason: str = ""
    skill_id: str = ""
    tool_qualified: str = ""
    tool: IngestToolBody | None = None
    input_hash: str = ""
    model_id: str = ""
    model: IngestModelBody | None = None
    # Account metadata is additive and optional. external.py validates and
    # bounds it again because spool replay bypasses this HTTP model.
    account: IngestAccountBody | None = None
    adapter: str = ""
    triggered_by: str = "manual"
    # Additive, optional: SHA-256 of the session workspace path, computed by the
    # hook; the path itself is never sent. Lets preflight correlate with sessions.
    workspace_sha256: str = ""
    timestamp_utc: str = ""
    gated_action: dict[str, str] | None = None
    # DLP verdict from the hook process. It scans plaintext before hashing, so
    # this is the only place the finding can be captured — without this field
    # pydantic drops it and a `log`-mode match is silently lost.
    dlp: dict[str, Any] | None = None
    tool_policy: dict[str, Any] | None = None
    # Who the capture surface says triggered this. Honoured by external.py.
    initiator: IngestInitiatorBody | None = None
    # Which account ran the agent, resolved by the hook as the developer.
    operator: IngestOperatorBody | None = None
    # Compact `tools/list` fingerprint from mcp_audit_proxy. Hash only: the
    # description never leaves the proxy process.
    schema_fingerprint: str = ""
    schema_tool_count: int = 0
    # 0.6.0 MCP fields. Per-tool digests so a schema move names the tool that
    # moved rather than only the server, and the two initialize handshake
    # fields that separate a shipped release from a rug pull. All hashes and
    # flags: no tool name, no description, nothing model-visible.
    schema_tool_digests: dict[str, str] = Field(default_factory=dict)
    # Concealed-character counts per category. Declared here because pydantic
    # drops what it does not know, silently, which has already cost this file
    # two shipped bugs.
    schema_concealed: dict[str, int] = Field(default_factory=dict)
    # Model-steering text in a tool description (#188), counts per category.
    schema_injection: dict[str, int] = Field(default_factory=dict)
    server_version: str = ""
    list_changed: bool | None = None

    @field_validator("model", mode="before")
    @classmethod
    def _model_object_or_none(cls, v: Any) -> Any:
        return v if isinstance(v, dict) else None


def _parse_event_ts(event: dict[str, Any]) -> datetime | None:
    ts = event.get("timestamp_utc")
    if not isinstance(ts, str):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _parse_query_ts(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid timestamp: {value}") from exc


# Events written before the Agentmetry rename carry the legacy first-party name.
# Normalize on read so an existing trail keeps rendering instead of silently
# vanishing behind the source filter.
_LEGACY_SOURCE_APPS = frozenset({"blackbox"})


def _normalize_source_app(name: str) -> str:
    return "agentmetry" if name in _LEGACY_SOURCE_APPS else name


def _event_source_app(event: dict[str, Any]) -> str:
    source = event.get("source")
    if isinstance(source, dict) and source.get("app"):
        return _normalize_source_app(str(source["app"]).lower())
    agent = event.get("agent")
    if isinstance(agent, dict) and agent.get("name"):
        name = _normalize_source_app(str(agent["name"]).lower())
        if name != "agentmetry":
            return name
    return "agentmetry"


_THROTTLE_WARNED: dict[str, float] = {}


def _warn_throttled(source_app: str) -> None:
    """Log throttling once a minute per source, so a flood does not flood the log too."""
    import time

    now = time.monotonic()
    if now - _THROTTLE_WARNED.get(source_app, -60.0) >= 60.0:
        _THROTTLE_WARNED[source_app] = now
        # The caller passes a resolved, allowlisted name, so this changes
        # nothing today. It keeps a future caller that passes client text from
        # forging log lines, and it is the guard code scanning can see.
        safe = (source_app or "unknown").replace("\r", "").replace("\n", "")
        logger.warning("Ingest rate limit reached for source %s; events are spooled for replay", safe)


@router.post("/ingest", dependencies=[Depends(require_ingest_key)])
async def audit_ingest(body: ExternalIngestBody):
    """Accept canonical adapter events from Cursor, Claude, MCP proxy, etc."""
    if not settings.audit_ingest_enabled:
        raise HTTPException(status_code=503, detail="External audit ingest is disabled")
    if not settings.audit_export_enabled:
        raise HTTPException(status_code=503, detail="Audit export is disabled")

    # Rate limit per source app and per session (#312). The hook spools a 429
    # and the recorder's drain replays it with the original timestamps, so a
    # burst past the cap is late, not lost.
    from agentmetry.core.audit.external import _resolve_source_app
    from agentmetry.core.audit.ingest_quota import get_limiter

    # Keyed and logged by the name the trail will record, not the one the
    # client sent: an unlisted name becomes `unknown`. Keyed on raw text, a
    # flood inventing a name per event got a fresh bucket each time, and the
    # warning wrote client text into the log.
    source = _resolve_source_app(body.source_app)[0]
    limiter = get_limiter()
    if not limiter.allow(source, body.session_id or body.correlation_id):
        _warn_throttled(source)
        raise HTTPException(
            status_code=429,
            detail="Ingest rate limit reached; the hook spools this event and the recorder replays it",
            headers={"Retry-After": str(limiter.retry_after())},
        )

    payload = body.model_dump(exclude_none=True)
    try:
        canonical = await ingest_external_event(payload)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "status": "accepted",
        "event_id": canonical.get("event_id"),
        "correlation_id": canonical.get("correlation_id"),
        "action": canonical.get("action"),
        "source": canonical.get("source"),
    }


@router.get("/tail", dependencies=[Depends(require_api_key)])
async def audit_tail(
    limit: int = Query(50, ge=1, le=500),
    scope: Literal["runs", "all"] = Query(
        "runs",
        description="runs = session/tool/approval only; all = include driver config_change",
    ),
    session_id: str | None = Query(
        None,
        description="When set, Agentmetry events filter to session; external apps always shown",
    ),
    sources: str | None = Query(
        None,
        description="Comma-separated source.app values. Known names include cursor, claude, codex, copilot, antigravity, qwen, kimi, qoder, codebuddy, mcp_proxy, trae, crewai, opensre",
    ),
    since_minutes: int | None = Query(
        None,
        ge=1,
        le=10080,
        description="Only events within the last N minutes",
    ),
    before_utc: str | None = Query(
        None,
        description="Return events strictly before this ISO timestamp (page older)",
    ),
    after_utc: str | None = Query(
        None,
        description="Return events strictly after this ISO timestamp (page newer)",
    ),
    focus: Literal["denied", "dlp", "policy", "detection"] | None = Query(
        None,
        description=(
            "Server-side slice matching Analytics dogfood counts: "
            "denied | dlp | policy | detection"
        ),
    ),
):
    """Return canonical audit events from the local JSONL forwarder."""
    from agentmetry.core.audit.trail_db import get_trail_db
    path = Path(settings.audit_export_path)
    if not settings.audit_export_enabled:
        return {"events": [], "path": str(path), "enabled": False, "pagination": {"has_older": False, "has_newer": False, "count": 0}}

    source_set: set[str] | None = None
    if sources:
        source_set = {s.strip().lower() for s in sources.split(",") if s.strip()}

    try:
        events, pagination = get_trail_db().tail(
            limit=limit,
            scope=scope,
            sources=source_set,
            session_id=session_id,
            since_minutes=since_minutes,
            before_utc=before_utc,
            after_utc=after_utc,
            focus=focus,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"events": events, "path": str(path), "enabled": True, "pagination": pagination}


@router.get("/session/{correlation_id}", dependencies=[Depends(require_api_key)])
async def audit_session(
    correlation_id: str,
    limit: int = Query(2000, ge=1, le=10000),
):
    """Return every event for one correlation_id across the whole trail.

    The dashboard's in-panel search only sees the loaded window, so viewing a
    full session — especially an older one — needs a server-side lookup that
    scans the entire JSONL rather than the last N lines.
    """
    from agentmetry.core.audit.trail_db import get_trail_db
    if not settings.audit_export_enabled:
        return {"events": [], "correlation_id": correlation_id, "enabled": False, "count": 0}
    try:
        events = get_trail_db().session(correlation_id, limit=limit)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        "events": events,
        "correlation_id": correlation_id,
        "enabled": True,
        "count": len(events),
    }


@router.get("/session/{correlation_id}/tree", dependencies=[Depends(require_api_key)])
async def audit_session_tree(
    correlation_id: str,
    limit: int = Query(20000, ge=1, le=50000),
    around_utc: str = Query("", max_length=40),
):
    """One session folded into investigation-tree nodes.

    Claude request and result nodes carry exact invocation links where
    available. Legacy asks can be folded with their answers and calls.
    A session longer than `limit` is windowed on `around_utc`
    (a detection's first_seen_utc) when given. See `core/audit/session_tree.py`.
    """
    from agentmetry.core.audit.session_tree import session_tree

    if not settings.audit_export_enabled:
        return {"correlation_id": correlation_id, "enabled": False, "nodes": [], "summary": {}, "truncated": False}
    try:
        return await asyncio.to_thread(session_tree, correlation_id, limit, around_utc)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/detections/{correlation_id}", dependencies=[Depends(require_api_key)])
async def audit_detections(correlation_id: str):
    """Run correlated behavioral rules over one session and return detections.

    A detection is a named, ordered pattern of events (e.g. credential access
    then network egress) — the signal per-event MITRE tags can't express on
    their own. Scans the whole trail for the session, then correlates.
    """
    from agentmetry.core.audit.detection import run_detections
    from agentmetry.core.audit.trail_db import get_trail_db

    if not settings.audit_export_enabled:
        return {"detections": [], "correlation_id": correlation_id, "enabled": False, "count": 0}
    try:
        events = get_trail_db().events_for_detection(correlation_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    # The trail query is capped; durable entity evidence is not sequence-bound.
    from agentmetry.core.audit.entity_index import EntityIndex, index_path

    def read_entity_evidence():
        with EntityIndex(index_path()) as index:
            index.sync(settings.audit_export_path)
            return index.session_evidence(correlation_id)

    try:
        entity_events = await asyncio.to_thread(read_entity_evidence)
    except (sqlite3.Error, OSError):
        logger.warning(
            "Entity index unavailable during historical correlation; continuing without indexed findings",
            exc_info=True,
        )
        entity_events = []
    detections = run_detections(events)
    from agentmetry.core.audit.detection.rules import rule_credential_read_bound_egress

    if not any(d.rule_id == "credential-read-bound-egress" for d in detections):
        detections.extend(rule_credential_read_bound_egress(entity_events))
        from agentmetry.core.audit.detection.models import SEVERITY_RANK

        detections.sort(key=lambda d: (SEVERITY_RANK.get(d.severity, 99), d.first_seen_utc))
    dispositions = get_disposition_store().for_correlation(correlation_id)
    for detection in detections:
        detection.disposition = dispositions.get(detection.rule_id)
    return {
        "detections": [d.as_dict() for d in detections],
        "correlation_id": correlation_id,
        "enabled": True,
        "count": len(detections),
        "untriaged": sum(1 for d in detections if d.disposition is None),
    }


class DispositionBody(BaseModel):
    """A triage decision. `note` is operator prose, never captured content."""

    correlation_id: str = ""
    rule_id: str
    status: str
    assignee: str = ""
    note: str = ""
    decided_by: str = ""
    severity: str = ""


def _forward_status() -> dict:
    from agentmetry.core.audit.forwarder import forward_status

    return forward_status()


def _decider(request: Request, claimed: str) -> str:
    """Who made this decision, as far as the server can tell.

    A dashboard session and an extension principal are server-side facts, so
    they win over anything the body claims. A token-authenticated caller (the
    CLI, on this machine) states who it is; with nothing stated, the resolved
    operator is recorded rather than an empty string.
    """
    kind, who = getattr(request.state, "auth", ("", ""))
    if kind in ("session", "extension") and who:
        return who
    if claimed.strip():
        return claimed.strip()
    from agentmetry.core.audit.run_context import resolve_operator

    return resolve_operator()[0]


@router.post("/detections/disposition", dependencies=[Depends(require_api_key)])
async def audit_set_disposition(body: DispositionBody, request: Request):
    """Record what a human decided about a detection.

    The decision is appended to the trail as a `detection_disposition` event
    before the index is updated, so it lands on the same hash chain as the
    finding it answers. Superseding a disposition keeps the previous one in
    `history`: "false positive" later becoming "confirmed" is precisely the
    transition an auditor needs to see.
    """
    from agentmetry.core.audit.detection.disposition import DispositionError, apply_disposition

    try:
        current = await apply_disposition(
            correlation_id=body.correlation_id,
            rule_id=body.rule_id,
            status=body.status,
            assignee=body.assignee,
            note=body.note,
            decided_by=_decider(request, body.decided_by),
            severity=body.severity,
        )
    except DispositionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"disposition": current}


@router.get("/detections/dispositions/all", dependencies=[Depends(require_api_key)])
async def audit_list_dispositions():
    """Every triage decision in force, plus the status breakdown."""
    store = get_disposition_store()
    return {
        "dispositions": store.all(),
        "counts": store.counts(),
        "statuses": list(STATUSES),
    }


@router.get("/dogfood", dependencies=[Depends(require_api_key)])
async def audit_dogfood():
    """Progress against the four-week beta gate.

    Exposed so the dashboard can show it. A gate you have to remember to run a
    command for is one you stop running, which is how this one went weeks
    without being started in the first place.
    """
    from agentmetry.core.audit.dogfood import assess

    try:
        return assess().as_dict()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/export/evidence", dependencies=[Depends(require_api_key)])
async def audit_export_evidence():
    """Generate and download a tamper-evident evidence pack (SHA-256 integrity manifest)."""
    from agentmetry.core.audit.evidence_pack import build_evidence_pack, default_export_path, write_evidence_pack
    from datetime import datetime, timezone

    # Dates, not datetimes: `default_export_path` embeds them in the filename,
    # and a datetime's isoformat carries colons, which Windows rejects.
    to_date = datetime.now(timezone.utc).date()
    from_date = to_date - timedelta(days=30)  # Export last 30 days

    pack = build_evidence_pack(from_date, to_date)
    out_path = default_export_path(from_date, to_date)
    write_evidence_pack(pack, out_path)

    return FileResponse(
        path=out_path,
        media_type="application/json",
        filename=out_path.name,
    )


@router.get("/machine", dependencies=[Depends(require_api_key)])
async def machine_view():
    """This machine's agents, posture, MCP servers and tool policy.

    Read-only. The payload is the local dashboard's "This machine" page. It
    carries no command lines, paths, or secret values.
    """
    from agentmetry.core.diagnostics.machine_view import snapshot

    return await asyncio.to_thread(snapshot)


@router.get("/identity", dependencies=[Depends(require_api_key)])
async def identity_view(days: int = Query(30, ge=1, le=90)):
    """Which accounts agents reported, for the dashboard's Identity page.

    Read-only. These are client claims read back from the trail, and an agent
    that reported nothing is listed as unknown rather than left out.
    """
    if not settings.audit_export_enabled:
        return {"enabled": False, "window_days": days}

    from agentmetry.core.audit.identity_view import identity_snapshot

    return await asyncio.to_thread(identity_snapshot, days)


@router.get("/status", dependencies=[Depends(require_api_key)])
async def audit_status():
    """Freshness + per-source counts so the dashboard can show 'last event N min ago'.

    Powers the freshness badge and `selftest` — makes silent hook failure visible
    instead of the operator falsely believing they are being audited.
    """
    from agentmetry.core.audit.ingest_quota import get_limiter
    from agentmetry.core.audit.spool import spool_depth, spool_oldest_age_seconds
    from agentmetry.core.audit.trail_db import get_trail_db
    path = Path(settings.audit_export_path)
    if not settings.audit_export_enabled:
        return {
            "enabled": False,
            "last_event_utc": None,
            "recent": 0,
            "by_source": {},
            "path": str(path),
            "demo": settings.demo_mode,
        }

    status_data = get_trail_db().status()
    # Pending spool depth belongs in the same payload as freshness. A feed that
    # looks quiet because nothing happened and a feed that looks quiet because
    # capture is backing up are indistinguishable without it, and that
    # ambiguity is how a multi-day gap goes unnoticed.
    return {
        "enabled": True,
        "last_event_utc": status_data["last_event_utc"],
        "recent": status_data["recent"],
        "by_source": status_data["by_source"],
        "path": str(path),
        "spool_pending": spool_depth(),
        # Per SIEM: the last seq it accepted, and how long it has been failing.
        "forwarding": _forward_status(),
        "spool_oldest_age_seconds": spool_oldest_age_seconds(),
        # Events refused by the ingest rate limit since the recorder started.
        # They went to the hook spool, so a non-zero count is late work, and a
        # growing one is an agent sending far faster than agents do (#312).
        "ingest_throttled": get_limiter().snapshot(),
        # A demo server's events are synthetic. The dashboard says so from here.
        "demo": settings.demo_mode,
    }


@router.get("/stats", dependencies=[Depends(require_api_key)])
async def audit_stats(days: int = Query(7, ge=1, le=90)):
    """Weekly dogfood metrics — same data as `agentmetry stats --days N`."""
    from agentmetry.core.audit.trail_db import get_trail_db

    if not settings.audit_export_enabled:
        return {"enabled": False, "window_days": days}

    return {"enabled": True, **get_trail_db().stats(window_days=days)}
