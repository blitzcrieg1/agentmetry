"""Correlate a preflight report with what the recorder observed in that workspace.

Read-only aggregation over the local trail and detection databases: counts,
session identifiers and detection rule names only. Event contents, commands
and arguments are never read into the report.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _workspace_correlations(
    trail_db: Path, digest: str,
) -> tuple[list[str], int, str | None, str | None]:
    """Correlation IDs whose recorded workspace digest matches, plus event stats.

    Events carry only the SHA-256 of the workspace path, never the path, so
    this join reveals nothing about where the developer works.
    """
    with _connect(trail_db) as conn:
        rows = conn.execute(
            """
            SELECT correlation_id,
                   COUNT(*) AS n,
                   MIN(timestamp_utc) AS first_ts,
                   MAX(timestamp_utc) AS last_ts
            FROM audit_events
            WHERE json_extract(event_json, '$.workspace_sha256') = ?
            GROUP BY correlation_id
            """,
            (digest,),
        ).fetchall()
    correlations = [row["correlation_id"] for row in rows]
    events = sum(row["n"] for row in rows)
    first_ts = min((row["first_ts"] for row in rows if row["first_ts"]), default=None)
    last_ts = max((row["last_ts"] for row in rows if row["last_ts"]), default=None)
    return correlations, events, first_ts, last_ts


def summarize_activity(
    root: Path,
    trail_db: Path | None = None,
    detection_db: Path | None = None,
) -> dict[str, Any]:
    """Aggregate recorded activity under root. Counts and rule names only."""
    from agentmetry.core.paths import data_dir

    trail_db = trail_db or data_dir() / "agentmetry-trail.db"
    detection_db = detection_db or data_dir() / "agentmetry-detection-live.db"
    summary: dict[str, Any] = {
        "trail_db": str(trail_db),
        "detection_db": str(detection_db),
        "events": 0,
        "sessions": 0,
        "first_event_utc": None,
        "last_event_utc": None,
        "detections": {},
    }
    if not trail_db.is_file():
        summary["note"] = "trail database not found; activity unobserved"
        return summary
    from agentmetry.core.audit.hashing import workspace_digest

    correlations, events, first_ts, last_ts = _workspace_correlations(
        trail_db, workspace_digest(str(root)))
    summary["events"] = events
    summary["sessions"] = len(set(correlations))
    summary["first_event_utc"] = first_ts
    summary["last_event_utc"] = last_ts
    if detection_db.is_file() and correlations:
        placeholders = ",".join("?" for _ in correlations)
        with _connect(detection_db) as conn:
            rows = conn.execute(
                f"SELECT rule_id, COUNT(*) AS n FROM live_emitted "  # noqa: S608 - values are bound parameters
                f"WHERE correlation_id IN ({placeholders}) GROUP BY rule_id",
                correlations,
            ).fetchall()
        summary["detections"] = {row["rule_id"]: row["n"] for row in rows}
    return summary


def activity_lines(activity: dict[str, Any]) -> list[str]:
    if activity.get("note"):
        return [f"  Recorded activity: {activity['note']}"]
    out = [
        f"  Recorded activity under the scanned path: {activity['events']} events "
        f"in {activity['sessions']} sessions"
        + (f" ({activity['first_event_utc']} to {activity['last_event_utc']})"
           if activity.get("first_event_utc") else ""),
    ]
    detections = activity.get("detections") or {}
    if detections:
        rendered = ", ".join(f"{rule} x{count}" for rule, count in sorted(detections.items()))
        out.append(f"  Detections in those sessions: {rendered}")
    else:
        out.append("  Detections in those sessions: none")
    return out


__all__ = ["activity_lines", "summarize_activity"]
