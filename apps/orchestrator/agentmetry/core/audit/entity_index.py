"""Derived entity edges and durable digest observations. Never reads file contents.

The JSONL trail is authoritative. The index consumes complete appended lines,
checkpointing its byte offset in the same transaction as the derived rows.
Only identifiers and digest correlation facts are copied, never arguments,
commands, paths, account emails, or file contents.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

_DIGEST = re.compile(r"[0-9a-fA-F]{64}\Z")


def file_digests(event: dict[str, Any], *, read: bool = False) -> set[str]:
    """Strict SHA-256 identity, explicitly separate from tool.input_hash."""
    tool = event.get("tool")
    tool = tool if isinstance(tool, dict) else {}
    values = [tool.get("file_digest")]
    many = tool.get("digests")
    if isinstance(many, list):
        values.extend(many)
    if not read:
        net = event.get("net")
        if isinstance(net, dict):
            values.append(net.get("file_digest"))
    return {
        value.lower() for value in values if isinstance(value, str) and _DIGEST.fullmatch(value)
    }


def signal_roles(event: dict[str, Any]) -> tuple[bool, bool]:
    # Local import keeps the pure rule's digest accessor free of import cycles.
    from .detection.rules import (
        _has_trait,
        _is_credential_access,
        _is_guard_egress,
        _is_reported_success,
        _tactic_id,
    )

    success = _is_reported_success(event)
    return (
        success and _is_credential_access(event),
        _is_guard_egress(event)
        or (success and (_has_trait(event, "net_egress") or _tactic_id(event) == "TA0011")),
    )


def entity_values(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Allowlisted identifiers only. MCP identifiers are always hashed."""
    from .redaction import scrub_secrets

    values: list[tuple[str, str]] = []

    def add(kind: str, value: Any) -> None:
        if isinstance(value, str) and value:
            values.append((kind, scrub_secrets(value)))

    add("session", event.get("correlation_id") or event.get("session_id"))
    add("host", event.get("host_id"))
    for block, field, kind in (
        ("agent", "name", "agent"),
        ("account", "account_id", "account"),
        ("tool", "qualified", "tool"),
    ):
        obj = event.get(block)
        if isinstance(obj, dict):
            value = obj.get(field)
            if kind == "account":
                value = value or obj.get("user_id") or obj.get("domain")
            if kind == "tool":
                value = value or obj.get("name")
            add(kind, value)
    schema, tool = event.get("mcp_schema"), event.get("tool")
    server = schema.get("server_id") if isinstance(schema, dict) else None
    if not server and isinstance(tool, dict):
        server = tool.get("server")
    if isinstance(server, str) and server:
        hashed = (
            server
            if re.fullmatch(r"[0-9a-f]{16}|[0-9a-f]{64}", server)
            else hashlib.sha256(server.encode()).hexdigest()
        )
        add("mcp_server", hashed)
    net = event.get("net")
    if (
        not isinstance(net, dict)
        and isinstance(tool, dict)
        and tool.get("qualified") == "guard.egress"
    ):
        net = tool.get("arguments")
    if isinstance(net, dict):
        host, port = net.get("host"), net.get("port")
        if isinstance(host, str) and host and isinstance(port, int) and not isinstance(port, bool):
            if 0 < port <= 65535:
                add("destination", f"{host}:{port}")
    values.extend(("file_digest", digest) for digest in sorted(file_digests(event)))
    return values


class EntityIndex:
    """Rebuildable SQLite index; no sequence TTL and no session LRU eviction."""

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, timeout=10)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS entities (
                kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(kind, value));
            CREATE TABLE IF NOT EXISTS edges (
                event_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
                PRIMARY KEY(event_id, kind, value));
            CREATE INDEX IF NOT EXISTS edge_entity ON edges(kind, value);
            CREATE TABLE IF NOT EXISTS signals (
                event_id TEXT NOT NULL, host TEXT NOT NULL, session TEXT NOT NULL,
                digest TEXT NOT NULL, role TEXT NOT NULL, timestamp TEXT NOT NULL,
                tool TEXT NOT NULL, PRIMARY KEY(event_id, digest, role));
            CREATE INDEX IF NOT EXISTS signal_join ON signals(host, session, role, digest);
            CREATE INDEX IF NOT EXISTS signal_session ON signals(session, host);
            CREATE TABLE IF NOT EXISTS matches (
                host TEXT NOT NULL, session TEXT NOT NULL, read_event TEXT NOT NULL,
                egress_event TEXT NOT NULL, digest TEXT NOT NULL,
                PRIMARY KEY(host, session));
            CREATE INDEX IF NOT EXISTS match_session ON matches(session, host);
            CREATE TABLE IF NOT EXISTS checkpoint (
                path TEXT PRIMARY KEY, identity TEXT NOT NULL, offset INTEGER NOT NULL);
        """)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.conn.close()

    def _add(self, event: dict[str, Any]) -> None:
        eid = event.get("event_id")
        if not isinstance(eid, str) or not eid:
            return
        for kind, value in entity_values(event):
            self.conn.execute("INSERT OR IGNORE INTO entities VALUES (?, ?)", (kind, value))
            self.conn.execute("INSERT OR IGNORE INTO edges VALUES (?, ?, ?)", (eid, kind, value))
        corr = event.get("correlation_id")
        if not isinstance(corr, str) or not corr:
            return
        read, egress = signal_roles(event)
        tool = event.get("tool")
        from .redaction import scrub_secrets

        qualified = tool.get("qualified", "") if isinstance(tool, dict) else ""
        qualified = scrub_secrets(str(qualified))
        for role, matches in (("read", read), ("egress", egress)):
            if not matches:
                continue
            for digest in file_digests(event, read=role == "read"):
                inserted = self.conn.execute(
                    "INSERT OR IGNORE INTO signals VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        eid,
                        str(event.get("host_id") or ""),
                        corr,
                        digest,
                        role,
                        str(event.get("timestamp_utc") or ""),
                        str(qualified),
                    ),
                )
                if not inserted.rowcount:
                    continue
                host = str(event.get("host_id") or "")
                other_role = "egress" if role == "read" else "read"
                other = self.conn.execute(
                    "SELECT event_id FROM signals "
                    "WHERE host = ? AND session = ? AND role = ? AND digest = ? LIMIT 1",
                    (host, corr, other_role, digest),
                ).fetchone()
                if other:
                    read_id, egress_id = (eid, other[0]) if role == "read" else (other[0], eid)
                    self.conn.execute(
                        "INSERT OR IGNORE INTO matches VALUES (?, ?, ?, ?, ?)",
                        (host, corr, read_id, egress_id, digest),
                    )

    def sync(self, trail: Path) -> None:
        """Consume archived segments and the active trail incrementally."""
        from .trail_rotation import segments

        for segment in segments(trail):
            self._sync_segment(segment)

    def _sync_segment(self, trail: Path) -> None:
        """Index complete lines, accepting both legacy and chained JSONL.

        Rotation or truncation starts reading the replacement from zero. Rows
        already derived are retained, so rotation does not erase observations.
        """
        try:
            stream = trail.open("rb")
        except FileNotFoundError:
            return
        with stream, self.conn:
            import os

            stat = os.fstat(stream.fileno())
            identity = f"{stat.st_dev}:{stat.st_ino}"
            key = hashlib.sha256(str(trail.resolve()).encode()).hexdigest()
            row = self.conn.execute(
                "SELECT identity, offset FROM checkpoint WHERE path = ?", (key,)
            ).fetchone()
            offset = row[1] if row and row[0] == identity and row[1] <= stat.st_size else 0
            if row and row[0] == identity and row[1] == stat.st_size:
                return  # No source delta: no parsing, row writes or checkpoint commit.
            stream.seek(offset)
            while line := stream.readline():
                if not line.endswith(b"\n"):
                    break  # Retry a partially written line on the next sync.
                offset = stream.tell()
                try:
                    record = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(record, dict):
                    continue
                event = record.get("event", record)
                if isinstance(event, dict):
                    self._add(event)
            self.conn.execute(
                "INSERT OR REPLACE INTO checkpoint VALUES (?, ?, ?)", (key, identity, offset)
            )

    def observe(self, event: dict[str, Any]) -> None:
        """Add an already recorded event, idempotently, including non-file sinks."""
        with self.conn:
            self._add(event)

    def events_for_entity(self, kind: str, value: str) -> list[str]:
        """Read event references without copying source content into this store."""
        from .redaction import scrub_secrets

        rows = self.conn.execute(
            "SELECT event_id FROM edges WHERE kind = ? AND value = ? ORDER BY event_id",
            (kind, scrub_secrets(value)),
        )
        return [row[0] for row in rows]

    def session_evidence(self, session: str) -> list[dict[str, Any]]:
        """Compact evidence for historical queries beyond the trail DB row cap."""
        hosts = self.conn.execute("SELECT host FROM matches WHERE session = ?", (session,))
        return [event for (host,) in hosts for event in self.matching_events(host, session)]

    def matching_events(self, host: str, session: str) -> list[dict[str, Any]]:
        """Indexed identity join. Return one evidence pair, never a whole session."""
        row = self.conn.execute(
            """
            SELECT r.event_id, r.timestamp, r.tool, n.event_id, n.timestamp, n.tool, r.digest
            FROM matches m
            JOIN signals r ON r.event_id = m.read_event AND r.digest = m.digest AND r.role = 'read'
            JOIN signals n ON n.event_id = m.egress_event AND n.digest = m.digest AND n.role = 'egress'
            WHERE m.host = ? AND m.session = ?
        """,
            (host, session),
        ).fetchone()
        if row is None:
            return []
        events = []
        for i, role in ((0, "read"), (3, "egress")):
            events.append(
                {
                    "event_id": row[i],
                    "timestamp_utc": row[i + 1],
                    "host_id": host,
                    "correlation_id": session,
                    "action": {"type": "tool_called", "outcome": "success"},
                    "tool": {
                        "qualified": row[i + 2],
                        "file_digest": row[6],
                        "traits": ["credential_access" if role == "read" else "net_egress"],
                    },
                }
            )
        return events


def index_path() -> Path:
    from agentmetry.core.config import settings

    return settings.audit_db_path.parent / "audit-entity-index.db"
