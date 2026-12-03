"""Read-only entity index derived from the JSONL trail (schema 1.4.0).

Phase 1 of the entity-linked signal layer (#539). Sequence rules today join on
order inside a session window, so they fire on coincidence: a credential read at
09:00 and an unrelated upload at 09:05 look like the same story. This module
answers the question order cannot -- *did the data that was read actually leave
the machine* -- by deriving entities from what the trail already records and
joining on entity identity instead of position.

What it is
----------
A projection, not a second log. Every entry here is built from fields that are
already in the trail: ids, `host_id`, agent and account names, tool and MCP
server ids, hashed destinations, and file digests when the hook captured one.
Nothing is read from disk, no file content is opened, and no new field is
captured. The index is written to a local file under the data directory so a
join is not bounded by the 240-minute sequence window.

What it is not
--------------
Not a graph database, not a query language, and not a place to add capture. The
privacy review for this slice is one sentence long: the index stores hashes and
already-logged fields, under the same redaction rules as the trail it derives
from. If a field is redacted in the trail it is absent here too.

Why local JSON rather than a store
----------------------------------
The same reason the trail is JSONL. An operator can diff two indexes, a support
ticket can attach one, and a reader can check the privacy claim above without
trusting this docstring.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

#: Entity kinds the index knows. Order is stable so a serialized index diffs
#: cleanly between runs; new kinds go on the end, never in the middle.
ENTITY_KINDS: tuple[str, ...] = (
    "session",
    "host",
    "agent",
    "account",
    "file_digest",
    "destination",
    "mcp_server",
    "tool",
)

#: Shortest hex digest accepted as a file digest entity. A truncated or
#: hand-written value shorter than this is not a digest and would join
#: unrelated events, which is the one failure mode worse than a miss.
_MIN_DIGEST_LEN = 32

#: Digest field names read from an event, in the order they are tried. The hook
#: stamps `tool.file_digest` for a hashed artifact; `tool.digests` covers a call
#: that read several files. `tool.arguments.file_digest` is accepted because
#: older trails kept the value inside the redacted argument block.
_DIGEST_FIELDS = ("file_digest", "digests", "file_sha256")

#: Where a destination can come from, most specific first. `tool.destination`
#: is what the hook stamps when it already parsed one; `net.destination` is
#: what the guard reports for an established connection.
_DEST_FIELDS = ("destination", "host_port")


def _tool(event: dict[str, Any]) -> dict[str, Any]:
    tool = event.get("tool")
    return tool if isinstance(tool, dict) else {}


def _arguments(event: dict[str, Any]) -> dict[str, Any]:
    args = _tool(event).get("arguments")
    return args if isinstance(args, dict) else {}


def _string(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _event_id(event: dict[str, Any]) -> str:
    return _string(event.get("event_id"))


def _digest_values(event: dict[str, Any]) -> Iterator[str]:
    """Every usable file digest on one event, lowercased, de-duplicated."""
    seen: set[str] = set()
    containers: list[dict[str, Any]] = [_tool(event), _arguments(event)]
    net = event.get("net")
    if isinstance(net, dict):
        containers.append(net)
    for container in containers:
        for name in _DIGEST_FIELDS:
            raw = container.get(name)
            values: Iterable[Any]
            if isinstance(raw, str):
                values = (raw,)
            elif isinstance(raw, (list, tuple, set)):
                values = raw
            elif isinstance(raw, dict):
                # `{"/path/to/file": "<hex>"}` and `{"sha256": "<hex>"}` both
                # appear in real captures; only the values are digests.
                values = raw.values()
            else:
                continue
            for value in values:
                text = _string(value).lower()
                if len(text) < _MIN_DIGEST_LEN:
                    continue
                if any(char not in "0123456789abcdef" for char in text):
                    # A path, a base64 blob or a truncated value is not a digest.
                    # Joining on it would report two files as one.
                    continue
                if text in seen:
                    continue
                seen.add(text)
                yield text


def digests_of(event: dict[str, Any]) -> frozenset[str]:
    """Public accessor for the rule layer: every file digest on an event."""
    return frozenset(_digest_values(event))


def _destination_value(event: dict[str, Any]) -> str:
    for container in (_tool(event), event.get("net")):
        if not isinstance(container, dict):
            continue
        for name in _DEST_FIELDS:
            text = _string(container.get(name)).lower()
            if text:
                return text
    return ""


def destination_of(event: dict[str, Any]) -> str:
    """Public accessor for the rule layer: the event's hashed destination."""
    return _destination_value(event)


def _entities_of(event: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """Yield `(kind, value)` pairs for one event. Empty values are skipped."""
    pairs: list[tuple[str, str]] = [
        ("session", _string(event.get("session_id"))),
        ("host", _string(event.get("host_id"))),
    ]
    agent = event.get("agent")
    if isinstance(agent, dict):
        pairs.append(("agent", _string(agent.get("name"))))
    account = event.get("account") or event.get("actor")
    if isinstance(account, dict):
        pairs.append(("account", _string(account.get("id"))))
    tool = _tool(event)
    pairs.append(("tool", _string(tool.get("qualified")) or _string(tool.get("name"))))
    pairs.append(("mcp_server", _string(tool.get("server"))))
    dest = _destination_value(event)
    if dest:
        pairs.append(("destination", dest))
    for digest in _digest_values(event):
        pairs.append(("file_digest", digest))
    for kind, value in pairs:
        if value:
            yield kind, value


@dataclass
class EntityIndex:
    """Entity -> event ids, plus the digest pointer the new rule joins on.

    `entries` is deliberately a plain nested dict: `entries["file_digest"][d]`
    is the list of event ids that mention digest `d`, in trail order. That is
    the whole query language this slice needs, and it survives `json.dump`
    without a codec.
    """

    entries: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    #: schema_version of the trail the index was built from. Additive only.
    schema_version: str = ""
    #: Events seen while building, so a reader can tell a truncation from an
    #: empty trail.
    event_count: int = 0

    def add(self, event: dict[str, Any]) -> None:
        # Counted first: an event with no id is still an event the index read,
        # and a reader comparing event_count against a trail length needs the
        # truncation to be visible rather than silent.
        self.event_count += 1
        event_id = _event_id(event)
        if not event_id:
            return
        for kind, value in _entities_of(event):
            bucket = self.entries.setdefault(kind, {}).setdefault(value, [])
            if not bucket or bucket[-1] != event_id:
                bucket.append(event_id)

    def events_for(self, kind: str, value: str) -> list[str]:
        return list(self.entries.get(kind, {}).get(value, ()))

    def values(self, kind: str) -> list[str]:
        return sorted(self.entries.get(kind, {}))

    def counts(self) -> dict[str, int]:
        return {kind: len(self.entries.get(kind, {})) for kind in ENTITY_KINDS}

    def to_payload(self) -> dict[str, Any]:
        """Serializable form. `counts` is first so a diff reads top-down."""
        return {
            "schema_version": self.schema_version,
            "event_count": self.event_count,
            "counts": self.counts(),
            "entries": {
                kind: dict(sorted(bucket.items()))
                for kind, bucket in sorted(self.entries.items())
            },
        }

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(
            json.dumps(self.to_payload(), sort_keys=False, separators=(",", ":")),
            encoding="utf-8",
        )
        tmp.replace(target)
        return target

    @classmethod
    def load(cls, path: str | Path) -> "EntityIndex":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        index = cls(
            schema_version=str(payload.get("schema_version") or ""),
            event_count=int(payload.get("event_count") or 0),
        )
        entries = payload.get("entries")
        if isinstance(entries, dict):
            for kind, bucket in entries.items():
                if not isinstance(bucket, dict):
                    continue
                index.entries[str(kind)] = {
                    str(value): [str(e) for e in ids if isinstance(e, str)]
                    for value, ids in bucket.items()
                    if isinstance(ids, list)
                }
        return index


def derive(events: Iterable[dict[str, Any]]) -> EntityIndex:
    """Build an index from time-ordered events."""
    index = EntityIndex()
    for event in events:
        if not isinstance(event, dict):
            continue
        if not index.schema_version:
            index.schema_version = _string(event.get("schema_version"))
        index.add(event)
    return index


def index_path(data_dir: str | Path) -> Path:
    """Where the index lives: `<data dir>/audit-entity-index.json`."""
    return Path(data_dir) / "audit-entity-index.json"


def default_index_path() -> Path:
    """The index path under the resolved data directory."""
    from agentmetry.core.paths import data_dir as _resolved_data_dir

    return index_path(_resolved_data_dir())
