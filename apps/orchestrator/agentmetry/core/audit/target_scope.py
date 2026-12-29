"""Target scope classification for MCP and external tool calls (#436)."""

from __future__ import annotations

from typing import Any

VALID_TARGET_SCOPES = frozenset({"local", "remote", "unknown"})


def get_target_scope(event_or_tool: dict[str, Any]) -> str:
    """Return the normalized target scope ('local', 'remote', or 'unknown').

    Legacy events and unconfigured tools read as 'unknown'.
    """
    tool = event_or_tool.get("tool")
    if isinstance(tool, dict):
        scope = tool.get("target_scope")
    else:
        scope = event_or_tool.get("target_scope")
    if isinstance(scope, str):
        norm = scope.strip().lower()
        if norm in VALID_TARGET_SCOPES:
            return norm
    return "unknown"


def acts_on_recording_host(event: dict[str, Any]) -> bool:
    """Return True unless the event explicitly acts on a remote target."""
    return get_target_scope(event) != "remote"
