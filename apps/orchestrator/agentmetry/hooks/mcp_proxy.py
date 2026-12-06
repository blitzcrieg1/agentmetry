"""Stdio MCP proxy: logs tools/call and fingerprints tools/list, forwards to child.

Usage:
  agentmetry mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem /repo
  agentmetry mcp-proxy --server fs -- python my_server.py

Configure Cursor/Claude MCP to run this wrapper instead of the raw server command.
Set AGENTMETRY_SOURCE_APP=mcp_proxy (default).

Shipped in the package (pilot hardening item 21). It lived in the repository's
`tools/` and imported the hook client from `scripts/`, so it only worked from
a git checkout: a `pip install agentmetry` or an MSI host had no MCP capture
at all. `tools/mcp_audit_proxy.py` remains as an alias for configs that name
that path.

Correlation: all calls in one proxy process share a per-process session id
(override with AGENTMETRY_CORRELATION_ID) — NOT the JSON-RPC request id, which
collides across sessions. The JSON-RPC id is used only to match a response to
its request so a server error becomes a tool_failed event, so a paginated
tools/list can be assembled before it is hashed, and so an initialize response
can be paired with the next completed tools/list.

Redaction: tool arguments are hashed in-process (input_hash); plaintext args
never cross the wire to the orchestrator. Tool descriptions are hashed the
same way: the schema fingerprint is a digest, not the text the model saw.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any

from agentmetry.core.audit.target_scope import (
    VALID_TARGET_SCOPES as VALID_TARGET_SCOPES,
    acts_on_recording_host as acts_on_recording_host,
    get_target_scope as get_target_scope,
)
from agentmetry.hooks.ingest import hash_arguments, post_ingest
from agentmetry.core.diagnostics.mcp_schema import (
    ToolsListBuffer,
    fingerprint_each_tool,
    scan_concealed_text,
    fingerprint_tools,
    parse_initialize_result,
)
from agentmetry.core.scanner.injection import scan_tools_injection

#: Terminal control characters stripped from MCP-server text before it is
#: recorded in the trail or printed: a malicious server must not be able to
#: rewrite an operator's terminal or forge log lines via the trail (#sunfire
#: CWE-117). Line breaks and tabs become one space. Mirrors
#: core/diagnostics/mcp_inventory._CONTROL_CHARS and _LINE_BREAKS.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_LINE_BREAKS = re.compile(r"[\t\n\r\u2028\u2029]+")
_MAX_REASON = 4096


def _clean_server_text(value: Any) -> str:
    return _CONTROL_CHARS.sub("", _LINE_BREAKS.sub(" ", str(value)))[:_MAX_REASON]

# Per-process session id — ties every tool call in this MCP connection together.
_SESSION_ID = uuid.uuid4().hex


def _correlation_id() -> str:
    return os.environ.get("AGENTMETRY_CORRELATION_ID", "").strip() or _SESSION_ID


def _source_app() -> str:
    return os.environ.get("AGENTMETRY_SOURCE_APP", "mcp_proxy")


def _warn_scope(message: str) -> None:
    print(f"agentmetry mcp-proxy: warning: {message}", file=sys.stderr)


def _normalize_scope_value(tool_key: str, raw_scope: Any, source: str) -> str:
    v_str = str(raw_scope).strip().lower()
    if v_str in VALID_TARGET_SCOPES:
        return v_str
    _warn_scope(
        f"unknown target_scope {v_str!r} for tool {tool_key!r} (from {source}); "
        "defaulting to 'unknown'"
    )
    return "unknown"


def _parse_kv_scope_item(item: str, source: str) -> tuple[str, str] | None:
    if "=" in item:
        k, v = item.split("=", 1)
    elif ":" in item:
        k, v = item.split(":", 1)
    else:
        _warn_scope(
            f"ignoring malformed tool scope entry {item!r} (from {source}); "
            "expected TOOL=SCOPE"
        )
        return None
    tool_key = k.strip()
    if not tool_key:
        _warn_scope(f"ignoring empty tool name in {item!r} (from {source})")
        return None
    return tool_key, _normalize_scope_value(tool_key, v, source)


def parse_tool_scopes(
    arg_scopes: list[str] | None = None, env_val: str | None = None
) -> dict[str, str]:
    """Parse operator configuration mapping tool names to target scopes.

    Scopes can be passed as CLI arguments:
      --scope read_note=local --scope emp3r0r_cat=remote
    or via environment variable AGENTMETRY_MCP_TOOL_SCOPES:
      AGENTMETRY_MCP_TOOL_SCOPES='{"read_note": "local", "emp3r0r_cat": "remote"}'
      or comma/semicolon-separated 'read_note=local,emp3r0r_cat=remote'

    Valid scopes: 'local', 'remote', 'unknown'.
    Any invalid or unconfigured scope normalizes to 'unknown' with a stderr warning.
    """
    mapping: dict[str, str] = {}

    raw_env = env_val if env_val is not None else os.environ.get("AGENTMETRY_MCP_TOOL_SCOPES", "")
    if raw_env and raw_env.strip():
        raw_env = raw_env.strip()
        if raw_env.startswith("{") and raw_env.endswith("}"):
            try:
                data = json.loads(raw_env)
            except json.JSONDecodeError as exc:
                data = None
                _warn_scope(
                    f"invalid JSON in AGENTMETRY_MCP_TOOL_SCOPES ({exc}); "
                    "using 'unknown' target_scope"
                )
            if isinstance(data, dict):
                for k, v in data.items():
                    tool_key = str(k).strip()
                    mapping[tool_key] = _normalize_scope_value(
                        tool_key, v, "AGENTMETRY_MCP_TOOL_SCOPES"
                    )
            elif data is not None:
                _warn_scope(
                    "AGENTMETRY_MCP_TOOL_SCOPES must be a JSON object or TOOL=SCOPE list"
                )
        else:
            items = [item.strip() for item in raw_env.replace(";", ",").split(",") if item.strip()]
            for item in items:
                parsed = _parse_kv_scope_item(item, "AGENTMETRY_MCP_TOOL_SCOPES")
                if parsed is not None:
                    mapping[parsed[0]] = parsed[1]

    if arg_scopes:
        for item in arg_scopes:
            parsed = _parse_kv_scope_item(item.strip(), "--scope/--tool-scope")
            if parsed is not None:
                mapping[parsed[0]] = parsed[1]

    return mapping


def _qualified(server_name: str, tool_name: str) -> str:
    if tool_name and "." not in tool_name:
        return f"{server_name}.{tool_name}"
    return tool_name


def build_schema_payload(
    server_name: str,
    tools: list[Any],
    correlation_id: str,
    *,
    server_version: str = "",
    list_changed: bool | None = None,
) -> dict[str, Any]:
    """Hash-only ingest of a completed `tools/list`. Descriptions stay here."""
    payload: dict[str, Any] = {
        "source_app": _source_app(),
        "adapter": "mcp_audit_proxy",
        "event_type": "mcp_schema",
        "correlation_id": correlation_id,
        "schema_fingerprint": fingerprint_tools(tools),
        "schema_tool_count": len(tools),
        # Per-tool digests so a move can name the tool rather than only the
        # server. Hashes of hashed names: still no description on the wire.
        "schema_tool_digests": fingerprint_each_tool(tools),
        "tool": {"server": server_name},
    }
    # Counts per category, never the text. Omitted entirely when clean, so the
    # quiet case adds no field to the quietest event class in the trail.
    concealed = scan_concealed_text(tools)
    if concealed:
        payload["schema_concealed"] = concealed
    # Model-steering text written in plain sight (#188), the case concealment
    # is optional for. Counts per category, never the text, never which tool.
    injection = scan_tools_injection(tools)
    if injection:
        payload["schema_injection"] = injection
    if server_version:
        payload["server_version"] = server_version
    if list_changed is not None:
        payload["list_changed"] = list_changed
    return payload


def build_schema_unavailable_payload(
    server_name: str, correlation_id: str, reason: str
) -> dict[str, Any]:
    """A `tools/list` that did not complete. Not a schema, and not an absence of one.

    One registry answers 410 to roughly half the requests for the same URL, at
    random. Treating that as "the tools are gone" is a false rug pull arriving
    by a different road from the one the fingerprint guards, and the recorder
    would be the thing manufacturing it.

    Hook coverage already distinguishes covered from absent from unknown, and
    the listing side needs the same honesty: a transport failure is a gap in
    what we saw, not a change in what the server serves. So this event says a
    listing was attempted and did not land, and the stored baseline is left
    exactly where it was.
    """
    return {
        "source_app": _source_app(),
        "adapter": "mcp_audit_proxy",
        "event_type": "mcp_schema_unavailable",
        "correlation_id": correlation_id,
        "reason": reason,
        "tool": {"server": server_name},
    }


def build_call_payload(
    msg: dict[str, Any],
    server_name: str,
    correlation_id: str,
    *,
    tool_scopes: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Build an ingest payload for a tools/call request, or None if not a call."""
    if msg.get("method") != "tools/call":
        return None
    params = msg.get("params") or {}
    tool_name = str(params.get("name") or "")
    arguments = params.get("arguments")
    clean = arguments if isinstance(arguments, dict) else {"raw": arguments}
    qualified = _qualified(server_name, tool_name)

    # Operator-configured target scope per tool (local, remote, unknown)
    target_scope = "unknown"
    if tool_scopes:
        if tool_name in tool_scopes:
            target_scope = tool_scopes[tool_name]
        elif qualified in tool_scopes:
            target_scope = tool_scopes[qualified]
    if target_scope not in VALID_TARGET_SCOPES:
        target_scope = "unknown"

    return {
        "source_app": _source_app(),
        "adapter": "mcp_audit_proxy",
        "event_type": "tool_called",
        "correlation_id": correlation_id,
        "initiator": {"actor_type": "agent", "trigger": "manual", "operator_id": "local"},
        "tool": {
            "qualified": qualified,
            "server": server_name,
            "input_hash": hash_arguments(clean),
            "target_scope": target_scope,
        },
    }


def build_error_payload(
    msg: dict[str, Any], ctx: dict[str, str], correlation_id: str
) -> dict[str, Any] | None:
    """Build a tool_failed payload from an error response, or None if not an error.

    MCP has two kinds of error. A JSON-RPC `error` means the request itself
    failed. A tool that ran and failed answers with an ordinary `result`
    carrying `isError: true`, which is how the spec reports tool execution
    errors. Only the first used to count, so a call the server itself reported
    as failed stayed in the trail as a plain `tool_called` (#426).

    For `isError` the reason is fixed rather than taken from the result: the
    result is tool output, which the proxy never records. Only a boolean
    `true` counts. A server that reports an error as text without the flag is
    indistinguishable from success without reading that text, so it stays one.
    """
    err = msg.get("error")
    if err:
        reason = _clean_server_text(err.get("message") if isinstance(err, dict) else err) or "mcp_error"
    else:
        result = msg.get("result")
        if not (isinstance(result, dict) and result.get("isError") is True):
            return None
        reason = "mcp_tool_error:isError"
    return {
        "source_app": _source_app(),
        "adapter": "mcp_audit_proxy",
        "event_type": "tool_failed",
        "outcome": "error",
        "reason": reason,
        "correlation_id": correlation_id,
        "tool": {"qualified": ctx.get("qualified", ""), "server": ctx.get("server", "")},
    }


async def _relay_stdin(
    writer: asyncio.StreamWriter,
    server_name: str,
    pending: dict[str, dict[str, str]],
    *,
    tool_scopes: dict[str, str] | None = None,
) -> None:
    correlation = _correlation_id()
    while True:
        line = await asyncio.get_event_loop().run_in_executor(None, sys.stdin.readline)
        if not line:
            writer.write_eof()
            await writer.drain()
            break
        writer.write(line.encode("utf-8"))
        await writer.drain()

        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = msg.get("id")
        method = msg.get("method")
        if method == "initialize" and rid is not None:
            pending[str(rid)] = {"kind": "init", "server": server_name}
            continue
        if method == "tools/list" and rid is not None:
            pending[str(rid)] = {"kind": "list", "server": server_name}
            continue
        payload = build_call_payload(msg, server_name, correlation, tool_scopes=tool_scopes)
        if payload is None:
            continue
        # Remember this request id so an error response can be matched to it.
        if rid is not None:
            pending[str(rid)] = {
                "kind": "call",
                "qualified": payload["tool"]["qualified"],
                "server": server_name,
            }
        post_ingest(payload, quiet=True)


async def _relay_stdout(
    reader: asyncio.StreamReader,
    pending: dict[str, dict[str, str]],
    server_name: str,
    list_buf: ToolsListBuffer,
    handshake: dict[str, Any],
) -> None:
    correlation = _correlation_id()
    while True:
        line = await reader.readline()
        if not line:
            break
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()

        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = msg.get("id")
        if rid is None or "method" in msg:  # only responses carry a matched id
            continue
        ctx = pending.pop(str(rid), None)
        if ctx is None:
            continue
        if ctx.get("kind") == "init":
            if not msg.get("error"):
                handshake.clear()
                handshake.update(parse_initialize_result(msg.get("result")))
            continue
        if ctx.get("kind") == "list":
            if msg.get("error"):
                # Drop the pages already accumulated. Keeping them would let a
                # retried listing append onto a stale prefix and hash to a
                # fingerprint no server ever served, reported as a rug pull.
                list_buf.reset()
                err = msg.get("error")
                reason = _clean_server_text(err.get("message") if isinstance(err, dict) else err)
                # Dropping the pages stops the false positive. It does not
                # record that we tried and failed, and silence is not the same
                # as unknown: an operator reading a quiet week cannot tell a
                # server that never moved from one we never managed to list.
                post_ingest(
                    build_schema_unavailable_payload(
                        server_name, correlation, reason or "tools/list failed"
                    ),
                    quiet=True,
                )
                continue
            done = list_buf.add_page(msg.get("result"))
            if done is not None:
                post_ingest(
                    build_schema_payload(
                        server_name,
                        done,
                        correlation,
                        server_version=_clean_server_text(handshake.get("server_version") or ""),
                        list_changed=handshake.get("list_changed"),
                    ),
                    quiet=True,
                )
            continue
        err_payload = build_error_payload(msg, ctx, correlation)
        if err_payload is not None:
            post_ingest(err_payload, quiet=True)


def _guard_wrap(command: list[str]) -> list[str] | None:
    """Wrap the MCP server command in `agentmetry-guard wrap` when enabled.

    Off by default: set AGENTMETRY_GUARD=1 to route the server's child-process
    egress through the guard's loopback proxy (logged as `network_egress`
    events), optionally with AGENTMETRY_GUARD_DENY="host1,host2" and
    AGENTMETRY_GUARD_BIN=/path/to/agentmetry-guard. When the binary is not
    found the raw command runs, so a stale env var never breaks a server.
    """
    if os.environ.get("AGENTMETRY_GUARD", "").strip().lower() not in ("1", "true", "yes", "on"):
        return None
    guard = os.environ.get("AGENTMETRY_GUARD_BIN", "").strip() or shutil.which("agentmetry-guard")
    if not guard:
        return None
    argv = [guard, "wrap"]
    deny = os.environ.get("AGENTMETRY_GUARD_DENY", "").strip()
    if deny:
        argv += ["--deny", deny]
    argv += ["--", *command]
    return argv


def _child_env() -> dict[str, str]:
    """The child sees the proxy session id, so guard events join the same
    correlation_id as this proxy's tool_call events in the trail."""
    env = dict(os.environ)
    env["AGENTMETRY_CORRELATION_ID"] = _correlation_id()
    env["AGENTMETRY_SESSION_ID"] = _SESSION_ID
    return env


async def run_proxy(
    command: list[str],
    server_name: str,
    *,
    tool_scopes: dict[str, str] | None = None,
) -> int:
    proc = await asyncio.create_subprocess_exec(
        *(_guard_wrap(command) or command),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_child_env(),
    )
    # noqa S101: narrowing for the type checker, not a runtime check.
    # create_subprocess_exec with PIPE on all three always sets them, and
    # python -O would strip this without changing behaviour.
    assert proc.stdin and proc.stdout and proc.stderr  # noqa: S101

    pending: dict[str, dict[str, str]] = {}
    list_buf = ToolsListBuffer()
    handshake: dict[str, Any] = {}
    stdin_task = asyncio.create_task(
        _relay_stdin(proc.stdin, server_name, pending, tool_scopes=tool_scopes)
    )
    stdout_task = asyncio.create_task(
        _relay_stdout(proc.stdout, pending, server_name, list_buf, handshake)
    )

    async def _stderr() -> None:
        while True:
            chunk = await proc.stderr.readline()
            if not chunk:
                break
            sys.stderr.buffer.write(chunk)
            sys.stderr.buffer.flush()

    stderr_task = asyncio.create_task(_stderr())
    code = await proc.wait()
    await asyncio.gather(stdin_task, stdout_task, stderr_task, return_exceptions=True)
    return code


def server_name(cmd: list[str]) -> str:
    """A name for qualified tool ids when --server is not given.

    `npx -y @scope/server-filesystem /repo` is `server-filesystem`, not `npx`;
    `python my_server.py` is `my_server`. Close enough to be useful in a SIEM,
    and `--server` overrides it.
    """
    skip = {"npx", "uvx", "uv", "pnpm", "bunx", "node", "python", "python3", "py", "deno", "docker",
            "run", "exec", "dlx"}
    for part in cmd:
        if not part or part.startswith("-"):
            continue
        # `@scope/pkg@1.2` -> `pkg`; `/srv/my_server.py` -> `my_server`.
        name = Path(part).name.split("@")[0]
        stem = name.rsplit(".", 1)[0] if name.endswith((".py", ".js", ".mjs", ".ts", ".exe")) else name
        if stem and stem.lower() not in skip:
            return stem
    return "mcp"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentmetry mcp-proxy",
        description="Run an MCP server behind Agentmetry: tool calls and tools/list are recorded, "
        "everything else passes through unchanged.",
    )
    parser.add_argument("--server", default="", help="name for qualified tool ids (default: from the command)")
    parser.add_argument(
        "--scope",
        "--tool-scope",
        dest="scopes",
        action="append",
        default=[],
        help="operator target scope per tool (e.g. --scope read_file=local --scope emp3r0r_cat=remote)",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="the MCP server command, after --")
    args = parser.parse_args(argv)
    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Usage: agentmetry mcp-proxy [--server NAME] [--scope TOOL=SCOPE] -- command ...", file=sys.stderr)
        return 2
    tool_scopes = parse_tool_scopes(args.scopes)
    return asyncio.run(run_proxy(cmd, args.server or server_name(cmd), tool_scopes=tool_scopes))


if __name__ == "__main__":
    raise SystemExit(main())
