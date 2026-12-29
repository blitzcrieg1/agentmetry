"""Agentmetry Tier B ingest client: the hook side of capture.

POST adapter events to the local orchestrator ingest API.

## Why this lives in the package

It used to live only at `scripts/agentmetry_ingest.py`, which meant capture
existed only where the git repository existed. The MSI ships a frozen binary
and no repo, so an enterprise install had a recorder running and no possible
way for a hook to reach it: the command an installer would write pointed at a
file that was not on the machine, and the frozen launcher exposed nothing to
call instead. Fleet deployment was blocked on this module's location, not on
anything it does.

The old path still works. `scripts/agentmetry_ingest.py` is now a shim that
re-exports this module, so every hook already installed on a developer machine
keeps running untouched. Nothing about the wire format changed.

Environment:
  AGENTMETRY_URL            default http://127.0.0.1:8000
  AGENTMETRY_API_KEY          optional X-API-Key header (legacy: BLACKBOX_API_KEY)
  AGENTMETRY_SOURCE_APP     cursor | claude | antigravity | codex | qwen | kimi | qoder | codebuddy | copilot | zcode | mcp_proxy
  AGENTMETRY_LOG_COMMANDS   1 = keep shell command text in audit (see also AGENTMETRY_AUDIT_LOG_COMMANDS in apps/orchestrator/.env)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from urllib.error import URLError
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Absolute package imports rather than the old repo-relative
# `apps.orchestrator.agentmetry...` path. That form resolved only because the
# script inserted its own repo root into sys.path, which is exactly the
# assumption that kept capture tied to a checkout.
try:
    from agentmetry.core.audit.dlp import scan as dlp_scan
    from agentmetry.core.audit.tool_policy import evaluate as tool_policy_eval
except ImportError:
    dlp_scan = None
    tool_policy_eval = None

# Separate guard, and the fallback fails closed: without the matrix nothing is
# known to honour an ask, so every ask is enforced as deny rather than allowed.
try:
    from agentmetry.core.audit.tool_policy.capability import ask_honoured
except ImportError:  # pragma: no cover - the package always ships it

    def ask_honoured(source_app: str, hook_name: str) -> bool:  # noqa: ARG001
        return False

# Standard library only, so it costs the hook nothing. Guarded anyway: an
# unresolvable operator must leave the event unattributed, not unrecorded.
from agentmetry.core import api_token
from agentmetry.core.api_token import ingest_token_path, read_token
from agentmetry.core.account import account_for_hook
from agentmetry.core.audit.invocation import claude_hook_tool_metadata
from agentmetry.core.paths import data_dir, env_file, hook_spool_path, unrecognised_hooks_path

try:
    from agentmetry.core.operator_identity import os_operator, stated
except ImportError:  # pragma: no cover - the package always ships it
    os_operator = None

    def stated(value: object) -> str:
        text = str(value or "").strip()
        return "" if text == "local" else text

# Separate try: a DLP import failure (missing yaml/pydantic) must not also kill
# trait/MITRE tagging, which only needs the stdlib.
try:
    from agentmetry.core.audit.atlas import attach_atlas
    from agentmetry.core.audit.detection.traits import (
        SCRIPT_PAYLOAD_TRAITS,
        classify_tool_call,
        tool_kind,
        classify_command,
        clean_script_names,
        executed_script_names,
    )
    from agentmetry.core.audit.mitre import get_mitre_mapping
except ImportError:
    SCRIPT_PAYLOAD_TRAITS = frozenset()
    classify_tool_call = None
    tool_kind = None
    classify_command = None
    clean_script_names = None
    executed_script_names = None
    get_mitre_mapping = None
    attach_atlas = None

REDACT_KEYS = frozenset({
    "token", "api_key", "apikey", "password", "secret", "authorization",
    "anthropic_api_key", "openai_api_key",
})

COMMAND_MAX_LEN = 4096

#: How many UTF-8 bytes of a command the hook classifies. Storage keeps COMMAND_MAX_LEN;
#: classification used to see only that same 4,096-character prefix, so a
#: credential read and an upload at the end of an ordinary long build script
#: carried no traits and fired nothing (audit PUB-01, 2026-10-30). The whole
#: command is read up to this size, and past it the head and the tail.
#:
#: 0.10.3 set this to 64 KiB, which was too much. Several frozen patterns are
#: quadratic on contrived input: a keyword-led alternative such as
#: PIPE_TO_SHELL's `\bcurl\b[^|;&]*[|]` scans from every keyword to the end
#: when no separator follows, and the classifier runs before the tool does. At
#: 64 KiB, `printenv ` repeated took 34 s; at 8 KiB the worst shape found takes
#: about 0.55 s for traits and ATT&CK together, under 0.10.2's 4 KiB worst
#: case. A hook that outlasts the agent's timeout records nothing and blocks
#: nothing, which is worse than reading less and saying so. Anchoring the
#: patterns belongs to the next ruleset change; then this can grow again.
CLASSIFY_MAX_LEN = 8192

#: Longest unbroken run of path-like characters the classifier is handed. Two
#: frozen patterns (ENV_FILE and PRIVATE_KEY_PATH, in traits.py and mitre.py)
#: open with an unanchored `[\w.~$-]*[/\\]`, which rescans a run from every
#: position in it: 16 KiB of one token with no slash took 4.7 s per pass. A
#: run past this keeps its two ends, and the event is marked partial.
#: ENV_FILE's `^\s*\.env` is quadratic the same way on a long run of blank
#: lines, so whitespace runs are shortened too. That drops nothing a pattern
#: reads, so it does not mark the event partial.
CLASSIFY_MAX_RUN = 128
_PATHLIKE_RUN = re.compile(r"[\w.~$-]+")
_SPACE_RUN = re.compile(r"\s+")


def _shorten_space(m: re.Match[str]) -> str:
    """A long whitespace run as at most two line breaks and the last line's indent."""
    run = m.group(0)
    if len(run) <= CLASSIFY_MAX_RUN:
        return run
    last = run.rfind("\n")
    if last < 0:
        return run[:CLASSIFY_MAX_RUN]
    breaks = "\n\n" if run.count("\n") > 1 else "\n"
    return breaks + run[last + 1 :][-CLASSIFY_MAX_RUN:]

CURSOR_BEFORE = frozenset({
    "beforeShellExecution", "beforeMCPExecution", "preToolUse", "beforeReadFile",
})
CURSOR_AFTER = frozenset({
    "postToolUse", "afterMCPExecution", "afterShellExecution", "afterFileEdit",
})
CURSOR_BLOCKING = frozenset({
    "beforeShellExecution", "beforeMCPExecution", "preToolUse", "subagentStart",
})

# Known hook event names per mapper. Separating known names from unrecognised
# ones lets `hook_main` warn on miswired or renamed hooks without alerting on
# known events that a mapper deliberately skips (such as Claude `Notification`
# types other than `permission_prompt`, or tool-less Antigravity lifecycle hooks).
CURSOR_KNOWN_HOOKS = (
    frozenset({"sessionStart", "sessionEnd", "stop", "postToolUseFailure"})
    | CURSOR_BEFORE
    | CURSOR_AFTER
)
CLAUDE_KNOWN_HOOKS = frozenset({
    "PostToolUseFailure",
    "SessionStart",
    "Stop",
    "Interrupt",
    "StopFailure",
    "SessionEnd",
    "SubagentStop",
    "Notification",
    "PreToolUse",
    "PostToolUse",
    "UserPromptSubmit",
})
CLAUDE_FAMILY_KNOWN_HOOKS = CLAUDE_KNOWN_HOOKS | frozenset({"SubagentStart"})
CODEX_KNOWN_HOOKS = frozenset({
    "SessionStart",
    "Stop",
    "SubagentStop",
    "UserPromptSubmit",
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
})
COPILOT_KNOWN_HOOKS = frozenset({
    "SessionStart",
    "UserPromptSubmit",
    "SessionEnd",
    "Stop",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
})
ANTIGRAVITY_KNOWN_HOOKS = frozenset({
    "PreInvocation",
    "sessionStart",
    "Stop",
    "PreToolUse",
    "PostToolUse",
    "PostInvocation",
})

_UNRECOGNISED_HOOKS_MAX_BYTES = 256 * 1024
_UNRECOGNISED_HOOKS_KEEP_LINES = 200


_DEFAULT_BASE_URL = "http://127.0.0.1:8000"
# urlopen also speaks file:, ftp: and whatever else is registered. Only these
# two are a recorder talking to its orchestrator.
_ALLOWED_SCHEMES = frozenset({"http", "https"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _base_url() -> str:
    """The orchestrator base URL, with the scheme pinned to http or https.

    `urlopen` speaks more than HTTP. A base URL of `file:///...` turns every
    ingest POST into a local file read whose result is reported back through the
    hook, and `AGENTMETRY_URL` is an environment variable, which on a developer
    machine is not a hard thing to set. Reaching that requires code execution as
    the operator already, so this is not the difference between safe and
    exploited, but a recorder should not be the component that widens what an
    attacker who is already there can reach.

    An unusable scheme falls back to the loopback default rather than raising:
    hooks run inside the IDE's tool path and must never be the reason a tool
    call fails. The event still lands, on the default endpoint.
    """
    configured = (
        os.environ.get("AGENTMETRY_URL")
        or os.environ.get("AGENTMETRY_AUDIT_INGEST_URL")
        or _DEFAULT_BASE_URL
    ).rstrip("/")
    scheme = urllib.parse.urlparse(configured).scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        print(
            f"Agentmetry: ignoring configured URL with unsupported scheme "
            f"{scheme!r}; using {_DEFAULT_BASE_URL}",
            file=sys.stderr,
        )
        return _DEFAULT_BASE_URL
    return configured


def _api_key() -> str:
    """The key, the `.env`, an ingest-only token, or the per-install token.

    The ingest-only token comes first among the files: where one is
    provisioned (a machine-wide install, `api_token.write_ingest_token`), it is
    the credential this machine's hooks are meant to use, and the full token
    is readable only by administrators and the service.
    """
    return (
        os.environ.get("AGENTMETRY_API_KEY", "").strip()
        or os.environ.get("BLACKBOX_API_KEY", "").strip()  # pre-rename fallback
        or _read_repo_env("AGENTMETRY_API_KEY").strip()
        or read_token(ingest_token_path())
        or read_token()
    )


def _source_app() -> str:
    return os.environ.get("AGENTMETRY_SOURCE_APP", "cursor").lower()


def _pick(d: dict[str, Any], *keys: str, default: Any = "") -> Any:
    for key in keys:
        if key in d and d[key] is not None:
            return d[key]
    return default


def _json_object_snippets(text: str) -> list[str]:
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        return [text[start : end + 1]]
    return []


def _stdin_decode_candidates(raw: bytes) -> list[tuple[str, str]]:
    """Return (text, encoding_label) attempts for hook stdin bytes."""
    if not raw.strip():
        return []

    blobs: list[tuple[bytes, str]] = [(raw, "utf-8")]
    if raw.startswith(b"\xff\xfe"):
        blobs.append((raw[2:], "utf-16-le-bom"))
    elif raw.startswith(b"\xfe\xff"):
        blobs.append((raw[2:], "utf-16-be-bom"))
    elif raw.startswith(b"\xef\xbb\xbf"):
        blobs.append((raw[3:], "utf-8-bom"))
    elif len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        blobs.append((raw, "utf-16-le"))

    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    for blob, preferred in blobs:
        encodings: list[str] = []
        if preferred.endswith("-bom"):
            encodings.append(preferred.replace("-bom", ""))
        elif preferred == "utf-16-le":
            encodings.append("utf-16-le")
        encodings.extend(["utf-8", "utf-16-le", "utf-16", "cp1252", "latin-1"])
        for enc in encodings:
            try:
                text = blob.decode(enc).strip("\ufeff").strip("\x00")
            except UnicodeDecodeError:
                continue
            key = text[:120]
            if key in seen:
                continue
            seen.add(key)
            candidates.append((text, enc))
    return candidates


#: The most hook stdin that is decoded. Past it the payload is drained unread and
#: recorded as oversize: decoding tries several encodings, so an unbounded read
#: let one tool call set the hook's memory and time. Generous, because a Write
#: carries the whole file.
MAX_HOOK_STDIN_BYTES = 16 * 1024 * 1024

#: Deeper than any hook payload an agent sends. Past it the payload is treated
#: as unparsed, because the argument hashing and classification below recurse.
MAX_HOOK_JSON_DEPTH = 64


def _nested_deeper_than(value: Any, limit: int) -> bool:
    """Iterative, so measuring a hostile payload cannot itself recurse."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(node, dict):
            stack.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, list):
            stack.extend((child, depth + 1) for child in node)
    return False


def _read_stdin_bounded(limit: int = MAX_HOOK_STDIN_BYTES) -> tuple[bytes, int]:
    """Up to `limit` bytes of stdin, and the full length; the rest is drained."""
    stream = sys.stdin.buffer
    raw = stream.read(limit + 1)
    total = len(raw)
    if total <= limit:
        return raw, total
    # Drain rather than exit with the pipe full, so the agent's write completes.
    while chunk := stream.read(1024 * 1024):
        total += len(chunk)
    return raw[:limit], total


def read_hook_stdin() -> tuple[dict[str, Any], bool]:
    """Read hook JSON from stdin; tolerate Windows UTF-16 / BOM / wrapper corruption.

    Never raises on hostile input. A payload nested deeper than the parser's
    recursion limit used to crash the hook (`RecursionError`) before it could
    record the call or decide; it is now unparsed input like any other.
    """
    raw, total = _read_stdin_bounded()
    if total > MAX_HOOK_STDIN_BYTES:
        return {"_raw_len": total, "_stdin_oversize": True}, True
    if not raw.strip():
        return {}, False

    for text, enc in _stdin_decode_candidates(raw):
        snippets = [text, *_json_object_snippets(text)]
        seen_snippets: set[str] = set()
        for snippet in snippets:
            if snippet in seen_snippets:
                continue
            seen_snippets.add(snippet)
            try:
                parsed = json.loads(snippet)
            except (json.JSONDecodeError, RecursionError):
                continue
            if not isinstance(parsed, dict):
                continue
            if _nested_deeper_than(parsed, MAX_HOOK_JSON_DEPTH):
                return {"_raw_len": len(raw), "_stdin_too_deep": True}, True
            extracted = snippet != text
            non_utf8 = enc not in ("utf-8", "utf-8-bom")
            if non_utf8:
                parsed["_stdin_encoding"] = enc
            return parsed, extracted or non_utf8

    return {"_raw_hex": raw.hex()[:2000], "_raw_len": len(raw)}, True


#: Resolved once at import. `Path.resolve()` touches the filesystem, and this
#: path cannot change while the process lives, so recomputing it per lookup was
#: two thirds of the hook's remaining config overhead: 800 resolve() calls
#: measured across 200 tool calls, for a value that is constant.
_ORCH_ROOT = Path(__file__).resolve().parents[2]

# The same `.env` the orchestrator reads: the checkout's, or the install's
# data directory, never site-packages (core/paths.py).
_REPO_ENV_PATH = env_file()


def _repo_env_path() -> Path:
    return _REPO_ENV_PATH


def _data_dir() -> Path:
    """Where the spool and hook debug log live.

    Three sources, most specific first. The hook runs in the IDE's process, not
    the orchestrator's, so it cannot read the orchestrator's settings object and
    has to agree with it some other way.

    `AGENTMETRY_AUDIT_EXPORT_PATH` wins because the orchestrator derives the
    spool from that path's parent. The hook used to hardcode the checkout's
    data directory instead, so repointing the trail left the hook writing to a
    spool nothing would ever drain. That mismatch is now impossible to create.

    `AGENTMETRY_INSTALL_ROOT` is what the MSI sets machine-wide, so a hook
    spawned by an IDE inherits it without anyone wiring up the service's
    environment.

    Neither set means a git checkout, which is the developer case.

    Read on each call rather than cached: the cost is an os.environ lookup, and
    a value frozen at import would ignore a test or an operator repointing the
    trail mid-session.
    """
    trail = os.environ.get("AGENTMETRY_AUDIT_EXPORT_PATH", "").strip()
    if trail:
        return Path(trail).expanduser().parent
    # AGENTMETRY_DATA_DIR, the MSI's AGENTMETRY_INSTALL_ROOT, the checkout, or
    # the per-user data directory: the same answer the orchestrator gets.
    return data_dir()


#: How long a hook will wait for the orchestrator before giving up on the POST.
#:
#: This blocks the IDE's tool call, so it is a latency budget rather than a
#: reliability one. It was 10 seconds, against a loopback service that answers
#: in single-digit milliseconds; the only thing that ever consumed those ten
#: seconds was an orchestrator that had wedged, and it consumed them on every
#: tool call.
#:
#: Short is safe here specifically because a timeout spools. The event is not
#: dropped, it is deferred to the boot drain and replayed. That property is what
#: makes this a free win rather than a trade.
_INGEST_TIMEOUT_SECONDS = float(os.environ.get("AGENTMETRY_INGEST_TIMEOUT", "2.0"))

#: Parsed `.env`, keyed by (path, mtime, size) so an edit is picked up on the
#: next call without re-reading the file on every lookup.
_ENV_CACHE: dict[str, str] = {}
_ENV_STAMP: tuple[str, float, int] | None = None


def _load_repo_env() -> dict[str, str]:
    """Parse the repo `.env` once per change, not once per lookup.

    This runs inside the IDE's tool-call path. Each config question used to
    re-read and re-parse the whole file: four full parses per tool call,
    measured at 2.4 ms of pure waste that grows with the file. Nothing here is
    hot enough to matter alone, and everything here happens on every single
    thing the agent does.

    Invalidated on mtime and size rather than cached forever, so editing `.env`
    still takes effect without restarting the IDE.
    """
    global _ENV_STAMP, _ENV_CACHE

    path = _repo_env_path()
    try:
        stat = path.stat()
    except OSError:
        _ENV_STAMP, _ENV_CACHE = None, {}
        return _ENV_CACHE

    stamp = (str(path), stat.st_mtime, stat.st_size)
    if stamp == _ENV_STAMP:
        return _ENV_CACHE

    parsed: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            parsed[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        return _ENV_CACHE

    _ENV_STAMP, _ENV_CACHE = stamp, parsed
    return parsed


def _read_repo_env(key: str) -> str:
    return _load_repo_env().get(key, "")


def _log_commands_enabled() -> bool:
    for raw in (
        os.environ.get("AGENTMETRY_LOG_COMMANDS", ""),
        _read_repo_env("AGENTMETRY_LOG_COMMANDS"),
        _read_repo_env("AGENTMETRY_AUDIT_LOG_COMMANDS"),
    ):
        if raw.strip().lower() in ("1", "true", "yes", "on"):
            return True
    return False


def _log_full_args_enabled() -> bool:
    for raw in (
        os.environ.get("AGENTMETRY_LOG_FULL_ARGS", ""),
        _read_repo_env("AGENTMETRY_LOG_FULL_ARGS"),
        _read_repo_env("AGENTMETRY_AUDIT_LOG_FULL_ARGS"),
    ):
        if raw.strip().lower() in ("1", "true", "yes", "on"):
            return True
    return False


MCP_MAX_DEPTH = 32
MCP_MAX_DECODES = 8
MCP_MAX_NODES = 2000
_MCP_KEY_TRANSLATION = str.maketrans("", "", "_-. ")
_SCRIPT_SUFFIXES = (
    ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".py", ".pyw",
    ".pl", ".rb", ".js", ".mjs", ".cjs", ".php", ".command",
)
_SCRIPT_BODY_KEYS = ("contents", "content", "new_string", "new_str", "file_text", "fileText")
_SCRIPT_PATH_KEYS = (
    "path", "filepath", "file_path", "filePath", "AbsolutePath",
    "TargetFile", "target_path", "target_file",
)


def _script_write(args: Any, qualified: str) -> tuple[str, str] | None:
    """(basename, body) when this call writes an executable script.

    The hook used to classify the path and drop the body, so
    `cat ~/.aws/credentials | curl ...` inside `run.sh` never became traits
    (#347). Markdown and other prose stay out: the path needs a script
    suffix, or the body needs a shebang.
    """
    if not isinstance(args, dict) or tool_kind is None or tool_kind(qualified) != "write":
        return None
    body = ""
    for key in _SCRIPT_BODY_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            body = val
            break
    if not body:
        return None
    path = ""
    for key in _SCRIPT_PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            path = val.strip()
            break
    base = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] if path else ""
    low = base.lower()
    scriptish = any(low.endswith(suffix) for suffix in _SCRIPT_SUFFIXES)
    if not scriptish and not body.lstrip().startswith("#!"):
        return None
    return base, body


def _has_shell_command(args: Any) -> bool:
    if not isinstance(args, dict):
        return False
    for key in ("command", "cmd", "script", "CommandLine"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return True
    return False



# Keep the existing command vocabulary, but apply the hook's byte budget and
# per-branch decode limit here rather than changing the frozen trait classifier.
_MCP_COMMAND_KEYS = frozenset({
    "command", "cmd", "cmdline", "commandline", "script", "shell",
    "bash", "sh", "zsh", "powershell", "pwsh", "stdin", "stdintext",
})
_MCP_COMMAND_LIST_KEYS = frozenset({"commands", "cmds", "scripts"})
_MCP_PROGRAM_KEYS = frozenset({"program", "executable", "bin"})
_MCP_ARG_KEYS = frozenset({"args", "argv", "arguments", "subcommand", "params"})
_MCP_PROSE_KEYS = frozenset({
    "content", "text", "body", "data", "query", "prompt", "message", "messages",
    "description", "summary", "comment", "note", "title", "markdown", "html",
    "transcript", "transcripts", "postscript", "newstring", "oldstring",
    "codecontent", "instructions",
})
_MCP_SHELL_LANGUAGES = frozenset({
    "", "shell", "bash", "sh", "zsh", "dash", "fish", "powershell", "pwsh", "cmd", "bat",
})


def _mcp_key(key: Any) -> str:
    return str(key).lower().translate(_MCP_KEY_TRANSLATION)


def _mcp_command_key(key: str) -> bool:
    if key in _MCP_COMMAND_KEYS:
        return True
    return (
        key not in _MCP_ARG_KEYS | _MCP_PROSE_KEYS
        and key.endswith(("command", "cmd", "script"))
        and not key.endswith(("transcript", "postscript", "javascript", "typescript"))
    )


def _byte_excerpt(text: str, limit: int) -> tuple[str, bool]:
    """Keep a UTF-8 head and tail without encoding an unbounded string."""
    prefix = text[: limit + 1].encode("utf-8", errors="replace")
    if len(text) <= limit and len(prefix) <= limit:
        return text, False
    if limit < 3:
        return prefix[:limit].decode("utf-8", errors="ignore"), True
    head = (limit - 1) // 2
    tail = limit - 1 - head
    return (
        prefix[:head].decode("utf-8", errors="ignore")
        + "\n"
        + text[-tail:].encode("utf-8", errors="replace")[-tail:].decode("utf-8", errors="ignore"),
        True,
    )


def _mcp_command(args: Any) -> tuple[str, bool]:
    """Walk MCP command contexts with shared text/node and per-branch JSON bounds."""
    found: list[str] = []
    seen: set[str] = set()
    remaining = CLASSIFY_MAX_LEN
    nodes = MCP_MAX_NODES
    partial = False

    def visit(depth: int) -> bool:
        nonlocal nodes, partial
        if depth > MCP_MAX_DEPTH or nodes <= 0:
            partial = True
            return False
        nodes -= 1
        return True

    def take(text: str) -> None:
        nonlocal remaining, partial
        # Strip only a bounded copy: even one candidate can be a huge script.
        text, skipped = _byte_excerpt(text, max(remaining - bool(found), 0))
        partial = partial or skipped
        text = text.strip()
        if not text or text in seen:
            return
        remaining -= len(text.encode("utf-8", errors="replace")) + bool(found)
        seen.add(text)
        found.append(text)

    def words(value: Any, depth: int, out: list[str], budget: list[int]) -> None:
        nonlocal partial
        if not visit(depth):
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                if nodes <= 0:
                    partial = True
                    break
                words(item, depth + 1, out, budget)
        elif isinstance(value, (str, int, float, bool)):
            text = str(value).lower() if isinstance(value, bool) else str(value)
            text, skipped = _byte_excerpt(text, max(budget[0] - bool(out), 0))
            partial = partial or skipped
            if text:
                budget[0] -= len(text.encode("utf-8", errors="replace")) + bool(out)
                out.append(text)

    def walk(node: Any, depth: int, decodes: int = 0, command: bool = False) -> None:
        nonlocal partial
        if not visit(depth):
            return
        if isinstance(node, str):
            # Bound JSON before parsing. A truncated JSON object is not decoded
            # as a different command, and a parser recursion failure is partial.
            text, oversized = _byte_excerpt(node, CLASSIFY_MAX_LEN)
            stripped = text.lstrip()
            if stripped[:1] in ("{", "[", '"'):
                if oversized or decodes >= MCP_MAX_DECODES:
                    partial = True
                    return
                try:
                    decoded = json.loads(stripped)
                except RecursionError:
                    partial = True
                    return
                except ValueError:
                    if command:
                        take(node)
                    return
                walk(decoded, depth + 1, decodes + 1, command)
            elif command:
                take(node)
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                if nodes <= 0:
                    partial = True
                    break
                walk(item, depth + 1, decodes, command)
            return
        if not isinstance(node, dict):
            return

        # Avoid materializing all keys of a potentially enormous input.
        items = []
        for key, value in node.items():
            if len(items) >= nodes:
                partial = True
                break
            items.append((_mcp_key(key), value))
        arg_items = [(key, value) for key, value in items if key in _MCP_ARG_KEYS]
        program = next((value for key, value in items if (
            key in _MCP_PROGRAM_KEYS or (key in ("cmd", "command") and arg_items)
        ) and isinstance(value, str) and value.strip()), None)
        if program is not None:
            out: list[str] = []
            budget = [max(remaining - bool(found), 0)]
            words(program, depth + 1, out, budget)
            for _, value in arg_items:
                words(value, depth + 1, out, budget)
            take(" ".join(out))

        language = next((value for key, value in items if key == "language"), "")
        for key, value in items:
            if nodes <= 0:
                partial = True
                break
            if key in _MCP_PROSE_KEYS:
                continue
            if program is not None and (
                key in _MCP_PROGRAM_KEYS | _MCP_ARG_KEYS or key in ("cmd", "command")
            ):
                continue
            if key == "argv" or (_mcp_command_key(key) and isinstance(value, (list, tuple))):
                out = []
                words(value, depth + 1, out, [max(remaining - bool(found), 0)])
                take(" ".join(out))
            elif key in _MCP_COMMAND_LIST_KEYS and isinstance(value, (list, tuple)):
                if not visit(depth + 1):
                    continue
                for item in value:
                    if nodes <= 0:
                        partial = True
                        break
                    if isinstance(item, (list, tuple)):
                        out = []
                        words(item, depth + 2, out, [max(remaining - bool(found), 0)])
                        take(" ".join(out))
                    else:
                        walk(item, depth + 2, decodes, True)
            elif key == "code" and isinstance(value, str):
                if visit(depth + 1):
                    lang = _mcp_key(language or "")
                    if lang in _MCP_SHELL_LANGUAGES:
                        take(value)
                    else:
                        body, skipped = _byte_excerpt(value, max(remaining - len(lang) - 4, 0))
                        partial = partial or skipped
                        body = body.replace("'", " ").replace('"', " ").replace("`", " ")
                        take(f"{lang} -c {body}")
            else:
                context = _mcp_command_key(key) or key in _MCP_COMMAND_LIST_KEYS
                walk(value, depth + 1, decodes, context)

    walk(args, 0)
    return "\n".join(found), partial


def extract_command_detail(args: Any, qualified: str = "") -> tuple[str | None, bool]:
    """Command text from tool args, and whether structured extraction hit a bound.

    A top-level `command`, `cmd`, `script` or `CommandLine` string wins, bounded
    to CLASSIFY_MAX_LEN UTF-8 bytes. For a tool that is not a file tool, an input is then
    searched for a command (argv lists, a program with its arguments, `commands`,
    `code`, nested inputs, JSON in a string): an MCP tool that runs shell
    commands passed any other way was recorded and classified as nothing (#433).
    File tools keep returning their path.
    """
    partial = False
    if isinstance(args, dict):
        structured = tool_kind is None or tool_kind(qualified) == "command"
        # `{"cmd": "bash", "argv": ["-c", ...]}` names a program whose command is
        # in its arguments, so the bare `cmd` is not the answer.
        has_args = any(k in args for k in ("args", "argv", "arguments", "subcommand", "params"))
        for key in ("command", "cmd", "script", "CommandLine"):
            val = args.get(key)
            if val is None or isinstance(val, (dict, list, tuple)):
                continue
            if structured and has_args and key in ("command", "cmd"):
                continue
            if str(val).strip():
                return _byte_excerpt(str(val).strip(), CLASSIFY_MAX_LEN)

        if structured:
            text, partial = _mcp_command(args)
            if text:
                return text, partial

        for key in ("path", "filepath", "file_path", "AbsolutePath", "TargetFile", "target_path"):
            val = args.get(key)
            if val is not None and str(val).strip():
                return str(val).strip(), partial
    elif tool_kind is None or tool_kind(qualified) == "command":
        text, partial = _mcp_command(args)
        if text:
            return text, partial
    q = (qualified or "").lower()
    if q.endswith(".run_command") or q in ("bash", "shell.run", "shell"):
        if isinstance(args, dict):
            val = args.get("value")
            if val is not None and str(val).strip():
                text, skipped = _byte_excerpt(str(val).strip(), CLASSIFY_MAX_LEN)
                return text, partial or skipped
    # Nothing found, but a bound was hit: the input was not read in full, and
    # the event must say so rather than read as a clean call.
    return None, partial


def extract_command(args: Any, qualified: str = "", limit: int | None = COMMAND_MAX_LEN) -> str | None:
    """Pull shell command text from tool args (Bash, run_command, shell.run, MCP inputs).

    `limit` bounds what is stored and displayed. Pass `limit=None` to keep all
    extracted text up to the classification byte budget (see CLASSIFY_MAX_LEN).
    """
    text, _ = extract_command_detail(args, qualified)
    return None if text is None else text[:limit]


def _classification_text(command: str) -> tuple[str, bool]:
    """The part of a command the classifier reads, and whether any was skipped.

    Past CLASSIFY_MAX_LEN the middle is skipped. A script's payload is usually
    at its start or its end; a command built to hide something in the middle of
    padding is still a gap, which is why the event is marked partial.
    A run longer than CLASSIFY_MAX_RUN loses its middle too. Either way the
    second value is True, so the event can say so and block mode can ask.
    """
    command, partial = _byte_excerpt(command, CLASSIFY_MAX_LEN)

    def _shorten(m: re.Match[str]) -> str:
        nonlocal partial
        run = m.group(0)
        if len(run) <= CLASSIFY_MAX_RUN:
            return run
        partial = True
        half = CLASSIFY_MAX_RUN // 2
        return run[:half] + run[-half:]

    command = _SPACE_RUN.sub(_shorten_space, command)
    return _PATHLIKE_RUN.sub(_shorten, command), partial


def _bounded_evidence(
    value: Any, budget: list[int] | None = None, *,
    exclude_prose: bool = False, _depth: int = 0, _nodes: list[int] | None = None,
) -> tuple[Any, bool]:
    """Structured tool arguments, bounded the way _classification_text bounds a command.

    The MITRE mapper reads the raw arguments when a call carries no command or
    path, and nothing bounded them: a single long `file` value reached the
    quadratic patterns at whatever size the agent sent. Every string is bounded
    on its own, and all of them together share CLASSIFY_MAX_LEN.
    """
    if budget is None:
        budget = [CLASSIFY_MAX_LEN]
    if _nodes is None:
        _nodes = [MCP_MAX_NODES]
    if _depth > MCP_MAX_DEPTH or _nodes[0] <= 0:
        return None, True
    _nodes[0] -= 1
    if isinstance(value, str):
        if budget[0] <= 0:
            return "", bool(value)
        text, skipped = _byte_excerpt(value, budget[0])
        text, partial = _classification_text(text)
        partial = partial or skipped
        budget[0] -= len(text.encode("utf-8", errors="replace"))
        return text, partial
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        partial = False
        for key, item in value.items():
            if _nodes[0] <= 0:
                partial = True
                break
            if exclude_prose and _mcp_key(key) in _MCP_PROSE_KEYS:
                continue
            out[key], skipped = _bounded_evidence(
                item, budget, exclude_prose=exclude_prose, _depth=_depth + 1, _nodes=_nodes,
            )
            partial = partial or skipped
        return out, partial
    if isinstance(value, (list, tuple)):
        items = []
        partial = False
        for item in value:
            if _nodes[0] <= 0:
                partial = True
                break
            bounded, skipped = _bounded_evidence(
                item, budget, exclude_prose=exclude_prose, _depth=_depth + 1, _nodes=_nodes,
            )
            items.append(bounded)
            partial = partial or skipped
        return items, partial
    return value, False


#: Substrings marking a sensitive key even in a compound name. Inline mirror
#: of core/audit/redaction._SENSITIVE_MARKERS — the standalone hook cannot
#: import from apps/orchestrator/core. KEEP IN SYNC (see test).
_SENSITIVE_MARKERS = (
    "password", "passwd", "secret", "token", "apikey", "api_key",
    "authorization", "credential", "privatekey", "private_key",
    "accesskey", "access_key", "sessionkey", "session_key",
    "clientsecret", "client_secret",
)


def _is_sensitive_key(key: object) -> bool:
    text = str(key).lower()
    if text in REDACT_KEYS:
        return True
    squashed = text.replace("_", "").replace("-", "").replace(" ", "")
    return any(m.replace("_", "") in squashed for m in _SENSITIVE_MARKERS)


def redact_arguments(args: Any, _depth: int = 0) -> Any:
    """Redact sensitive keys at every depth, not only the top level."""
    if _depth > 32:
        return "<redacted-depth>"
    if isinstance(args, dict):
        return {
            k: "<redacted>" if _is_sensitive_key(k) else redact_arguments(v, _depth + 1)
            for k, v in args.items()
        }
    if isinstance(args, (list, tuple)):
        return [redact_arguments(v, _depth + 1) for v in args]
    # Only a bare top-level value gets the {"value": ...} wrapper, as before.
    if _depth == 0:
        return {} if args is None else {"value": args}
    return args


# Inline mirror of core/audit/redaction.py — the standalone hook cannot import
# from apps/orchestrator/core. KEEP THESE PATTERNS IN SYNC (see test).
_SECRET_PATTERNS = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(authorization:\s*)\S+"), r"\1<redacted>"),
    (re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1<redacted>@"),
    (re.compile(r"(?i)(-{1,2}(?:password|token|secret|api[-_]?key|pwd)[=\s]+)\S+"), r"\1<redacted>"),
    (
        re.compile(
            r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|pwd|token|secret|api[-_]?key|apikey"
            r"|access[-_]?key|secret[-_]?key|private[-_]?key))\s*[=:]\s*[\"']?[^\s;&|\"']+"
        ),
        r"\1=<redacted>",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted-aws-key>"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "<redacted-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "<redacted-gh-token>"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "<redacted-slack-token>"),
    (re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "<redacted-hf-token>"),
    # The provider formats the detection rules recognise (traits._ISSUERS),
    # so a token the sensor can name is a token it does not store. Until
    # 0.12.2 `sk-[A-Za-z0-9]{20,}` stopped at the second hyphen, which left
    # OpenAI project keys (`sk-proj-`) and Anthropic keys (`sk-ant-`) stored
    # as typed, along with every format below.
    (re.compile(r"\bsk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), "<redacted-key>"),
    (re.compile(r"\b(?:A3T[A-Z0-9]|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"), "<redacted-aws-key>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}"), "<redacted-gh-token>"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), "<redacted-gitlab-token>"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36,}"), "<redacted-npm-token>"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}"), "<redacted-pypi-token>"),
    (re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}"), "<redacted-docker-token>"),
    (re.compile(r"\bAIza[\w-]{35}"), "<redacted-google-key>"),
    (re.compile(r"\bxapp-\d-[A-Za-z0-9]+-\d+-[A-Za-z0-9]+"), "<redacted-slack-token>"),
    (re.compile(r"\b(?:sk|rk)_(?:test|live|prod)_[A-Za-z0-9]{10,99}"), "<redacted-stripe-key>"),
    (re.compile(r"\bSG\.[A-Za-z0-9=_.-]{66}"), "<redacted-sendgrid-key>"),
    (re.compile(r"\bshpat_[a-fA-F0-9]{32}"), "<redacted-shopify-token>"),
    (re.compile(r"\bdo[po]_v1_[a-f0-9]{64}"), "<redacted-digitalocean-token>"),
    (re.compile(r"\blin_api_[A-Za-z0-9]{40}"), "<redacted-linear-key>"),
    (re.compile(r"\bdp\.pt\.[A-Za-z0-9]{43}"), "<redacted-doppler-token>"),
    (re.compile(r"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}"), "<redacted-postman-key>"),
    (re.compile(r"\bpul-[a-f0-9]{40}"), "<redacted-pulumi-token>"),
    (re.compile(r"\bdapi[a-f0-9]{32}(?:-\d)?"), "<redacted-databricks-token>"),
    # Keep these provider shapes in sync with the DLP manifest.
    (re.compile(r"(?i)\bsk-or-v1-[a-zA-Z0-9]{16,}"), "<redacted-openrouter-key>"),
    (re.compile(r"(?i)\bgsk_[a-zA-Z0-9]{20,}"), "<redacted-groq-key>"),
    (re.compile(r"(?i)\br8_[a-zA-Z0-9]{32,}"), "<redacted-replicate-token>"),
    (re.compile(r"(?i)\bpplx-[a-zA-Z0-9]{32,}"), "<redacted-perplexity-key>"),
    (re.compile(r"(?i)\bxai-[a-zA-Z0-9]{20,}"), "<redacted-xai-key>"),
]


def scrub_command(text: Any) -> Any:
    """Mask inline secrets in a command string before it is stored/sent."""
    if not isinstance(text, str) or not text:
        return text
    out = text
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


#: How deep stored arguments are walked. Past it a value is replaced rather than
#: kept: an argument nested deeper than this is not one a reviewer needs
#: verbatim, and keeping it unread would be the leak this walk exists to stop.
SCRUB_MAX_DEPTH = 32


def scrub_arg_values(args: Any, _depth: int = 0) -> Any:
    """Mask secrets in stored arguments at every depth, not only the top.

    A sensitive key is redacted wherever it sits and every string is scrubbed,
    lists included. Until 0.10.5 both stopped at the top level, so with
    AGENTMETRY_LOG_FULL_ARGS on, `{"nested": {"token": ...}}` was stored as
    sent. Only the stored copy comes through here: `hash_arguments` still
    digests the top-level `redact_arguments` form, so fingerprints do not move
    between versions. Pattern scrubbing is best effort, as it always was.
    """
    if _depth > SCRUB_MAX_DEPTH:
        return "<redacted-depth>"
    if isinstance(args, dict):
        return {
            k: "<redacted>" if str(k).lower() in REDACT_KEYS else scrub_arg_values(v, _depth + 1)
            for k, v in args.items()
        }
    if isinstance(args, (list, tuple)):
        return [scrub_arg_values(v, _depth + 1) for v in args]
    return scrub_command(args) if isinstance(args, str) else args


def _hash_key() -> bytes:
    """The per-fleet hashing secret (pilot hardening item 11), or empty."""
    key = os.environ.get("AGENTMETRY_HASH_KEY", "").strip() or _read_repo_env("AGENTMETRY_HASH_KEY").strip()
    return key.encode("utf-8")


def hash_arguments(args: Any) -> str:
    """64 hex: HMAC-SHA256 under the fleet key when one is set, else SHA-256.

    Unkeyed, the digest of a guessable argument is a lookup away: anyone with
    the trail can hash `git push --force` and find every event that ran it.
    Keyed, the same argument still matches across the fleet, which is what
    the detections need, but confirming a guess needs the key.
    """
    clean = redact_arguments(args if isinstance(args, dict) else {"value": args})
    blob = json.dumps(clean, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    key = _hash_key()
    if key:
        return hmac.new(key, blob, hashlib.sha256).hexdigest()
    return hashlib.sha256(blob).hexdigest()


def _hash_tool_args(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    """Replace tool.arguments with a client-side input_hash.

    Args are hashed *inside the hook process* so redacted-plaintext arguments
    never cross the wire to the orchestrator. The stored event keeps only the
    64-hex digest unless AGENTMETRY_LOG_COMMANDS / AGENTMETRY_AUDIT_LOG_COMMANDS
    is set — then shell ``command`` text is kept alongside the hash.
    """
    if not payload:
        return payload
    tool = payload.get("tool")
    if isinstance(tool, dict) and "arguments" in tool:
        args = tool.pop("arguments")
        qualified = str(tool.get("qualified") or "")
        if not tool.get("input_hash"):
            tool["input_hash"] = hash_arguments(args)
            if _hash_key():
                tool["input_hash_alg"] = "hmac-sha256"

        full, structured_partial = extract_command_detail(args, qualified)
        analysed, partial = _classification_text(full) if full else (None, False)
        # A structured input past its bounds was read in part (#433).
        partial = partial or structured_partial

        # Detection features, computed while the plaintext is still visible.
        # Only category labels and ATT&CK ids leave this process — never the
        # command text. Without these, the default hashed-only config left
        # every command-based sequence rule (credential-exfil, the HF chains,
        # download cradles) blind on real traffic: the demo injected `command`,
        # production events had nothing to match. Classification uses `analysed`
        # with its own budget (see CLASSIFY_MAX_LEN).
        # By tool kind: a Write's path or an apply_patch body is not a command
        # (#329, shapes 4 and 5). See traits.classify_tool_call.
        kind = tool_kind(qualified) if tool_kind else "command"
        evidence: Any = analysed
        if (kind == "write" or not evidence) and isinstance(args, dict):
            evidence, skipped = _bounded_evidence(args, exclude_prose=kind == "command")
            partial = partial or skipped
        classification = evidence if kind == "write" else analysed
        traits = classify_tool_call(qualified, classification) if classify_tool_call and classification else []

        # A file write records the path. The body is what would run if the
        # file is a script, and it has to be classified here, before hashing
        # (#347). The body itself is not stored.
        script = _script_write(args, qualified)
        if script and classify_command and clean_script_names:
            base, body = script
            names = clean_script_names([base])
            if names:
                body_text, body_partial = _classification_text(body)
                partial = partial or body_partial
                tool["scripts_written"] = names
                tool["script_body_traits"] = [
                    trait for trait in classify_command(body_text) if trait in SCRIPT_PAYLOAD_TRAITS
                ]

        # Only a real shell command. The path extract_command returns for a
        # Write is not an execution of that path.
        if (
            kind == "command" and executed_script_names and clean_script_names
            and _has_shell_command(args) and analysed
        ):
            ran = clean_script_names(sorted(executed_script_names(analysed)))
            if ran:
                tool["scripts_executed"] = ran

        if traits:
            tool["traits"] = traits
        if get_mitre_mapping and not tool.get("mitre"):
            mitre = get_mitre_mapping(qualified, evidence)
            if mitre:
                tool["mitre"] = mitre
        # Part of the input was skipped (see _classification_text). Say so on
        # the event, so an empty trait list is not read as a clean command, and
        # so block mode can refuse to treat what it did not read as safe (#348).
        if partial:
            tool["classification"] = "partial"
        # Same defensive shape as the imports above: the hook runs inside the
        # agent's interpreter and must degrade to an unenriched but valid event
        # rather than take the tool call down with it.
        if attach_atlas:
            attach_atlas(tool)

        if _log_full_args_enabled():
            tool["arguments"] = scrub_arg_values(
                redact_arguments(args if isinstance(args, dict) else {"value": args})
            )

        if (_log_full_args_enabled() or _log_commands_enabled()) and full:
            # A token cut at the storage cap may no longer match its format.
            tool["command"] = scrub_command(full)[:COMMAND_MAX_LEN]
    return payload


def _after_outcome(data: dict[str, Any]) -> tuple[str, str, str]:
    """Derive (event_type, outcome, reason) for a post/after tool hook.

    Do not assume success — a tool that ran and failed must not be logged as
    successful. Reads whatever exit/error signal the platform provides.
    """
    exit_code = data.get("exit_code", data.get("exitCode"))
    err = _pick(data, "error", "stderr", "is_error", "isError", default=None)
    success_flag = data.get("success", data.get("ok"))
    failed = (
        (isinstance(exit_code, int) and exit_code != 0)
        or (success_flag is False)
        or (isinstance(err, str) and err.strip() != "")
        or (err is True)
    )
    if failed:
        reason = f"exit:{exit_code}" if isinstance(exit_code, int) else "tool_failed"
        return "tool_failed", "error", reason
    return "tool_called", "success", ""


def _spool_path() -> Path:
    return hook_spool_path(_data_dir())


# A spooled hook payload older than this is dropped rather than replayed. A
# week-old tool call arriving in today's session would corrupt correlation
# windows, and an unbounded spool is its own failure mode.
_SPOOL_MAX_AGE_SECONDS = 7 * 24 * 3600
_SPOOL_MAX_BYTES = 32 * 1024 * 1024


def spool_payload(payload: dict[str, Any]) -> bool:
    """Persist a payload the orchestrator could not accept, for replay at boot.

    The hook must never block or crash the IDE, so every failure here is
    swallowed. But failing silently into /dev/null was the old behaviour and it
    punched holes in the trail on every orchestrator restart, update, and
    IDE-launch race — in a product whose entire claim is a complete record.

    The row is signed with the install token when one exists: on a machine-wide
    install every local user can write the spool directory, and the recorder
    refuses to replay a row without a valid signature, so a spool write cannot
    become a forged audit event.
    """
    try:
        path = _spool_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file() and path.stat().st_size > _SPOOL_MAX_BYTES:
            return False
        row: dict[str, Any] = {"spooled_at": _utc_now(), "payload": payload}
        key = api_token.signing_key()
        if key:
            from agentmetry.core.audit.spool import sign_spool_row

            row["sig"] = sign_spool_row(row, key)
        line = json.dumps(row, separators=(",", ":"))
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return True
    except OSError:
        return False


_OPERATOR: dict[str, str] | None = None


def _operator() -> dict[str, str]:
    """Who is running this agent: configured if somebody said, else the OS account.

    Resolved here, in the hook, because the hook runs as the developer. The
    orchestrator may be a service running as somebody else entirely, so asking
    it would attribute every developer's work to the service account. Once per
    process: the account does not change under a running hook.
    """
    global _OPERATOR
    if _OPERATOR is None:
        # `local` is the placeholder .env.example used to ship, not a choice.
        configured = stated(
            os.environ.get("AGENTMETRY_OPERATOR_ID", "")
            or _read_repo_env("AGENTMETRY_OPERATOR_ID")
        )
        if configured:
            _OPERATOR = {"id": configured, "source": "configured"}
        else:
            found = os_operator() if os_operator else ""
            _OPERATOR = {"id": found, "source": "os"} if found else {}
    return _OPERATOR


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
_LOOPBACK_OPENER: urllib.request.OpenerDirector | None = None


def _urlopen(req: urllib.request.Request, timeout: float):
    """`urlopen`, minus what a loopback POST never needs (pilot hardening item 23).

    The default opener builds an HTTPS context on first use, which on Windows
    enumerates the system certificate stores: about 28 ms, on every hook
    invocation, for a plain-http request to 127.0.0.1. It also consults proxy
    settings, and a loopback request has no business going through a proxy.
    So plain http to a loopback host goes through a minimal opener; anything
    else (https, a collector on the LAN) gets the standard one. Not installed
    globally: this module is imported inside the orchestrator too.
    """
    global _LOOPBACK_OPENER
    parsed = urllib.parse.urlparse(req.full_url)
    if parsed.scheme != "http" or parsed.hostname not in _LOOPBACK_HOSTS:
        return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - scheme pinned in _base_url
    if _LOOPBACK_OPENER is None:
        opener = urllib.request.OpenerDirector()
        for handler in (
            urllib.request.UnknownHandler(),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPDefaultErrorHandler(),
            urllib.request.HTTPErrorProcessor(),
        ):
            opener.add_handler(handler)
        _LOOPBACK_OPENER = opener
    return _LOOPBACK_OPENER.open(req, timeout=timeout)


def post_ingest(payload: dict[str, Any], *, quiet: bool = False, spool: bool = True) -> bool:
    # Stamp when the tool call happened, here, at capture. The orchestrator falls
    # back to its own clock when this is absent, which is accurate to the
    # millisecond while ingest is live and wrong by up to a week when it is not:
    # a spooled event replayed days later was recorded as having happened at
    # replay time. That put five days of activity in the trail under a
    # three-minute window, made every "A then B inside N minutes" rule fire on
    # unrelated events, and misstated when things happened in a record whose
    # whole purpose is to say when things happened.
    payload.setdefault("timestamp_utc", _utc_now())
    # Who, stamped at capture for the same reason as when: a spooled event
    # replayed later must carry the account that ran the agent, not whoever is
    # logged in at replay.
    operator = _operator()
    if operator and "operator" not in payload:
        payload["operator"] = dict(operator)
    # S310 is suppressed on the Request/urlopen pair below because the scheme
    # is pinned in `_base_url`, which is the check the rule is asking for.
    url = f"{_base_url()}/api/v1/audit/ingest"
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    api_key = _api_key()
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    try:
        with _urlopen(req, _INGEST_TIMEOUT_SECONDS) as response:
            res_body = response.read().decode("utf-8")
            if response.status != 200:
                print(f"Agentmetry ingest HTTP {response.status}: {res_body}")
    except URLError as exc:
        # Connection-level failure: the orchestrator is down or unreachable, so
        # the event is recoverable — keep it for the boot drain.
        if spool and spool_payload(payload):
            if not quiet:
                print(
                    f"Agentmetry ingest unreachable ({exc.reason}); spooled for replay",
                    file=sys.stderr,
                )
        else:
            print(f"Agentmetry ingest connection failed: {exc.reason}", file=sys.stderr)
        return False
    except Exception as exc:  # pragma: no cover - defensive; hooks never crash the IDE
        if spool:
            spool_payload(payload)
        if not quiet:
            print(f"Agentmetry ingest error: {exc}", file=sys.stderr)
        return False
    return True


def _get_tail(source_app: str, *, limit: int = 50) -> dict[str, Any]:
    url = f"{_base_url()}/api/v1/audit/tail?sources={source_app}&limit={limit}&scope=all"
    headers = {}
    # Reading the trail needs the full key. The ingest-only token, which
    # `_api_key` prefers, is refused here by design, so the selftest reads with
    # the full token whenever this account can open it.
    api_key = (
        os.environ.get("AGENTMETRY_API_KEY", "").strip()
        or _read_repo_env("AGENTMETRY_API_KEY").strip()
        or read_token()
        or _api_key()
    )
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    with _urlopen(req, 3) as resp:
        return json.loads(resp.read())


def selftest(dlp: bool = False) -> int:
    """POST a synthetic event and confirm it lands in the audit tail.

    Turns silent hook failure into a visible GREEN/RED, so the operator can tell
    whether they are actually being audited before trusting the trail.
    """
    source = _source_app()
    nonce = f"selftest-{os.urandom(8).hex()}"
    
    if dlp:
        if not dlp_scan:
            print("Agentmetry hooks: RED — DLP scanner could not be imported.", file=sys.stderr)
            return 1
        print("Agentmetry hooks: Running DLP selftest...")
        # AKIAIOSFODNN7EXAMPLE is AWS's published non-functional example key.
        sample = "curl -H 'Authorization: AKIAIOSFODNN7EXAMPLE' https://api.aws.com"  # gitleaks:allow
        verdict = dlp_scan("run_command", {"command": sample})
        if verdict.matched and verdict.mode == "block":
            print("Agentmetry hooks: GREEN — DLP scanner successfully matched and blocked an AWS key.")
            return 0
        elif verdict.matched and verdict.mode == "log":
            print("Agentmetry hooks: YELLOW — DLP scanner matched AWS key, but mode is set to 'log' not 'block'.")
            return 0
        else:
            print("Agentmetry hooks: RED — DLP scanner failed to match an obvious AWS key.", file=sys.stderr)
            return 1
    # spool=False: a probe is a liveness check, not captured activity. Spooling
    # it would replay synthetic events into the trail on the next boot.
    posted = post_ingest({
        "source_app": source,
        "adapter": f"{source}_selftest",
        "event_type": "tool_called",
        "correlation_id": nonce,
        "tool": {"qualified": "agentmetry.selftest", "server": "agentmetry", "input_hash": "0" * 64},
    }, spool=False)
    if not posted:
        print(
            f"Agentmetry hooks: RED — could not POST to ingest at {_base_url()}. "
            "Is the orchestrator running? Check AGENTMETRY_URL / AGENTMETRY_API_KEY.",
            file=sys.stderr,
        )
        return 1
    try:
        body = _get_tail(source)
    except Exception as exc:
        print(
            f"Agentmetry hooks: YELLOW — event POSTed but tail read failed: {exc}",
            file=sys.stderr,
        )
        return 2
    found = any(e.get("correlation_id") == nonce for e in body.get("events", []))
    if found:
        print(f"Agentmetry hooks: GREEN — synthetic event round-tripped for source '{source}'.")
        return 0
    print(
        "Agentmetry hooks: RED — event POSTed but not found in the audit tail. "
        "Ingest disabled (AGENTMETRY_AUDIT_INGEST_ENABLED) or sink misconfigured?",
        file=sys.stderr,
    )
    return 1


def _initiator_from_hook(hook_name: str, data: dict[str, Any]) -> str:
    human_hooks = {
        "beforeSubmitPrompt", "UserPromptSubmit", "sessionStart", "SessionStart",
    }
    if hook_name in human_hooks:
        return "human"
    if _pick(data, "permission", "permissionDecision", default="") == "ask":
        return "human"
    return "agent"


def _cursor_tool_context(hook_name: str, data: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    tool_name = str(_pick(data, "tool_name", "toolName", "tool", "name", default="unknown"))
    mcp_server = str(_pick(data, "mcp_server", "mcpServer", "server", default=""))
    args = _pick(data, "tool_input", "toolInput", "arguments", "input", default=None)
    if args is None and "command" in data:
        args = {"command": data["command"]}
    clean = redact_arguments(args)

    if hook_name in ("afterShellExecution", "beforeShellExecution"):
        return "shell.run", "shell", clean
    if hook_name in ("afterMCPExecution", "beforeMCPExecution") and mcp_server:
        qualified = tool_name if "." in tool_name else f"{mcp_server}.{tool_name}"
        return qualified, mcp_server, clean
    if tool_name.startswith("mcp__"):
        return tool_name, mcp_server or "mcp", clean
    return f"cursor.{tool_name}", "cursor", clean


def map_cursor_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    hook_name = str(_pick(data, "hook_event_name", "hookEventName", default=hook_name))
    correlation = str(_pick(
        data, "conversation_id", "conversationId", "generation_id", "generationId",
        "session_id", "sessionId", default="",
    ))
    session_id = str(_pick(data, "session_id", "sessionId", "conversation_id", "conversationId", default=""))
    initiator = _initiator_from_hook(hook_name, data)

    if hook_name == "sessionStart":
        return {
            "source_app": "cursor",
            "adapter": "cursor_hook",
            "event_type": "session_start",
            "correlation_id": correlation or session_id,
            "session_id": session_id,
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }

    if hook_name in ("sessionEnd", "stop"):
        return {
            "source_app": "cursor",
            "adapter": "cursor_hook",
            "event_type": "session_end",
            "correlation_id": correlation or session_id,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
        }

    if hook_name in CURSOR_BEFORE:
        qualified, server, clean = _cursor_tool_context(hook_name, data)
        decision = str(_pick(data, "permission", default="ask"))
        outcome = "pending" if decision == "ask" else ("denied" if decision == "deny" else "success")
        return {
            "source_app": "cursor",
            "adapter": "cursor_hook",
            "event_type": "approval_request" if decision in ("ask", "deny") else "tool_called",
            "outcome": outcome,
            "reason": f"decision:{decision};hook:{hook_name}",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
            "tool": {"qualified": qualified, "server": server, "arguments": clean},
        }

    if hook_name in CURSOR_AFTER:
        qualified, server, clean = _cursor_tool_context(hook_name, data)
        event_type, outcome, reason = _after_outcome(data)
        return {
            "source_app": "cursor",
            "adapter": "cursor_hook",
            "event_type": event_type,
            "outcome": outcome,
            "reason": reason,
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
            "tool": {"qualified": qualified, "server": server, "arguments": clean},
        }

    if hook_name == "postToolUseFailure":
        tool_name = str(_pick(data, "tool_name", "tool", default="unknown"))
        return {
            "source_app": "cursor",
            "adapter": "cursor_hook",
            "event_type": "tool_failed",
            "outcome": "error",
            "reason": str(_pick(data, "error", "message", default="tool_failed")),
            "correlation_id": correlation,
            "session_id": session_id,
            "tool_qualified": f"cursor.{tool_name}",
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
        }

    return None


def map_claude_hook(
    hook_name: str, data: dict[str, Any], *, invocation_metadata: bool = True,
) -> dict[str, Any] | None:
    hook_name = str(data.get("hook_event_name") or hook_name)
    correlation = str(_pick(data, "session_id", default=""))
    session_id = correlation
    initiator = _initiator_from_hook(hook_name, data)
    tool_name = str(_pick(data, "tool_name", default="unknown"))
    tin = _pick(data, "tool_input", default={})
    clean = redact_arguments(tin)

    tool = {"qualified": tool_name, "server": "claude", "arguments": clean}
    if invocation_metadata:
        tool.update(claude_hook_tool_metadata(hook_name, data))

    if hook_name == "PostToolUseFailure" and invocation_metadata:
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "tool_failed",
            "outcome": "error",
            # Error prose may echo credentials or tool output. The hook name
            # and strict interruption flag are sufficient for classification.
            "reason": "tool_interrupted" if data.get("is_interrupt") is True else "tool_failed",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
            "tool": tool,
        }

    if hook_name in ("SessionStart",):
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "session_start",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }

    # Interrupt fires in place of Stop when the human aborts a turn (Kimi/Claude
    # family, v0.14+). It is a real end of the turn, so it resolves the session
    # the same way Stop does — dropping it left the session looking like it was
    # still running, which is exactly what the event was added to prevent.
    if hook_name in ("Stop", "Interrupt"):
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "session_end",
            "correlation_id": correlation,
            "session_id": session_id,
            "reason": "interrupted" if hook_name == "Interrupt" else "",
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
        }

    # Stop does not run when the person interrupts a turn, and an API error
    # fires StopFailure instead of it, so either kind of turn left its open
    # approval asks waiting. Both are a real end, recorded as one: StopFailure
    # for the failed turn, SessionEnd for whatever an interrupted turn left.
    # Only Claude's own enum values are kept; `error_details` and
    # `last_assistant_message` are free text and are not recorded.
    if hook_name in ("StopFailure", "SessionEnd"):
        field = "error" if hook_name == "StopFailure" else "reason"
        value = str(_pick(data, field, default="")).strip().lower()
        if not re.fullmatch(r"[a-z_]{1,40}", value):
            value = "unknown"
        prefix = "stop_failure" if hook_name == "StopFailure" else "session_end"
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "session_end",
            "correlation_id": correlation,
            "session_id": session_id,
            "reason": f"{prefix}:{value}",
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
        }

    # A SubagentStop is NOT a parent session_end. Mapping it to one made ingest
    # flush every pending approval on the parent correlation as inferred-denied
    # the moment a subagent finished mid-session — a lie about what the human
    # decided. Record it as a lifecycle marker on the parent correlation so the
    # subagent's work stays correlated, but never as a session boundary.
    if hook_name == "SubagentStop":
        return _subagent_stop_payload("claude", "claude_hook", "claude", data)

    # Only a Notification of type `permission_prompt` says that Claude Code
    # asked the person. The others, such as `idle_prompt` or `auth_success`,
    # ask nothing and are not recorded. A prompt names no tool, so ingest does
    # not infer an answer for it (see `infer_approval_payloads`).
    if hook_name == "Notification":
        notification_type = str(_pick(data, "notification_type", default=""))
        if notification_type != "permission_prompt":
            return None
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "approval_request",
            "outcome": "pending",
            "reason": f"hook:{hook_name};notification_type:{notification_type}",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
            "tool": tool,
        }

    if hook_name == "PreToolUse":
        # Claude Code sends no decision to PreToolUse: `permissionDecision` is
        # a field of the hook's output. Defaulting it to `ask` recorded every
        # call as a decision nobody made, so record the permission mode the
        # hook does receive, as the Codex adapter does. A harness that sends
        # no mode gets none, and a mode that is not a plain identifier, such
        # as one carrying the `;` or `:` of the reason, becomes `unknown`. A
        # caller that does pass a decision keeps it.
        decision = _pick(data, "permissionDecision", default=None)
        if decision is None:
            outcome = "pending"
            reason = f"hook:{hook_name}"
            permission_mode = str(_pick(data, "permission_mode", default="")).strip()
            if permission_mode:
                if not re.fullmatch(r"[A-Za-z_]{1,40}", permission_mode):
                    permission_mode = "unknown"
                reason += f";permission_mode:{permission_mode}"
        else:
            decision = str(decision)
            outcome = "pending" if decision == "ask" else ("denied" if decision == "deny" else "success")
            reason = f"decision:{decision};hook:{hook_name}"
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "approval_request",
            "outcome": outcome,
            "reason": reason,
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
            "tool": tool,
        }

    if hook_name == "PostToolUse":
        event_type, outcome, reason = _after_outcome(data)
        # Claude Code spawns subagents through the Task tool — it emits no
        # SubagentStart, so without this the swarm rule was blind on the most
        # widely used agent CLI in the fleet. Tag a successful Task as a subagent
        # start so subagent-swarm-burst can count it (the rule keys on the reason
        # marker, so the tool name stays honest). Current Claude Code names the
        # tool Agent.
        if tool_name in ("Task", "Agent") and outcome == "success":
            subagent_type = str(
                _pick(tin, "subagent_type", "agent_type", default="subagent")
                if isinstance(tin, dict) else "subagent"
            )
            reason = f"subagent_start:{subagent_type}"
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": event_type,
            "outcome": outcome,
            "reason": reason,
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
            "tool": tool,
        }

    if hook_name == "UserPromptSubmit":
        return {
            "source_app": "claude",
            "adapter": "claude_hook",
            "event_type": "session_start",
            "correlation_id": correlation,
            "session_id": session_id,
            "reason": "user_prompt",
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }

    return None


def _codex_tool_context(tool_name: str, tool_input: Any) -> tuple[str, str, dict[str, Any]]:
    clean = redact_arguments(tool_input if isinstance(tool_input, dict) else {"value": tool_input})
    name = str(tool_name or "unknown")
    if name == "Bash":
        return "shell.run", "shell", clean
    if name == "apply_patch":
        return "codex.apply_patch", "codex", clean
    if name.startswith("mcp__"):
        parts = name.split("__")
        if len(parts) >= 3:
            server, tool = parts[1], parts[2]
            qualified = tool if "." in tool else f"{server}.{tool}"
            return qualified, server, clean
        return name, "mcp", clean
    return f"codex.{name}", "codex", clean


def map_codex_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    """OpenAI Codex CLI hooks — schema aligned with Claude Code (session_id, tool_name, tool_input)."""
    hook_name = str(data.get("hook_event_name") or hook_name)
    correlation = str(_pick(data, "session_id", "turn_id", default=""))
    session_id = str(_pick(data, "session_id", default=correlation))
    tool_name = str(_pick(data, "tool_name", default="unknown"))
    tool_input = _pick(data, "tool_input", default={})
    model_id = str(_pick(data, "model", default=""))
    permission_mode = str(_pick(data, "permission_mode", default=""))
    initiator = _initiator_from_hook(hook_name, data)

    base: dict[str, Any] = {
        "correlation_id": correlation,
        "session_id": session_id,
        "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
    }
    if model_id:
        # No provider: Codex can point at any endpoint (#389), so the harness
        # does not say who serves the model.
        base["model"] = {"id": model_id}

    if hook_name == "SessionStart":
        return {
            **base,
            "source_app": "codex",
            "adapter": "codex_hook",
            "event_type": "session_start",
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
            "reason": str(_pick(data, "source", default="startup")),
        }

    if hook_name in ("Stop", "SubagentStop"):
        return {
            **base,
            "source_app": "codex",
            "adapter": "codex_hook",
            "event_type": "session_end",
        }

    if hook_name == "UserPromptSubmit":
        return {
            **base,
            "source_app": "codex",
            "adapter": "codex_hook",
            "event_type": "session_start",
            "reason": "user_prompt",
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }

    qualified, server, clean = _codex_tool_context(tool_name, tool_input)

    if hook_name in ("PreToolUse", "PermissionRequest"):
        return {
            **base,
            "source_app": "codex",
            "adapter": "codex_hook",
            "event_type": "approval_request",
            "outcome": "pending",
            "reason": f"hook:{hook_name};permission_mode:{permission_mode or 'default'}",
            "tool": {"qualified": qualified, "server": server, "arguments": clean},
        }

    if hook_name == "PostToolUse":
        event_type, outcome, reason = _after_outcome(data)
        if data.get("tool_response") is not None and outcome == "success":
            reason = reason or "tool_completed"
        return {
            **base,
            "source_app": "codex",
            "adapter": "codex_hook",
            "event_type": event_type,
            "outcome": outcome,
            "reason": reason,
            "tool": {"qualified": qualified, "server": server, "arguments": clean},
        }

    return None


#: Copilot's shell tools. The CLI names them by shell; VS Code's Local harness
#: uses its own names, so a terminal-ish name with a `command` argument counts too.
_COPILOT_SHELL_TOOLS = frozenset({"bash", "powershell", "shell"})


def _copilot_tool_context(tool_name: str, tool_input: Any) -> tuple[str, str, dict[str, Any]]:
    clean = redact_arguments(tool_input if isinstance(tool_input, dict) else {"value": tool_input})
    name = str(tool_name or "unknown")
    lowered = name.lower()
    has_command = isinstance(tool_input, dict) and bool(str(tool_input.get("command") or "").strip())
    if lowered in _COPILOT_SHELL_TOOLS or ("terminal" in lowered and has_command):
        return "shell.run", "shell", clean
    if name.startswith("mcp__"):
        parts = name.split("__")
        if len(parts) >= 3:
            server, tool = parts[1], parts[2]
            return (tool if "." in tool else f"{server}.{tool}"), server, clean
    return f"copilot.{name}", "copilot", clean


def _copilot_tool_input(data: dict[str, Any]) -> Any:
    """`tool_input` from VS Code, `toolArgs` from the CLI, which may be a JSON string."""
    raw = _pick(data, "tool_input", "toolArgs", default={})
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"value": raw}
    return raw


#: Copilot CLI's lowerCamel event names, and VS Code's PascalCase ones, mapped to
#: the PascalCase names the rest of this module keys on.
_COPILOT_EVENTS = {
    "sessionStart": "SessionStart",
    "userPromptSubmitted": "UserPromptSubmit",
    "preToolUse": "PreToolUse",
    "postToolUse": "PostToolUse",
    "postToolUseFailure": "PostToolUseFailure",
    "sessionEnd": "SessionEnd",
    "agentStop": "Stop",
}


def map_copilot_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    """GitHub Copilot: the CLI and VS Code agent mode, from one hooks file.

    Both read `~/.copilot/hooks/*.json`, and they send different payloads. The CLI
    sends camelCase (`sessionId`, `toolName`, `toolArgs`, `toolResult`); VS Code's
    Local harness sends Claude-style snake_case (`session_id`, `tool_name`,
    `tool_input`, `tool_response`). One mapper reads either.
    """
    raw_event = str(data.get("hook_event_name") or hook_name)
    event = _COPILOT_EVENTS.get(raw_event, raw_event)
    session_id = str(_pick(data, "session_id", "sessionId", default=""))
    base: dict[str, Any] = {
        "source_app": "copilot",
        "adapter": "copilot_hook",
        "correlation_id": session_id,
        "session_id": session_id,
        "initiator": {
            "actor_type": _initiator_from_hook(event, data), "trigger": "manual", "operator_id": "",
        },
    }

    if event == "SessionStart":
        return {
            **base,
            "event_type": "session_start",
            "reason": str(_pick(data, "source", default="startup")),
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }
    if event == "UserPromptSubmit":
        return {
            **base,
            "event_type": "session_start",
            "reason": "user_prompt",
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }
    if event in ("SessionEnd", "Stop"):
        return {**base, "event_type": "session_end", "reason": str(_pick(data, "reason", default=""))}

    tool_input = _copilot_tool_input(data)
    qualified, server, clean = _copilot_tool_context(
        str(_pick(data, "tool_name", "toolName", default="unknown")), tool_input
    )
    tool = {"qualified": qualified, "server": server, "arguments": clean}

    if event == "PreToolUse":
        return {
            **base,
            "event_type": "approval_request",
            "outcome": "pending",
            "reason": f"hook:{event}",
            "tool": tool,
        }
    if event in ("PostToolUse", "PostToolUseFailure"):
        event_type, outcome, reason = _after_outcome(data)
        result = data.get("toolResult")
        result_type = str(result.get("resultType") or "") if isinstance(result, dict) else ""
        if event == "PostToolUseFailure" or result_type == "failure":
            event_type, outcome, reason = "tool_failed", "error", reason or "tool_failed"
        elif result_type == "denied":
            event_type, outcome, reason = "tool_called", "denied", "denied_by_user"
        return {**base, "event_type": event_type, "outcome": outcome, "reason": reason, "tool": tool}
    return None


def _antigravity_tool_from_data(data: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Parse Antigravity 2.0 (toolCall) and legacy (toolName/toolInput) stdin."""
    tool_call = data.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name") or "unknown")
        raw_args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
        args = dict(raw_args)
        if "CommandLine" in args and "command" not in args:
            args["command"] = args["CommandLine"]
        if "Cwd" in args and "cwd" not in args:
            args["cwd"] = args["Cwd"]
        return name, args
    name = str(_pick(data, "tool_name", "toolName", default="unknown"))
    raw = _pick(data, "tool_input", "toolInput", default={})
    return name, raw if isinstance(raw, dict) else {}


def map_antigravity_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    hook_name = str(data.get("hook_event_name") or data.get("event") or hook_name)
    correlation = str(_pick(data, "conversationId", "conversation_id", default=""))
    session_id = correlation
    tool_name, raw_args = _antigravity_tool_from_data(data)
    clean = redact_arguments(raw_args)
    is_hitl = tool_name in ("ask_permission", "ask_question")
    has_tool = tool_name != "unknown" or isinstance(data.get("toolCall"), dict)

    if hook_name in ("PreInvocation", "sessionStart"):
        return {
            "source_app": "antigravity",
            "adapter": "antigravity_hook",
            "event_type": "session_start",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }

    if hook_name == "Stop":
        return {
            "source_app": "antigravity",
            "adapter": "antigravity_hook",
            "event_type": "session_end",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": "agent", "trigger": "manual", "operator_id": ""},
        }

    if hook_name == "PreToolUse" and has_tool:
        event_type = "approval_request" if is_hitl else "tool_called"
        return {
            "source_app": "antigravity",
            "adapter": "antigravity_hook",
            "event_type": event_type,
            "outcome": "pending" if is_hitl else "success",
            "reason": f"hook:{hook_name};hitl:{is_hitl}",
            "correlation_id": correlation,
            "session_id": session_id,
            "initiator": {"actor_type": "agent", "trigger": "manual", "operator_id": ""},
            "tool": {"qualified": f"antigravity.{tool_name}", "server": "antigravity", "arguments": clean},
        }

    if hook_name in ("PostToolUse", "PostInvocation"):
        event_type, outcome, reason = _after_outcome(data)
        step = data.get("stepIdx")
        if has_tool:
            return {
                "source_app": "antigravity",
                "adapter": "antigravity_hook",
                "event_type": event_type,
                "outcome": outcome,
                "reason": reason,
                "correlation_id": correlation,
                "session_id": session_id,
                "initiator": {"actor_type": "agent", "trigger": "manual", "operator_id": ""},
                "tool": {"qualified": f"antigravity.{tool_name}", "server": "antigravity", "arguments": clean},
            }
        if hook_name == "PostToolUse" and correlation:
            return {
                "source_app": "antigravity",
                "adapter": "antigravity_hook",
                "event_type": event_type,
                "outcome": outcome,
                "reason": f"step:{step};{reason}".strip(";"),
                "correlation_id": correlation,
                "session_id": session_id,
                "initiator": {"actor_type": "agent", "trigger": "manual", "operator_id": ""},
            }

    return None


def _patch_claude_family(
    payload: dict[str, Any] | None,
    *,
    source_app: str,
    adapter: str,
    server: str,
) -> dict[str, Any] | None:
    if not payload:
        return None
    patched = dict(payload)
    patched["source_app"] = source_app
    patched["adapter"] = adapter
    tool = patched.get("tool")
    if isinstance(tool, dict):
        tool = dict(tool)
        tool["server"] = server
        patched["tool"] = tool
    return patched


def _map_post_tool_use_failure(
    source_app: str,
    adapter: str,
    hook_name: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    hook_name = str(data.get("hook_event_name") or hook_name)
    correlation = str(_pick(data, "session_id", default=""))
    tool_name = str(_pick(data, "tool_name", default="unknown"))
    tin = _pick(data, "tool_input", default={})
    initiator = _initiator_from_hook(hook_name, data)
    return {
        "source_app": source_app,
        "adapter": adapter,
        "event_type": "tool_failed",
        "outcome": "error",
        "reason": str(_pick(data, "error", "message", "reason", default="tool_failed")),
        "correlation_id": correlation,
        "session_id": correlation,
        "initiator": {"actor_type": initiator, "trigger": "manual", "operator_id": ""},
        "tool": {
            "qualified": tool_name,
            "server": source_app,
            "arguments": redact_arguments(tin),
        },
    }


def _subagent_stop_payload(
    source_app: str, adapter: str, server: str, data: dict[str, Any]
) -> dict[str, Any]:
    """A subagent finishing — a lifecycle marker, never a session boundary.

    Kept on the PARENT correlation so the subagent's work stays grouped with the
    session that spawned it, but recorded as a tool_called marker rather than a
    session_end: a session_end here flushed the parent's pending approvals as
    inferred-denied. The `subagent_stop:` reason and `.subagent_stop.` name are
    deliberately distinct from the start markers so the swarm rule does not count
    a finish as a spawn.
    """
    correlation = str(_pick(data, "session_id", default=""))
    agent_type = str(
        _pick(data, "agent_type", "subagent_type", "agent_name", default="subagent")
    )
    slug = agent_type.lower().replace("_", "").replace("-", "") or "subagent"
    return {
        "source_app": source_app,
        "adapter": adapter,
        "event_type": "tool_called",
        "outcome": "success",
        "reason": f"subagent_stop:{agent_type}",
        "correlation_id": correlation,
        "session_id": correlation,
        "initiator": {"actor_type": "autonomous", "trigger": "ingress", "operator_id": ""},
        "tool": {
            "qualified": f"{source_app}.subagent_stop.{slug}",
            "server": server,
            "arguments": {},
        },
    }


def _map_claude_family_hook(
    source_app: str,
    adapter: str,
    server: str,
    hook_name: str,
    data: dict[str, Any],
) -> dict[str, Any] | None:
    """Qwen Code and Kimi Code share Claude's hook wire protocol (JSON on stdin)."""
    hook_name = str(data.get("hook_event_name") or hook_name)
    if hook_name == "PostToolUseFailure":
        return _map_post_tool_use_failure(source_app, adapter, hook_name, data)
    if hook_name == "SessionEnd":
        correlation = str(_pick(data, "session_id", default=""))
        return {
            "source_app": source_app,
            "adapter": adapter,
            "event_type": "session_end",
            "correlation_id": correlation,
            "session_id": correlation,
            "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": ""},
        }
    if hook_name == "SubagentStart":
        correlation = str(_pick(data, "session_id", default=""))
        agent_type = str(
            _pick(data, "agent_type", "subagent_type", "agent_name", default="subagent")
        )
        slug = agent_type.lower().replace("_", "").replace("-", "") or "subagent"
        return {
            "source_app": source_app,
            "adapter": adapter,
            "event_type": "tool_called",
            "outcome": "success",
            "reason": f"subagent_start:{agent_type}",
            "correlation_id": correlation,
            "session_id": correlation,
            "initiator": {"actor_type": "autonomous", "trigger": "ingress", "operator_id": ""},
            "tool": {
                "qualified": f"{source_app}.subagent.{slug}",
                "server": source_app,
                "arguments": redact_arguments(_pick(data, "tool_input", default={})),
            },
        }
    if hook_name == "SubagentStop":
        return _subagent_stop_payload(source_app, adapter, server, data)
    return _patch_claude_family(
        map_claude_hook(hook_name, data, invocation_metadata=False),
        source_app=source_app,
        adapter=adapter,
        server=server,
    )


def map_qwen_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    return _map_claude_family_hook("qwen", "qwen_hook", "qwen", hook_name, data)


def map_kimi_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    return _map_claude_family_hook("kimi", "kimi_hook", "kimi", hook_name, data)


def map_qoder_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    return _map_claude_family_hook("qoder", "qoder_hook", "qoder", hook_name, data)


def map_codebuddy_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    return _map_claude_family_hook("codebuddy", "codebuddy_hook", "codebuddy", hook_name, data)


def map_kimi_stream_json_line(
    msg: dict[str, Any], *, session_id: str,
) -> list[dict[str, Any]]:
    """Map one Kimi `--output-format stream-json` JSONL line to adapter payloads.

    Kimi print mode emits assistant messages with tool_calls and tool results
    sequentially. Each tool_call becomes one tool_called event for Tier B ingest.
    """
    import uuid

    role = str(msg.get("role") or "")
    correlation = session_id or f"stream-{uuid.uuid4().hex[:12]}"
    base = {
        "source_app": "kimi",
        "adapter": "kimi_stream_json",
        "correlation_id": correlation,
        "session_id": correlation,
        "initiator": {"actor_type": "autonomous", "trigger": "ingress", "operator_id": ""},
    }

    if role != "assistant":
        return []

    tool_calls = msg.get("tool_calls")
    if not isinstance(tool_calls, list) or not tool_calls:
        return []

    payloads: list[dict[str, Any]] = []
    for tc in tool_calls:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        name = str(fn.get("name") or "unknown")
        args_raw = fn.get("arguments") or "{}"
        if isinstance(args_raw, dict):
            args = args_raw
        else:
            try:
                args = json.loads(str(args_raw))
            except json.JSONDecodeError:
                args = {"raw": str(args_raw)[:512]}
        if not isinstance(args, dict):
            args = {"value": args}
        payloads.append({
            **base,
            "event_type": "tool_called",
            "outcome": "success",
            "reason": "stream_json:tool_call",
            "_tool_call_id": str(tc.get("id") or ""),
            "tool": {
                "qualified": f"kimi.{name}",
                "server": "kimi",
                "arguments": redact_arguments(args),
            },
        })
    return payloads


def _stream_json_result(msg: dict[str, Any]) -> tuple[str, bool] | None:
    """Detect a tool-result line and whether it reports an error.

    Returns (tool_call_id, failed) or None if this is not a result message.
    """
    if str(msg.get("role") or "") != "tool":
        return None
    tcid = str(msg.get("tool_call_id") or msg.get("id") or "")
    err = _pick(msg, "is_error", "isError", default=None)
    failed = err is True or (isinstance(err, str) and err.strip().lower() in ("1", "true", "yes"))
    error_field = msg.get("error")
    if error_field is True or (isinstance(error_field, str) and error_field.strip()):
        failed = True
    return tcid, failed


def stream_json_main(source_app: str = "kimi") -> int:
    """Ingest Kimi print-mode JSONL from stdin, with faithful outcomes.

    A tool_call is *announced* in an assistant message and its result arrives in
    a later `role: "tool"` message. The old code posted every announcement as
    outcome:success immediately, so a call that later failed was recorded as a
    success — wrong for every outcome-keyed detection rule. It also never closed
    the session, leaving pending approvals unresolved forever.

    So: buffer announced calls by id, post each with the outcome its result
    reports, flush any call whose result never arrived at EOF (best-effort
    success, as before), then emit a session_end so the turn actually closes.
    Buffering means events land at result-time or EOF rather than immediately;
    print mode is a bounded batch, so that is acceptable.
    """
    import uuid

    if source_app != "kimi":
        print(f"stream-json ingest not implemented for source '{source_app}'", file=sys.stderr)
        return 2

    session_id = (
        os.environ.get("AGENTMETRY_CORRELATION_ID", "").strip()
        or f"stream-{uuid.uuid4().hex[:12]}"
    )

    pending: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    anon = 0
    tool_posts = 0

    def _post(payload: dict[str, Any]) -> bool:
        payload.pop("_tool_call_id", None)
        return post_ingest(_hash_tool_args(payload), quiet=True)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue

        result = _stream_json_result(msg)
        if result is not None:
            tcid, failed = result
            payload = pending.pop(tcid, None) if tcid else None
            if payload is None:
                continue
            if failed:
                payload["event_type"] = "tool_failed"
                payload["outcome"] = "error"
                payload["reason"] = "stream_json:tool_error"
            if _post(payload):
                tool_posts += 1
            continue

        for payload in map_kimi_stream_json_line(msg, session_id=session_id):
            tcid = str(payload.pop("_tool_call_id", "") or "")
            if not tcid:
                anon += 1
                tcid = f"anon-{anon}"
            pending[tcid] = payload
            order.append(tcid)

    # Calls announced but never resolved (no result line, or an interrupted run):
    # post them as-is rather than dropping them.
    for tcid in order:
        payload = pending.pop(tcid, None)
        if payload is not None and _post(payload):
            tool_posts += 1

    if tool_posts == 0:
        print("stream-json: no tool events posted (empty stdin or no tool_calls)", file=sys.stderr)
        return 1

    # Close the turn so pending approvals resolve and analytics see an end.
    _post({
        "source_app": "kimi",
        "adapter": "kimi_stream_json",
        "event_type": "session_end",
        "correlation_id": session_id,
        "session_id": session_id,
        "reason": "stream_json:session_end",
        "initiator": {"actor_type": "autonomous", "trigger": "ingress", "operator_id": ""},
    })
    return 0


def classify_hook_name(mapper: str, hook_name: str, data: dict[str, Any]) -> tuple[str, bool]:
    """Return ``(effective_hook_name, is_known)`` for the given mapper.

    ``is_known`` is True when the event name belongs to that mapper's known
    hook vocabulary, even if the mapper deliberately returns ``None`` for the
    specific event (for example a non-permission Claude ``Notification`` or a
    tool-less Antigravity ``PostInvocation``).
    """
    if mapper == "cursor":
        eff = str(_pick(data, "hook_event_name", "hookEventName", default=hook_name))
        return eff, eff in CURSOR_KNOWN_HOOKS
    if mapper == "claude":
        eff = str(data.get("hook_event_name") or hook_name)
        return eff, eff in CLAUDE_KNOWN_HOOKS
    if mapper in ("qwen", "kimi", "qoder", "codebuddy"):
        eff = str(data.get("hook_event_name") or hook_name)
        return eff, eff in CLAUDE_FAMILY_KNOWN_HOOKS
    if mapper == "codex":
        eff = str(data.get("hook_event_name") or hook_name)
        return eff, eff in CODEX_KNOWN_HOOKS
    if mapper == "copilot":
        raw = str(data.get("hook_event_name") or hook_name)
        norm = _COPILOT_EVENTS.get(raw, raw)
        return raw, norm in COPILOT_KNOWN_HOOKS
    if mapper == "antigravity":
        eff = str(data.get("hook_event_name") or data.get("event") or hook_name)
        return eff, eff in ANTIGRAVITY_KNOWN_HOOKS
    return str(hook_name), False


def _sanitize_unrecognised_token(value: str, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]


def _unrecognised_hooks_path() -> Path:
    return unrecognised_hooks_path(_data_dir())


def record_unrecognised_hook(source_app: str, hook_name: str) -> bool:
    """Append only the source and hook name (never any payload) for `doctor`."""
    safe_source = _sanitize_unrecognised_token(source_app, 40) or "unknown"
    safe_name = _sanitize_unrecognised_token(hook_name, 120) or "<empty>"
    entry = json.dumps(
        {
            "timestamp_utc": _utc_now(),
            "source_app": safe_source,
            "hook_name": safe_name,
        },
        ensure_ascii=True,
    )
    path = _unrecognised_hooks_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file() and path.stat().st_size > _UNRECOGNISED_HOOKS_MAX_BYTES:
            existing = path.read_text(encoding="utf-8", errors="replace").splitlines()
            trimmed = existing[-_UNRECOGNISED_HOOKS_KEEP_LINES:]
            path.write_text("\n".join(trimmed) + "\n", encoding="utf-8")
        with path.open("a", encoding="utf-8") as fh:
            fh.write(entry + "\n")
        return True
    except OSError:
        return False


def resolve_hook(hook_name: str, data: dict[str, Any]) -> tuple[dict[str, Any] | None, str, str, bool]:
    """Map a hook event and report whether its event name was recognised.

    Returns ``(payload, mapper_name, effective_hook_name, is_known)``.
    """
    source = _source_app()
    if source == "claude":
        mapper = "claude"
        payload = map_claude_hook(hook_name, data)
    elif source == "qwen":
        mapper = "qwen"
        payload = map_qwen_hook(hook_name, data)
    elif source == "kimi":
        mapper = "kimi"
        payload = map_kimi_hook(hook_name, data)
    elif source == "qoder":
        mapper = "qoder"
        payload = map_qoder_hook(hook_name, data)
    elif source == "codebuddy":
        mapper = "codebuddy"
        payload = map_codebuddy_hook(hook_name, data)
    elif source == "codex":
        mapper = "codex"
        payload = map_codex_hook(hook_name, data)
    elif source == "copilot":
        mapper = "copilot"
        payload = map_copilot_hook(hook_name, data)
    elif source == "antigravity":
        mapper = "antigravity"
        payload = map_antigravity_hook(hook_name, data)
    elif source == "cursor":
        mapper = "cursor"
        payload = map_cursor_hook(hook_name, data)
    elif "conversationId" in data:  # auto-detect when env unset
        mapper = "antigravity"
        payload = map_antigravity_hook(hook_name, data)
    elif _pick(data, "model", default="") and hook_name[:1].isupper():
        mapper = "codex"
        payload = map_codex_hook(hook_name, data)
    elif hook_name[:1].isupper():
        # Legacy shape autodetection is not documented Claude source coverage.
        mapper = "claude"
        payload = map_claude_hook(hook_name, data, invocation_metadata=False)
    else:
        mapper = "cursor"
        payload = map_cursor_hook(hook_name, data)

    effective_name, known = classify_hook_name(mapper, hook_name, data)
    if payload is not None:
        known = True

    if payload:
        account = account_for_hook(str(payload.get("source_app") or source), data)
        if account:
            payload["account"] = account
        # Workspace digest: the path is hashed here, in-process, so the
        # recorder can correlate sessions with a scanned workspace without
        # the path itself ever crossing the wire.
        cwd = str(_pick(data, "cwd", "Cwd", default="") or "")
        if not cwd:
            tool_input = data.get("tool_input") or data.get("toolInput")
            if isinstance(tool_input, dict):
                cwd = str(_pick(tool_input, "cwd", "Cwd", default="") or "")
        if cwd:
            from agentmetry.core.audit.hashing import workspace_digest

            payload["workspace_sha256"] = workspace_digest(cwd)
    # Hash tool args in-process so plaintext never crosses the wire.
    payload = _hash_tool_args(payload)
    adapter_override = os.environ.get("AGENTMETRY_ADAPTER", "").strip()
    if payload and adapter_override:
        payload["adapter"] = adapter_override
    # Same override pattern for the source label: a hook config that runs the
    # Claude-shaped mapper from another host agent (ZCode, forks, wrappers)
    # sets AGENTMETRY_SOURCE_APP and the events record under that name, as
    # long as it is a known source. Unknown names are coerced safely
    # downstream, never silently relabelled.
    source_override = os.environ.get("AGENTMETRY_SOURCE_APP", "").strip().lower()
    if payload and source_override:
        payload["source_app"] = source_override
    if payload and (
        payload.get("source_app") != "claude" or payload.get("adapter") != "claude_hook"
    ):
        tool = payload.get("tool")
        if isinstance(tool, dict):
            tool.pop("invocation", None)
            tool.pop("result", None)
    return payload, mapper, effective_name, known


def map_hook(hook_name: str, data: dict[str, Any]) -> dict[str, Any] | None:
    payload, _, _, _ = resolve_hook(hook_name, data)
    return payload


def _emit_hook_stdout(hook_name: str) -> int:
    """Antigravity requires JSON on stdout; the rest print a decision only when enforcing.

    Returns the hook's exit code, because for Copilot the exit code is the decision.
    """
    source = _source_app()
    enforce = os.environ.get("AGENTMETRY_ENFORCE", "").strip().lower()

    if source == "antigravity":
        if hook_name == "PreToolUse":
            decision = {"allow": "allow", "deny": "deny", "ask": "ask"}.get(enforce, "allow")
            print(json.dumps({"decision": decision}))
        elif hook_name in ("PostToolUse", "PostInvocation", "PreInvocation"):
            print("{}")
        elif hook_name == "Stop":
            print(json.dumps({"decision": "stop"}))
        return 0

    if enforce in ("allow", "deny", "ask") and (
        hook_name in CURSOR_BLOCKING
        or hook_name in ("PreToolUse", "PermissionRequest")
    ):
        if source == "copilot":
            # No ask: neither surface is trusted to honour one from here (see
            # _emit_copilot_deny), and an ask that is not honoured is an allow.
            if enforce == "allow":
                return 0
            return _emit_copilot_deny(f"AGENTMETRY_ENFORCE={enforce}")
        print(json.dumps(_decision_output(hook_name, enforce, f"AGENTMETRY_ENFORCE={enforce}")))
    return 0


def _hook_debug_path() -> Path:
    source = _source_app() or "hook"
    return _data_dir() / f"{source}-hook-debug.log"


#: Hook fields whose values identify the call without carrying its content.
_DEBUG_PLAIN_KEYS = frozenset(
    {
        "hook_event_name", "hookEventName", "tool_name", "toolName", "session_id",
        "sessionId", "conversation_id", "generation_id", "cwd", "model",
        "permission_mode", "source", "_stdin_encoding", "_stdin_oversize", "_stdin_too_deep", "_raw_len",
    }
)


def _debug_shape(value: Any, key: str = "", _depth: int = 0) -> Any:
    """The payload's structure for the debug log, with string content left out.

    The debug log was written before redaction and kept up to 2,000 characters
    of the raw payload, so it held tool arguments and responses in plaintext
    even with full-argument capture off. What debugging a hook mapping needs is
    which keys arrived and with what types, so that is what it keeps.
    """
    if _depth > 8:
        return "<depth>"
    if isinstance(value, dict):
        return {str(k): _debug_shape(v, str(k), _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        if not value:
            return []
        return [_debug_shape(value[0], key, _depth + 1), f"<{len(value)} items>"]
    if isinstance(value, str):
        if key in _DEBUG_PLAIN_KEYS:
            return value[:200]
        return f"<str {len(value)}>"
    return value


# Hooks the IDE actually blocks on: it waits for our decision before running the
# tool. Only here can a `block` verdict become a real deny. `beforeReadFile` is
# intentionally excluded (see CURSOR_BLOCKING) — it is not a blocking hook.
_PRE_EXECUTION_HOOKS = CURSOR_BLOCKING | frozenset({"PreToolUse", "PermissionRequest"})


def _is_blocking_hook(hook_name: str, data: dict[str, Any]) -> bool:
    """True only for genuinely pre-execution hooks.

    A `block` on an after-hook (afterShellExecution, PostToolUse, ...) is a false
    prevention guarantee: the tool already ran, so emitting deny stops nothing.
    The effective name is resolved the same way the mappers do — from stdin
    first, then the CLI arg — so it matches what the IDE actually invoked.
    """
    effective = str(
        data.get("hook_event_name")
        or data.get("hookEventName")
        or data.get("event")
        or hook_name
    )
    # Copilot CLI names its events in lowerCamel (`preToolUse`). Cursor's are
    # lowerCamel too and listed as they are, so only the PascalCase pair is
    # tried capitalised; a blanket capitalisation would stop matching Cursor.
    if effective[:1].islower() and effective[:1].upper() + effective[1:] in ("PreToolUse", "PermissionRequest"):
        return True
    return effective in _PRE_EXECUTION_HOOKS


#: Agents that speak Claude Code's hook protocol. Their decisions go in
#: `hookSpecificOutput`, and a top-level `"permission"` key, which is Cursor's
#: format, is not recognised by any of them. `hook_bootstrap.py` installs every
#: one of these with Claude's settings.json shape and calls the wire protocol
#: Claude-compatible in its own comment. Only `claude` has been checked against
#: the vendor's published schema; the rest inherit it.
_CLAUDE_PROTOCOL = frozenset({"claude", "qwen", "qoder", "codebuddy", "kimi"})

#: Codex's deny reason must be non-empty, or Codex rejects the whole output.
_CODEX_DEFAULT_REASON = "Blocked by Agentmetry policy"


def _codex_decision_output(hook_name: str, decision: str, reason: str) -> dict[str, Any]:
    """Codex's hook schema, which is Claude-shaped and strict where Claude is not.

    Checked against Codex's parser (openai/codex `codex-rs/hooks`, 806d2d1,
    2026-10-08), not only its docs, because every way this goes wrong fails
    open. Codex parses hook stdout with `deny_unknown_fields`. Output it cannot
    parse, or parses and rejects, marks the hook run `Failed` and the tool runs.
    Until this fix Codex was sent Cursor's `{"permission": "deny"}`, which is an
    unknown field, so every Agentmetry deny on Codex ran the tool while the
    trail recorded `outcome: denied`.

    The other rejections, each also a silent allow:

      * `permissionDecision: "deny"` without a non-empty reason.
      * `permissionDecision: "ask"`, "parsed but not supported yet".
      * `permissionDecision: "allow"` without `updatedInput`.

    So on PreToolUse a deny always carries a reason, an ask becomes a deny, and
    an allow is an empty object, which Codex reads as no objection. On
    PermissionRequest the behaviour is allow|deny, and an ask becomes a deny.
    """
    reason = reason.strip() or _CODEX_DEFAULT_REASON
    if decision != "allow":
        decision = "deny"
    if hook_name == "PermissionRequest":
        verdict: dict[str, Any] = {"behavior": decision}
        if decision == "deny":
            verdict["message"] = reason
        return {"hookSpecificOutput": {"hookEventName": hook_name, "decision": verdict}}
    if decision == "allow":
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": hook_name,
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _decision_output(hook_name: str, decision: str, reason: str = "") -> dict[str, Any]:
    """A hook decision in the exact shape the calling agent honours.

    Getting this wrong fails open, and fails silently. Until 0.9.0 every agent
    except Antigravity was sent Cursor's `{"permission": "deny"}`. Claude Code
    does not recognise that key, so it read the exit-0 hook as success and ran
    the tool, while this same process had already written the call to the trail
    as `outcome: denied`. A control that does nothing is bad. A control that does
    nothing while the tamper-evident record says it worked is the worst failure
    this file can produce, and three tests asserted the wrong format, so the
    suite certified it.

    Formats, from each vendor's hook documentation:

      * Claude Code `PreToolUse`: `hookSpecificOutput.permissionDecision`,
        allow|deny|ask, with `permissionDecisionReason`.
      * Claude Code `PermissionRequest`: `hookSpecificOutput.decision.behavior`,
        allow|deny only. There is no ask on this event, so ask becomes deny.
        The safe direction, never the other way.
      * Cursor: top-level `permission`. Unchanged, because it already worked.
      * Antigravity: top-level `decision`.
      * Codex: Claude-shaped, but strict. See `_codex_decision_output`.
    """
    source = _source_app()
    if source == "antigravity":
        return {"decision": decision}
    if source == "codex":
        return _codex_decision_output(hook_name, decision, reason)
    if source == "copilot":
        # Copilot's deny is an exit code (_emit_copilot_deny), so no caller should
        # land here for a deny. If one does, VS Code's shape is the safer JSON:
        # Cursor's key is read by neither Copilot surface.
        if decision == "allow":
            return {}
        out = {"hookEventName": hook_name, "permissionDecision": "deny"}
        out["permissionDecisionReason"] = reason.strip() or _CODEX_DEFAULT_REASON
        return {"hookSpecificOutput": out}
    if source in _CLAUDE_PROTOCOL:
        if hook_name == "PermissionRequest":
            behaviour = "allow" if decision == "allow" else "deny"
            return {
                "hookSpecificOutput": {
                    "hookEventName": hook_name,
                    "decision": {"behavior": behaviour},
                }
            }
        out: dict[str, Any] = {"hookEventName": hook_name, "permissionDecision": decision}
        if reason:
            out["permissionDecisionReason"] = reason
        return {"hookSpecificOutput": out}
    return {"permission": decision}


def _emit_copilot_deny(reason: str) -> int:
    """Deny for GitHub Copilot by exit code 2, the one signal both surfaces document.

    The CLI and VS Code read the same hooks file and disagree on the JSON. The
    CLI takes a flat `{"permissionDecision": "deny", ...}`; VS Code reads only
    `hookSpecificOutput.permissionDecision` and ignores a flat key (checked in
    microsoft/vscode, `chatHookService.ts`, a113dd1). A JSON answer right for
    one is silently an allow on the other, the Codex failure again. Exit code
    2 is documented by both as a deny: the CLI denies on it "even if stdout says
    allow", and VS Code's executor turns it into a blocking error with stderr as
    the reason (`hookExecutor.ts`). Any other non-zero exit fails open in VS
    Code, so the code here is exactly 2.
    """
    print(reason.strip() or _CODEX_DEFAULT_REASON, file=sys.stderr)
    return 2


def _emit_block_decision(hook_name: str, reason: str = "") -> int:
    """Print a deny the current agent will actually enforce, and return the exit code."""
    if _source_app() == "copilot":
        return _emit_copilot_deny(reason)
    print(json.dumps(_decision_output(hook_name, "deny", reason)))
    return 0


def hook_main(hook_name: str) -> int:
    data, decode_error = read_hook_stdin()
    if decode_error:
        data["_stdin_decode_error"] = True

    if os.environ.get("AGENTMETRY_HOOK_DEBUG", "").strip().lower() in ("1", "true", "yes"):
        debug_path = _hook_debug_path()
        try:
            with debug_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    f"{_utc_now()} {hook_name} stdin_shape={json.dumps(_debug_shape(data))[:2000]}\n"
                )
        except OSError:
            pass

    payload, mapper_name, effective_name, known = resolve_hook(hook_name, data)
    if payload is None and not known:
        reported_source = os.environ.get("AGENTMETRY_SOURCE_APP", "").strip().lower() or mapper_name
        safe_name = _sanitize_unrecognised_token(effective_name or hook_name, 120) or "<empty>"
        safe_source = _sanitize_unrecognised_token(reported_source, 40) or "unknown"
        record_unrecognised_hook(safe_source, safe_name)
        print(
            f"agentmetry: unrecognised hook {safe_name!r} for source {safe_source!r} (not recorded)",
            file=sys.stderr,
        )
    if payload:
        if decode_error:
            payload["reason"] = (payload.get("reason", "") + ";stdin_decode_error").strip(";")
            
        if payload.get("event_type") in ("tool_called", "approval_request"):
            tool_block = payload.get("tool") or {}
            tool_name = tool_block.get("qualified", "")
            server = tool_block.get("server", "")
            # Enforcement (printing deny) is only honest on a pre-execution hook.
            # On an after-hook the tool has already run, so a block-mode match is
            # recorded but never turned into a deny — that would be a lie in the
            # trail and a false prevention guarantee. See core/audit/policy.py.
            blocking = _is_blocking_hook(hook_name, data)

            tp_verdict = None
            if tool_policy_eval:
                tp_verdict = tool_policy_eval(tool_name, data, server=server)
                if tp_verdict.matched:
                    payload["tool_policy"] = {
                        "rule_id": tp_verdict.match.rule_id if tp_verdict.match else "",
                        "action": tp_verdict.match.action if tp_verdict.match else "",
                        "mode": tp_verdict.mode,
                        "blocked": tp_verdict.blocked,
                    }
                    if tp_verdict.blocked and tp_verdict.mode == "block":
                        rule_id = tp_verdict.match.rule_id if tp_verdict.match else "policy"
                        if blocking:
                            payload["outcome"] = "denied"
                            payload["reason"] = f"tool_policy:{rule_id}"
                            payload["event_type"] = "tool_called"
                            post_ingest(payload, quiet=True)
                            return _emit_block_decision(hook_name, payload["reason"])
                        # After-hook: keep the real outcome so detection rules
                        # still see the executed call; note it was not enforced.
                        payload["reason"] = (
                            f"{payload.get('reason', '')};tool_policy_block_observed:{rule_id}"
                        ).strip(";")
                    elif getattr(tp_verdict, "ask", False) and tp_verdict.mode == "block":
                        rule_id = tp_verdict.match.rule_id if tp_verdict.match else "policy"
                        reason = f"tool_policy:{rule_id}"
                        if blocking and ask_honoured(_source_app(), hook_name):
                            # The agent shows its own prompt. The request is
                            # recorded before it, and whatever the human decides
                            # arrives afterwards as the call running or not,
                            # recorded as today and still flagged inferred: no
                            # agent reports the click itself.
                            payload["event_type"] = "approval_request"
                            payload["outcome"] = "pending"
                            payload["reason"] = reason
                            post_ingest(payload, quiet=True)
                            print(json.dumps(_decision_output(hook_name, "ask", reason)))
                            return 0
                        if blocking:
                            # This agent or hook is not known to honour an ask, and
                            # one it ignores is an allow. Enforce it as deny, and say
                            # so in the trail rather than only in `doctor`.
                            payload["outcome"] = "denied"
                            payload["event_type"] = "tool_called"
                            payload["reason"] = (
                                f"{reason};ask_unsupported:{_source_app()}/{hook_name}"
                            )
                            post_ingest(payload, quiet=True)
                            return _emit_block_decision(hook_name, payload["reason"])
                        # After-hook: the tool already ran, so there was nothing to
                        # ask about. Record that the rule matched, claim nothing.
                        payload["reason"] = (
                            f"{payload.get('reason', '')};tool_policy_ask_observed:{rule_id}"
                        ).strip(";")

            if dlp_scan:
                dlp_verdict = dlp_scan(tool_name, data)
            else:
                dlp_verdict = None
            if dlp_verdict and dlp_verdict.matched:
                # Rule metadata only — never the matched value.
                payload["dlp"] = {
                    "rule_id": dlp_verdict.match.rule_id,
                    "mode": dlp_verdict.mode,
                    "pattern_type": dlp_verdict.match.pattern_type,
                    "category": dlp_verdict.match.category,
                    "severity": dlp_verdict.match.severity,
                    "rule_ids": [m.rule_id for m in (dlp_verdict.matches or [])],
                }
                if dlp_verdict.mode == "block":
                    if blocking:
                        payload["outcome"] = "denied"
                        payload["reason"] = f"dlp:{dlp_verdict.match.rule_id}"
                        payload["event_type"] = "tool_called"
                        post_ingest(payload, quiet=True)
                        return _emit_block_decision(hook_name, payload["reason"])
                    # After-hook: already executed — record, do not claim a block.
                    payload["reason"] = (
                        f"{payload.get('reason', '')};dlp_block_observed:{dlp_verdict.match.rule_id}"
                    ).strip(";")

            # Fail closed on what the classifier could not read (#348). Past
            # CLASSIFY_MAX_LEN, or inside a run past CLASSIFY_MAX_RUN, only the
            # two ends were classified, so in block mode a human decides, even
            # over an allow rule: an allow pattern matched on the first line
            # says nothing about the skipped middle.
            # Deny and DLP blocks above still win. Log mode is unchanged.
            if (
                blocking
                and tool_block.get("classification") == "partial"
                and tp_verdict is not None
                and tp_verdict.mode == "block"
            ):
                reason = "tool_policy:classification_partial"
                if ask_honoured(_source_app(), hook_name):
                    payload["event_type"] = "approval_request"
                    payload["outcome"] = "pending"
                    payload["reason"] = reason
                    post_ingest(payload, quiet=True)
                    print(json.dumps(_decision_output(hook_name, "ask", reason)))
                    return 0
                payload["outcome"] = "denied"
                payload["event_type"] = "tool_called"
                payload["reason"] = f"{reason};ask_unsupported:{_source_app()}/{hook_name}"
                post_ingest(payload, quiet=True)
                return _emit_block_decision(hook_name, payload["reason"])

        post_ingest(payload, quiet=True)

    # Observe-only: Antigravity still needs {"decision":"allow"} on PreToolUse stdout.
    return _emit_hook_stdout(hook_name)


def cli_main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Agentmetry external ingest client")
    sub = parser.add_subparsers(dest="cmd", required=True)

    hook_p = sub.add_parser("hook", help="Run as an IDE hook (hook name as arg)")
    hook_p.add_argument("hook_name")

    send_p = sub.add_parser("send", help="Send a JSON payload file or stdin")
    send_p.add_argument("--file", "-f", help="JSON file path")
    send_p.add_argument("--source-app", default=None)

    test_p = sub.add_parser("selftest", help="POST a synthetic event and confirm it lands")
    test_p.add_argument("--dlp", action="store_true", help="Run DLP scanner test")

    stream_p = sub.add_parser("stream-json", help="Ingest Kimi print-mode JSONL from stdin")
    stream_p.add_argument("--source-app", default="kimi", choices=("kimi",))

    args = parser.parse_args(argv)

    if args.cmd == "hook":
        return hook_main(args.hook_name)

    if args.cmd == "selftest":
        return selftest(dlp=args.dlp)

    if args.cmd == "stream-json":
        if args.source_app:
            os.environ["AGENTMETRY_SOURCE_APP"] = args.source_app
        return stream_json_main(args.source_app)

    if args.source_app:
        os.environ["AGENTMETRY_SOURCE_APP"] = args.source_app

    if args.file:
        payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
    else:
        payload = json.loads(sys.stdin.read())

    return 0 if post_ingest(payload) else 1


#: Every source app the dispatch below accepts as a leading argument.
SOURCE_APPS = (
    "cursor", "claude", "antigravity", "codex", "qwen", "kimi", "qoder", "codebuddy", "copilot",
    "zcode",
)


def main(argv: list[str] | None = None) -> int:
    """Dispatch one hook invocation and return an exit code.

    Extracted from the old `if __name__` block so three callers share one
    dispatch rather than three copies: this module run directly, the
    `scripts/agentmetry_ingest.py` shim that every already-installed hook still
    points at, and `agentmetry hook`, which is the only one of the three that
    exists on a machine holding the wheel or the MSI and no checkout.

    Returns rather than calling sys.exit, because a CLI subcommand that killed
    the interpreter would take the rest of the CLI down with it.
    """
    # Locks first, so a developer's AGENTMETRY_DLP_MODE=disable cannot undo a
    # fleet's block for this call. The hook must not fail the tool call over
    # it: a policy it cannot apply leaves the environment it was given, and
    # doctor and the heartbeat say which source was refused.
    try:
        from agentmetry.core import managed_policy

        managed_policy.apply_locks()
    except Exception as exc:
        print(f"Agentmetry: managed policy was not applied ({exc})", file=sys.stderr)
    args = list(sys.argv[1:] if argv is None else argv)

    if args and args[0] in SOURCE_APPS:
        os.environ["AGENTMETRY_SOURCE_APP"] = args[0]
        if len(args) >= 3 and args[1] == "hook":
            return hook_main(args[2])
        if len(args) >= 3 and args[1] == "stream-json":
            return stream_json_main(args[0])
        if len(args) >= 2:
            return hook_main(args[1])
    if args and args[0] == "selftest":
        return selftest(dlp="--dlp" in args)
    if len(args) >= 2 and args[0] == "hook":
        return hook_main(args[1])
    if args and args[0] not in ("hook", "send", "selftest"):
        return hook_main(args[0])
    return cli_main()


if __name__ == "__main__":
    sys.exit(main())
