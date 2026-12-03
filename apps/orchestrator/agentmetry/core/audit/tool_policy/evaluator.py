import fnmatch
import json
import logging
import re
from collections.abc import Sequence
from typing import Any

from .loader import load_tool_policy
from .models import ToolPolicyMatch, ToolPolicyRule, ToolPolicyVerdict
from .shell_writes import literal_write_targets
# Not core.config, for the same reason as the DLP scanner (#171).
from ..policy_settings import policy_settings

logger = logging.getLogger(__name__)

_POLICY: tuple[list[ToolPolicyRule], str] | None = None


def reset_policy() -> None:
    """Clear cached policy (tests / live reload)."""
    global _POLICY
    _POLICY = None


def _init_policy() -> tuple[list[ToolPolicyRule], str]:
    global _POLICY
    if _POLICY is None:
        _POLICY = load_tool_policy(policy_settings().tool_policy_path)
    return _POLICY


def _norm(name: str) -> str:
    return name.lower().replace("_", "").replace("-", "")


def _tool_matches(pattern: str, qualified: str) -> bool:
    q = qualified.lower()
    p = pattern.lower()
    if fnmatch.fnmatch(q, p):
        return True
    short = q.split(".")[-1] if "." in q else q
    return fnmatch.fnmatch(short, p) or fnmatch.fnmatch(_norm(short), _norm(p))


_COMMAND_KEYS = ("command", "cmd", "script", "CommandLine")
# Mirrors _SCRIPT_PATH_KEYS in hooks/ingest.py, so a policy can target a file
# path (agent config, hooks) and not only a shell string. The hook already read
# `target_file` and `filePath` as paths and this list did not, so a write
# carrying its path under either gave a deny rule no string at all and,
# failing closed, was blocked whatever its path.
_PATH_KEYS = (
    "path", "filepath", "file_path", "filePath", "AbsolutePath",
    "TargetFile", "target_path", "target_file",
)


def _nested_arg_containers(hook_data: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """Every dict an IDE may hide tool arguments in, plus a raw string fallback.

    Cursor shell hooks put `command` at the top level, but Claude and Codex nest
    it under `tool_input` and Antigravity under `toolCall.args`. Without those,
    a `command_pattern` rule matched nothing on three of the four supported IDEs
    — the shipped block_shell_rm rule was Cursor-only in practice. Copilot CLI
    sends `toolArgs`, and the same gap would have opened again for it.
    """
    containers: list[dict[str, Any]] = []
    raw = ""
    for key in ("arguments", "args", "input", "tool_input", "toolInput", "toolArgs"):
        val = hook_data.get(key)
        if isinstance(val, str):
            try:
                val = json.loads(val)
            except json.JSONDecodeError:
                raw = raw or val
                continue
        if isinstance(val, dict):
            containers.append(val)
    tool_call = hook_data.get("toolCall")
    if isinstance(tool_call, dict) and isinstance(tool_call.get("args"), dict):
        containers.append(tool_call["args"])
    return containers, raw


def _deep_command_values(node: Any, depth: int = 0, budget: list[int] | None = None) -> list[str]:
    """Bounded recursive scan for command-shaped strings at any nesting depth.

    An agent controls the hook JSON, and hiding `command` three levels down
    used to yield an empty extraction, which made every command_pattern deny
    rule miss. Depth and node budget keep a hostile payload from turning this
    into a traversal cost.
    """
    if budget is None:
        budget = [2000]
    found: list[str] = []
    if depth > 4 or budget[0] <= 0:
        return found
    if isinstance(node, dict):
        for key, val in node.items():
            budget[0] -= 1
            if budget[0] <= 0:
                break
            if key in (*_COMMAND_KEYS, "value") and val is not None and str(val).strip():
                found.append(str(val))
            found.extend(_deep_command_values(val, depth + 1, budget))
    elif isinstance(node, (list, tuple)):
        for item in node:
            budget[0] -= 1
            if budget[0] <= 0:
                break
            found.extend(_deep_command_values(item, depth + 1, budget))
    return found


def _candidates(hook_data: dict[str, Any] | str, qualified: str = "") -> list[str]:
    """Every string a rule may need to see, most command-like first.

    A deny rule is judged on all of them. Judging it on the first one alone
    let one extra argument stand in front of the real target: an MCP
    write_file to .claude/settings.json carrying a nested {"value": "x"} was
    judged on "x", so the config-write rule never saw the path.
    """
    if isinstance(hook_data, str):
        return [hook_data] if hook_data.strip() else []
    if not isinstance(hook_data, dict):
        return []

    nested, raw = _nested_arg_containers(hook_data)
    found: list[str] = []

    def add(val: Any) -> None:
        if val is None:
            return
        text = str(val)
        if text.strip() and text not in found:
            found.append(text)

    for key in _COMMAND_KEYS:
        add(hook_data.get(key))
    for container in nested:
        for key in (*_COMMAND_KEYS, "value"):
            add(container.get(key))
    # Any deeper nesting ({"tool_input": {"args": {"command": ...}}}) — the
    # shape an agent chooses when it wants the rule not to see the command.
    for val in _deep_command_values(hook_data):
        add(val)
    add(raw)

    q = (qualified or "").lower()
    if q.endswith(".run_command") or q in ("bash", "shell.run", "shell"):
        add(hook_data.get("value"))
    # Codex's apply_patch carries its target paths inside the patch text, not
    # under a path key, so a config-write rule needs the patch itself.
    if q.endswith("apply_patch"):
        for container in (hook_data, *nested):
            for key in ("patch", "input"):
                val = container.get(key)
                if isinstance(val, str):
                    add(val)

    # Paths: lets a rule deny writes to agent-execution config.
    for container in (hook_data, *nested):
        for key in _PATH_KEYS:
            add(container.get(key))
    return found


def _extract_command(hook_data: dict[str, Any] | str, qualified: str = "") -> str:
    """The primary string of a call: the one an allow rule is judged on."""
    found = _candidates(hook_data, qualified)
    return found[0] if found else ""


def _server_matches(rule: ToolPolicyRule, server: str) -> bool:
    if not rule.servers:
        return True
    if not server:
        return False
    s = server.lower()
    return any(fnmatch.fnmatch(s, pat.lower()) for pat in rule.servers)


def _text_matches(rule: ToolPolicyRule, text: str) -> bool:
    try:
        if rule.shell_write_pattern:
            # No literal write target means a read or a mention, which this
            # rule does not cover — only a matched write target counts.
            if not any(re.search(rule.shell_write_pattern, target)
                       for target in literal_write_targets(text)):
                return False
        if rule.command_pattern and not re.search(rule.command_pattern, text):
            return False
    except re.error as exc:
        logger.warning("[tool_policy] invalid regex for rule %s: %s", rule.id, exc)
        return False
    return True


def _rule_matches(
    rule: ToolPolicyRule,
    qualified: str,
    server: str,
    command: str,
    candidates: Sequence[str] | None = None,
) -> bool:
    if not rule.id or not rule.tools:
        return False
    if not any(_tool_matches(pat, qualified) for pat in rule.tools):
        return False
    if not _server_matches(rule, server):
        return False
    if not (rule.command_pattern or rule.shell_write_pattern):
        return True

    primary = [command] if command else []
    if candidates is None:
        candidates = primary
    # Deny and ask match when any string the call carries matches, so an
    # extra argument cannot hide the real one. An allow rule is judged on the
    # primary string only, so an extra argument cannot talk a call into one.
    texts = list(candidates) if rule.action in ("deny", "ask") else primary

    if not texts:
        # Fail closed for a deny rule that inspects the command: a call that
        # carries no string at all is not evidence the pattern is absent. A
        # write-target rule needs a literal target, so an empty call is not
        # one, and an allow rule still requires its pattern, so a typo'd
        # allow cannot pass.
        return rule.action == "deny" and bool(rule.command_pattern) and not rule.shell_write_pattern
    return any(_text_matches(rule, text) for text in texts)


def evaluate(
    tool_qualified: str,
    hook_data: dict[str, Any] | str,
    *,
    server: str = "",
    mode: str | None = None,
) -> ToolPolicyVerdict:
    """Evaluate tool allow/deny policy. Runs on plaintext hook data before hashing."""
    if mode is None:
        mode = policy_settings().tool_policy_mode
    if mode == "disable":
        return ToolPolicyVerdict(matched=False, blocked=False, mode=mode)

    rules, default_action = _init_policy()
    if not rules and default_action == "allow":
        return ToolPolicyVerdict(matched=False, blocked=False, mode=mode)

    candidates = _candidates(hook_data, tool_qualified)
    command = candidates[0] if candidates else ""
    deny_hits: list[ToolPolicyRule] = []
    ask_hits: list[ToolPolicyRule] = []
    allow_hits: list[ToolPolicyRule] = []

    for rule in rules:
        if _rule_matches(rule, tool_qualified, server, command, candidates):
            if rule.action == "deny":
                deny_hits.append(rule)
            elif rule.action == "ask":
                ask_hits.append(rule)
            else:
                allow_hits.append(rule)

    # Most restrictive wins: deny, then ask, then allow. A specific ask rule
    # still prompts when a broader allow also matches, which is the point of
    # writing one.
    if deny_hits:
        hit = deny_hits[0]
        return ToolPolicyVerdict(
            matched=True,
            blocked=True,
            mode=mode,
            match=ToolPolicyMatch(rule_id=hit.id, action="deny"),
        )
    if ask_hits:
        hit = ask_hits[0]
        return ToolPolicyVerdict(
            matched=True,
            blocked=False,
            mode=mode,
            match=ToolPolicyMatch(rule_id=hit.id, action="ask"),
            ask=True,
        )

    if default_action == "allow":
        return ToolPolicyVerdict(matched=False, blocked=False, mode=mode)

    # Default deny: only an allow rule lets the call through.
    if allow_hits:
        hit = allow_hits[0]
        return ToolPolicyVerdict(
            matched=True,
            blocked=False,
            mode=mode,
            match=ToolPolicyMatch(rule_id=hit.id, action="allow"),
        )
    return ToolPolicyVerdict(
        matched=True,
        blocked=True,
        mode=mode,
        match=ToolPolicyMatch(rule_id="default_deny", action="deny"),
    )
