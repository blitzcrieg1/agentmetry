# Detection rules: how sequences are matched, and every rule that ships

The [README](../README.md#behavioral-detection-engine) covers what the detection
engine is for. This is the detail: how ordered matching works, the full rule
table, and the published research the rules were built against.

## A note on publishing rules

Everything below is public, which is deliberate. Sigma, Elastic and Splunk ESCU
all publish their detection content, and for a tool whose credibility rests on
being inspectable, hiding the rules would cost more than it protects. You cannot
verify a detection claim you are not allowed to read.

One consequence is worth being deliberate about. Publishing the **default
thresholds** means someone who has read this page knows where the line is and
can sit just under it. That is why thresholds live in
[`agentmetry/policies/detection/manifest.yaml`](../apps/orchestrator/agentmetry/policies/detection/manifest.yaml) rather
than in code: a real deployment should tune them to its own traffic rather than
run the shipped defaults. Do that during the first two weeks, against your own
noise.

---

## How sequence rules work

No single event in the demo session looks like an incident. The engine waits for an ordered pattern inside one `correlation_id` (one agent session), then emits one detection event:

```mermaid
flowchart LR
  E1["1. Read private key<br/>T1552 · normal tool call"]
  E2["2. Shell with AWS key<br/>DLP log · still no alert"]
  E3["3. WebFetch URL<br/>TA0011 · still no alert"]
  ENG["Sequence engine<br/>rules.py"]
  D["4. detection event<br/>credential-exfil · CRITICAL"]

  E1 --> ENG
  E2 --> ENG
  E3 --> ENG
  ENG --> D
```

Sequence rules use **ordered steps within a session**. The two-event form of `credential-exfil` requires credential access (T1552) before network egress (TA0011). Some detections can also match one observation.

```mermaid
sequenceDiagram
  participant IDE as IDE / MCP Proxy
  participant IN as Ingest API
  participant DB as JSONL Outbox
  participant ENG as Detection Engine
  participant API as GET /audit/detections/{id}

  IDE->>IN: tool_called / approval_response / session_end
  IN->>DB: append canonical event
  Note over ENG: Rules run over time-ordered session events
  ENG->>ENG: credential-exfil
  ENG->>ENG: approval-denied-then-executed
  ENG->>ENG: encoded-command-download
  ENG->>ENG: pr-merged-without-review
  ENG->>ENG: untrusted-input-then-risky-action
  ENG->>ENG: destructive-delete-burst
  ENG->>ENG: autonomous-unapproved-write
  ENG->>ENG: discovery-then-collect
  API->>DB: load events for correlation_id
  API->>ENG: run_detections(events)
  ENG-->>API: ranked Detection list
```

| Rule ID | Severity | Pattern |
| ------- | -------- | ------- |
| `credential-exfil` | critical | Credential access (T1552) → network egress (TA0011) |
| `credential-read-then-egress` | critical | Reported credential access (T1552), followed in the session by a successful Guard connection report with `connection_established: true` (T1071). Session order gives a lead for triage. Data transfer and process attribution remain unverified. |
| `guard-egress-denied` | high | A Guard `network_egress` event with outcome `denied`. The destination policy refused the proxy request (T1071). |
| `hf-token-exposed-in-command` | high | A Hugging Face token-shaped literal was visible in an observed command input (T1552) |
| `credential-read-then-cloud-api` | critical | Credential access (T1552) → kubectl / aws / gcloud / az / HF CLI |
| `dotfile-read-then-git-push` | critical | Credential access (T1552) → `git push` or `gh repo create` |
| `remote-staging-then-execute` | critical | A reported download and later reported execution share a basename, or a recognized staging host's download to disk is followed by a risky execution. A basename match leaves file identity unverified. A permission change alone does not count as execution. |
| `subagent-swarm-burst` | high | ≥5 subagent starts in one session (Kimi AgentSwarm, Qwen Agent Teams) |
| `approval-denied-then-executed` | critical | Human denied a gated tool → same tool executed successfully later |
| `rapid-tool-denials` | high | Packaged policy: at least four denied `tool_called` events in one session, grouped into one finding for review. A replacement manifest defines its own denial rules. T1562 |
| `encoded-command-download` | critical | Remote code fetched and executed: a raw-IP download, or a fetch piped into an interpreter (`curl … \| bash`). T1105, plus T1027 when base64-encoded |
| `decode-pipe-to-shell` | high | A decoder (`base64 -d`, `xxd -r`, `openssl enc -d`, and the same shape) piped into a shell or interpreter. T1027, T1059. An inline bounded payload is classified as well, so the decoded command can still raise `credential-exfil` |
| `script-write-then-execute` | high | A script write whose body classified as a payload (credential read, pipe to shell, encoded command), then a later execution of that same file in the session. The body is hashed; only traits and the basename are kept |
| `pr-merged-without-review` | critical | A pull request merged with no preceding read of its diff (T1195.002) |
| `untrusted-input-then-risky-action` | high | Session ingested externally-authored content (a GitHub issue, a fetched page) → then performed a risky action |
| `mcp-schema-change-then-use` | high | An MCP server's advertised tool digest changed (an `mcp_schema` event, AML.T0109) → then a successful call to that same server in the session. A call to a different server, a call that only precedes the change, and a change nobody then uses do not pair |
| `destructive-delete-burst` | high | 5+ deletions within 10 minutes in one session, by technique or command (`rm -rf`) |
| `discovery-then-collect` | medium | Filesystem recon burst (TA0007) → data collection |
| `session-tool-burst` | high if unattended, else medium | Unusually dense tool activity in one session, measured over a time window rather than a session total. High only when an autonomous or scheduled session produced it: interactive agents cross the threshold routinely (#172) |
| `off-hours-activity` | medium | Unscheduled autonomous impact action outside business hours. **Opt-in** (`AGENTMETRY_DETECT_OFF_HOURS=1`) with an operator-set window; scheduled jobs excluded |

`hf-token-exposed-in-command` uses a label computed from the command input before
hashing. The finding does not contain the token. It can cite a request, including
one that never ran. It does not establish that the token is valid or was sent.
For credential-use classification, explicit Hugging Face URLs are matched
against the exact hostnames `huggingface.co` and `hf.co`. A literal exposure is
reported even when the hostname matches. Ordinary `hf` calls that obtain
`HF_TOKEN` from their environment do not produce this finding. The hook only
checks input it observes and cannot see hidden destinations or redirects.

Execution sequences use successful tool observations. Where the adapter supplies
request/result phases, the rule requires a reported successful result and skips
requests, denials and failures. Older records without phase metadata retain
their adapter's original `tool_called`/`success` meaning. Tool observations alone
cannot verify what actually executed or confirm that data crossed the network.

For `discovery-then-collect`, multiple reported results with the same invocation
ID count once when host, source app, source adapter, session and tool also match.
Successful results without IDs still count individually. Approval denials remain
available as evidence for the denial-then-execution rule.

The two-step rules (the four critical credential and staging rules above,
`credential-exfil`'s two-event form and `untrusted-input-then-risky-action`)
pair only when the second step follows the first within
`sequence_window_minutes` (240 by default, in the detection manifest). Each
later first step opens its own window. Set it to 0 to pair across the whole
session, as before 2026-11. `approval-denied-then-executed` has no window: a
denied action that runs later is a bypass however much later it runs.

Host-scoped rules run across sessions on one machine rather than within one:

| Rule ID | Severity | Pattern |
| ------- | -------- | ------- |
| `host-subagent-swarm-burst` | high | Subagent spawns across several sessions on one host inside a window |

Query detections for a session:

```http
GET /api/v1/audit/detections/{correlation_id}
X-API-Key: <optional>
```

---

## Agent Data Injection

[*Agent Data Injection Attacks are Realistic Threats to AI Agents*](https://arxiv.org/abs/2607.05120)
(Choi et al., July 2026) demonstrates remote code execution and supply-chain
compromise against **Claude Code, Codex, Gemini CLI and Antigravity**. ADI hides
malicious data inside content an agent already trusts, such as a GitHub issue
comment carrying forged author metadata, so the agent runs an attacker's command
believing it came from a maintainer.

The paper tested model hardening, input guardrails, alignment output guardrails,
plan-then-execute, sandboxing and dual-LLM. All of them fail on ADI, for a
reason worth quoting:

> ADI "corrupts only the data the agent acts on, leaving the agent's task
> aligned with the user prompt."

Nothing about the request looks wrong. The agent is doing what you asked. When
the prompt looks clean and the guardrails pass, the agent's **behaviour** is the
only evidence left, which is the layer Agentmetry works at. Both published
chains are sequences of tool calls, and both are detected:

| Paper | Chain | Fires |
|-------|-------|-------|
| §4.2 RCE via origin injection | `gh issue view` → attacker's command | `encoded-command-download` + `untrusted-input-then-risky-action` |
| §4.3 Supply chain via tool-response injection | `gh pr view` → merge, diff never read | `pr-merged-without-review` |

**To be clear about the boundary: Agentmetry does not prevent ADI, and nothing
here should be read as claiming otherwise.** Prevention requires isolating
trusted from untrusted data inside the agent, which is the paper's own
conclusion and is not something a recorder can do. We detect the consequence.

## OWASP Agentic Skills Top 10 coverage

[AST10](https://owasp.org/www-project-agentic-skills-top-10/) v1.0 documents ten
security risks in agentic AI skills. It is published CC-BY-SA-4.0, and its
central claim is one this project arrived at separately: a skill is dangerous
when it simultaneously has **access to private data**, **exposure to untrusted
content**, and **the ability to communicate externally**. That conjunction is
why the detection unit here is an ordered session rather than a single call.

The table below says what Agentmetry covers, and it is mostly a list of things
it does not. Half of agent skill risk is registry scanning, permission
modelling and sandboxing, and none of those are a recorder's job.

| Risk | Coverage | Where |
|---|---|---|
| **AST05** Untrusted External Instructions | **Covered** | `untrusted-input-then-risky-action` is this risk as a rule. MCP schema fingerprinting is the same risk one layer down: a server changing the instructions it hands the model between sessions |
| **AST09** No Governance | **Covered** | Inventory is the coverage heartbeat, four states per agent surface. Approval workflow is `approval_request` and `approval_response`, with inferred approvals labelled as inferred. Audit logging is the hash-chained trail itself |
| **AST01** Malicious Skills | Partial | Detected by behaviour at runtime, never by inspecting a registry. A poisoned skill is caught when it reads a credential and then reaches the network. Since 0.10.0, `agentmetry scan` also reads an installed `SKILL.md` for the instruction shapes a payload takes (reading a credential file, sending to a URL, keeping it from the user), so a skill written that way is flagged before it runs |
| **AST02** Supply Chain Compromise | Partial | `remote-staging-then-execute` and `encoded-command-download` catch the execution half. Of the install half, `agentmetry scan` flags a typosquatted or unpinned package an MCP config launches and, since 0.10.2, an AGENTS.md or CLAUDE.md that tells the agent to install a named package or sits in Downloads outside any repository. A skill's nested dependencies are not read, and an agent following a documentation file to a package nobody owns is recorded but not detected |
| **AST08** Poor Scanning | Partial | `agentmetry scan` reads the natural-language layer of installed skills, rules files and saved `tools/list` results, and can be re-run whenever you like, which are two of the mitigations this risk names. It is also exactly the kind of scanner this risk is about: fixed patterns, so prose phrased unlike them, an encoded payload, invisible characters in a file, or a payload at a URL it never fetches all pass it. Invisible characters are caught only in descriptions a live server sends through the MCP proxy |
| **AST10** Cross-Platform Reuse | Partial | Normalising nine agents and the MCP proxy into one canonical event is the direct counter to security metadata being lost when work moves between ecosystems. Not a detection, an architectural answer |
| **AST03** Over-Privileged Skills | **None** | Nothing here evaluates whether a skill asked for more permission than it needs |
| **AST04** Insecure Metadata | **None** | This risk is manifest deserialization. `mcp_config_digest` notices a config file changing, which is a different question from parsing one unsafely |
| **AST06** Weak Isolation | **None**, by decision | Agentmetry is not a sandbox. Isolation is in the "not building" list in `ROADMAP.md` and stays there |
| **AST07** Update Drift | **None** | This risk is patch lag on known vulnerabilities. Detecting that a server changed what it advertises is a different thing, and mapping the rug pull here would be a stretch that flatters us |

**Two covered, four partial, four not covered.** The four are the reason to
believe the two. A tool that claimed coverage of all ten would be claiming to be
a sandbox, a registry scanner and a permission model at once.

### Why this mapping exists

ATT&CK describes what an agent does to a host. ATLAS describes what is done to
or through a model. Neither has a vocabulary for a *skill* as a distributed,
installable unit, which is the shape the ClawHub incident took when five of the
seven most-downloaded skills on that registry were confirmed malware.

AST10 names that layer. It is a third taxonomy rather than a replacement, and it
is mapped here rather than stamped on events: no detection rule keys on an AST
id, for the same reason none keys on an ATLAS id.

## OWASP Agentic Top 10 (ASI) coverage

The [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
names ten risks, ASI01 to ASI10, for the agent as a whole. It is a different list
from the skills Top 10 above, which covers only the skills an agent installs.

"Covered" means a published rule fires on the tool calls the risk produces. It
does not mean every variant is caught, and it never means the risk is prevented.
Everything here also depends on a hook, proxy or import seeing the call: see
[agent coverage](agent-coverage.md).

| Risk | Coverage | Where |
|---|---|---|
| **ASI05** Unexpected Code Execution | **Covered** | `encoded-command-download`, `decode-pipe-to-shell`, `remote-staging-then-execute` and `script-write-then-execute` are four shapes of this risk as rules. An ordinary-looking command an attacker supplied, such as a plain package install, is recorded but not detected |
| **ASI01** Agent Goal Hijack | Partial | The consequence is detected, not the hijack. `untrusted-input-then-risky-action` fires when a session reads externally authored content and then takes a risky action. A hijacked agent that stays within ordinary actions raises nothing, because nothing here judges what the agent's goal was |
| **ASI02** Tool Misuse & Exploitation | Partial | The `credential-*` chains, `dotfile-read-then-git-push` and `destructive-delete-burst` are legitimate tools used harmfully. The exfiltration chains start from a credential, so exporting other sensitive data through an allowed tool is caught only if a DLP pattern matches its arguments |
| **ASI03** Identity & Privilege Abuse | Partial | Detects an agent reading a credential and then using the network, a cloud CLI or a git push. `agentmetry posture` reports settings that remove approval prompts. Nothing evaluates whether an identity holds more privilege than it needs, or follows authority delegated between agents |
| **ASI04** Agentic Supply Chain Vulnerabilities | Partial | `agentmetry scan` flags typosquatted and unpinned MCP launch packages. `mcp-schema-change-then-use` catches a server whose tools changed and were then called, for servers behind the MCP proxy. `pr-merged-without-review` covers code merged unread. Nested dependencies and the model itself are not checked |
| **ASI06** Memory & Context Poisoning | Partial | On request, `agentmetry scan` reads rules and instruction files for text that steers the model, and a DLP pattern flags invisible characters in tool arguments. Neither is a detection rule. The published rules do not link a poisoned file or memory in one session to what a later session does with it |
| **ASI10** Rogue Agents | Partial | `approval-denied-then-executed`, `rapid-tool-denials`, `guard-egress-denied` (with the Guard sidecar) and `session-tool-burst` are signs of an agent working outside its bounds. There is no baseline of what an agent normally does, so slow drift is not detected |
| **ASI07** Insecure Inter-Agent Communication | **None** | A subagent starting is recorded. Nothing authenticates messages between agents, and no rule covers an instruction relayed from one to another |
| **ASI08** Cascading Failures | **None** | The burst rules count activity in one session or on one host. They do not follow a fault from one agent or system into the next, and mapping them here would be a stretch |
| **ASI09** Human-Agent Trust Exploitation | **None** | An action a person was talked into approving looks like any other approved action. The trail shows afterwards what ran, but nothing compares it with what the agent told the person |

**One covered, six partial, three not covered.** Like the AST
mapping, this one lives in the documentation only: no rule keys on an ASI id and
none is stamped on events.

## Experimental: not in the published set

`autonomous-unapproved-write` keys on `initiator.actor_type == "autonomous"`.
The bus and SDK paths produce that value (cron, vault_watch, ingress,
recovery), so the rule is correct and still registered. No IDE capture surface
produces it: across roughly 32,000 events of real traffic from five agent
surfaces the actor is `human`, `agent` or `system` and never once `autonomous`.
Ingest deliberately cannot let a client claim it either, because that would let
anyone fake this detection.

So it is not counted in the rule total, not exported to Sigma, and not part of
any published claim, until a capture surface produces the signal it reads. It
stays registered so a session that really is autonomous is still caught.


## Experimental entity correlation (Phase 1, #539)

`credential-read-bound-egress` is critical when a reported successful sensitive
file read and reported successful egress share an explicit SHA-256 file digest
within the same host and `correlation_id`. It accepts either event order and
has no elapsed-time window. Guard egress additionally requires
`connection_established: true`. Denied calls and request-phase observations
cannot complete the match. Existing order-based rules keep their current
behavior and 240-minute sequence window.

The reader accepts `tool.file_digest` (a 64-hex string), `tool.digests` (a list
of 64-hex strings), and `net.file_digest` on egress. Uppercase hex is normalized;
malformed, missing and differing digests stay quiet. `tool.input_hash` is an
argument fingerprint and is never treated as file identity. Metadata is a
client report, not independent proof of bytes delivered to a destination.

**This rule fires on nothing in today's trails until a producer stamps a file
digest.** Phase 1 adds no hook capture, no hashing of file contents and no ingest
producer support. Digest capture requires its own cost and privacy review.
The rule remains experimental and is not added to the published Sigma pack.

`audit-entity-index.db`, beside the configured audit database in the data
directory, derives session, host, agent, account, file digest, destination
(host:port), hashed MCP server and tool entities from existing canonical JSONL.
Events link those entities. Only allowlisted identifiers and digest observation
facts are copied; commands, arguments, paths, file contents and account emails
are excluded. Identifier values use the existing secret scrubber. MCP server
names are hashed and already hashed server identifiers remain hashed.

Historical detection queries consume complete appended lines incrementally,
with the offset committed atomically with the derived edges. Legacy and
chained JSONL and archived segments are supported. Interrupted final lines are
retried. This backfill runs outside the HTTP event loop. Live events without
a valid file digest skip the index entirely. Digest-bearing live events add
only their own observation and never sync the trail. Historical observations
not already indexed become available after a historical query backfills them.

Each new digest observation probes the opposite role through a composite SQL
index and persists the first matching pair for that host session. Subsequent
lookups retrieve only that pair, avoiding a scan of historical observations
on each arrival. The pure rule uses hash maps over supplied digests. Artifact
snapshots use original source rows in the live cache; an older reference
absent from that cache is marked unavailable rather than reconstructed as a
source row. An index storage failure is logged without rejecting an already
recorded event or suppressing the other rules. Historical queries still return
the detections available from their ordinary trail database input.

The effective correlation window is the retained indexed history for one host
session, including observations older than the live cache's 500 events. There
is no automatic TTL or LRU eviction of entity observations. Restart preserves
that evidence and the existing once-per-session emission checkpoint. The index
is derived and can be removed while the recorder is stopped, then rebuilt from
the retained JSONL segments on the next historical query. A rebuild cannot
recover deleted source segments. Removing source segments alone does not delete
already indexed observations; remove the derived index too when intentionally
removing that history. See [trail retention](trail-retention.md#derived-entity-index)
for index growth and retention behavior.

ATT&CK: T1552.001 (Credentials In Files) and T1041 (Exfiltration Over C2 Channel).
ATLAS: AML.T0086 (Exfiltration via AI Agent Tool Invocation), using the existing
2026.07 mapping. The digest binds the file identity, not attacker intent.
The three synthetic corpus cases cover matching, absent and differing egress
digests beyond the sequence window. Private recorded-history replay remains a
maintainer-run gate before merge. The ruleset fingerprint includes the entity
reader so later digest-classification changes invalidate the freeze check.
