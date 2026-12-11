# Agentmetry event schema (v1.5.0)

Canonical JSON events for IDE hook capture and MCP audit. The orchestrator writes these to:

- **SQLite index** — `apps/orchestrator/data/audit.db` (query backend)
- **JSONL forward file** — `apps/orchestrator/data/audit-forward.jsonl` (SIEM/homelab ingest)

Disable JSONL export: `AGENTMETRY_AUDIT_EXPORT_ENABLED=0`

Set operator identity for multi-user SIEM queries: `AGENTMETRY_OPERATOR_ID=dev_01`

Set fleet scope for org-level SIEM queries: `AGENTMETRY_FLEET_ID=consulting-pilot`

Account email capture is off by default. Set `AGENTMETRY_LOG_ACCOUNT_EMAIL=1`
only when the privacy review permits retaining the full address. The default
stores the account domain only.

### Forward sinks

| Env | Default | Description |
|-----|---------|-------------|
| `AGENTMETRY_AUDIT_SINK` | `file` | `file`, `webhook`, `both`, `elastic`, `splunk`, `chronicle`, `sentinel`, `all`, or a comma-separated list. `all` is file, webhook, elastic, splunk, chronicle, and sentinel. Microsoft Sentinel has not yet run against a live workspace. |
| `AGENTMETRY_AUDIT_EXPORT_PATH` | `data/audit-forward.jsonl` | Append-only canonical JSONL |
| `AGENTMETRY_AUDIT_WEBHOOK_URL` | *(empty)* | Generic JSON POST |
| `AGENTMETRY_AUDIT_ELASTIC_URL` | *(empty)* | Elasticsearch cluster URL |
| `AGENTMETRY_AUDIT_ELASTIC_INDEX` | `logs-agentmetry` | Target index |
| `AGENTMETRY_ELASTIC_API_KEY` | *(empty)* | API key `id:secret` |
| `AGENTMETRY_AUDIT_SPLUNK_HEC_URL` | *(empty)* | Splunk HEC base URL |
| `AGENTMETRY_SPLUNK_HEC_TOKEN` | *(empty)* | HEC token |
| `AGENTMETRY_AUDIT_WEBHOOK_FORMAT` | `canonical` | `cloudevents` wraps the same record in a CloudEvents v1.0 envelope. `batch` posts `{"events": [...]}` |
| `AGENTMETRY_CHRONICLE_CUSTOMER_ID` | *(empty)* | Google SecOps. See [google-secops.md](integrations/google-secops.md) |
| `AGENTMETRY_AUDIT_SENTINEL_ENDPOINT` | *(empty)* | Microsoft Sentinel. Not yet run against a live workspace. See [sentinel.md](integrations/sentinel.md) |

Example enterprise multi-sink:

```text
AGENTMETRY_AUDIT_SINK=file,elastic,splunk
AGENTMETRY_OPERATOR_ID=dev_01
AGENTMETRY_AUDIT_ELASTIC_URL=https://elastic.example:9200
AGENTMETRY_ELASTIC_API_KEY=id:secret
AGENTMETRY_AUDIT_SPLUNK_HEC_URL=https://splunk.example:8088
AGENTMETRY_SPLUNK_HEC_TOKEN=...
```

## Bus topic → canonical action

| Bus topic | `action.type` | Default `action.outcome` |
|-----------|---------------|--------------------------|
| `run/started` | `session_start` | `success` |
| `run/completed` | `session_end` | `success` |
| `run/failed` | `session_end` | `error` |
| `run/terminated` | `session_end` | `denied` |
| `run/approval_required` | `approval_request` | `pending` |
| `run/approval_granted` | `approval_response` | `success` |
| `run/approval_denied` | `approval_response` | `denied` |
| `run/tool_called` | `tool_called` | `success` |
| `run/tool_denied` | `tool_called` | `denied` |
| `driver/mounted` | `config_change` | `success` |
| `driver/failed` | `config_change` | `error` |

`correlation_id` groups events from one agent session (IDE conversation or MCP proxy session). `session_id` is the dashboard/WebSocket session when applicable.

### Agent Governance Toolkit file import

`agentmetry import-agt` imports AGT `FileAuditSink` records as external evidence.
`policy_evaluation` records the resolved policy verdict from `policy_decision`
when present. `approval_decision` records the approval outcome separately.
Both retain the source entry ID and requested action in `provenance`.
Only the evaluation represents the resolved policy decision. When the source
provides no shared identifier, the importer preserves the two records without
joining them. Neither action type asserts tool execution.

Explicit `tool_invocation` records retain their reported outcome. A missing
outcome stays `unknown` even when a legacy producer records an allow verdict.
Unrecognized AGT event kinds use `agt_event` and retain their original kind
in provenance.

`provenance.chain_consistent` reports the file-level hash and linkage check.
`provenance.signatures_checked` is true on imported records if HMAC was
checked with the supplied key. The legacy `verified_on_import` flag now
requires that keyed verification. With a trusted shared key, HMAC can authenticate
the covered fields. Each rotated file has its own chain. These checks cannot
establish complete capture or show whether another rotated file is missing.
Earlier imported records retain their original metadata.

### Claude invocation observations (optional, additive)

New Claude hook events can carry `tool.invocation` with `phase`, `hook_event`,
`provenance: harness_reported` and, when valid, the source `id`. Post-tool events
also carry `tool.result.status` (`reported_success` or `reported_failure`), with
optional `duration_ms`, `is_interrupt` and a constant `error_kind` on failures.
HTTP ingest and spool replay retain the same bounded metadata. The canonical
schema remains 1.2.0 and existing action fields retain their legacy meanings.

These are source observations, not verified execution or a human approval.
Claude's documented `PermissionRequest` input lacks the tool-use ID. Missing
IDs remain absent; old events are not retrospectively linked. Do not join on
tool name, argument hash or nearest timestamp. See the [field contract,
source coverage and exact-join limits](claude-invocation-evidence.md).

### Script and Guard observations (optional, additive)

`tool.scripts_written` and `tool.scripts_executed` contain basenames. A script
write can also carry `tool.script_body_traits` with labels from the bytes
written. Execution-based findings use observed actions. The write/run finding
uses the body labels and a basename match, which cannot establish file identity.

Guard observations use `action.type: network_egress` and `source.adapter: guard`.
The recorder keeps destination metadata in `tool.arguments`. Guard reports
`connection_established: true` after opening the upstream connection and
starting the tunnel or request forwarding. A denied request or a connection
failure has outcome `denied` or `error`. Older Guard successes without the
marker remain unconfirmed as connection evidence. Guard records neither
application completion nor transferred content.

### v1.1 additions (additive)

| Field | When present | Purpose |
|-------|--------------|---------|
| `initiator` | All audited run events | Run origin: `{actor_type, trigger, operator_id, operator_source}` |
| `initiator.operator_source` | Events recorded after 0.9.0 (additive; schema stays 1.2.0) | Who resolved `operator_id`. `hook_configured`, `hook_os` and `client` are what the capture surface claimed; `orchestrator_configured` and `orchestrator_os` the recorder resolved itself; `default` means nothing resolved and the id is `local` |
| `fleet_id` | All canonical events | Org or deployment tag from `AGENTMETRY_FLEET_ID`; empty when unset |
| `gated_action` | `approval_request` | Binds the gate to `{tool, server, input_hash}` |
| `dlp` | `tool_called` (when `outcome` is `denied` or `mode` is `log`) | Records DLP scanner matches: `{rule_id, mode, pattern_type}` |
| `actor.type` | Derived | `user` for human-initiated runs; `agent` for cron/vault/ingress |
| `tool.mitre` | `tool_called` for a tool with an ATT&CK mapping | `{tactic_id, tactic, technique_id, technique}` |
| `tool_policy` | `tool_called` / `approval_request` when an allow/deny rule matches | `{rule_id, action, mode, blocked}` |
| `detection` | `action.type: detection` | Correlated finding: `{rule_id, title, severity, summary, correlation_id, tactic_ids, technique_ids, event_ids, first_seen_utc, last_seen_utc}` |
| `workspace_sha256` | Session events recorded after 1.3.0 (additive; older events lack it) | SHA-256 of the normalized absolute workspace path, computed in the hook. Lets a preflight report (`agentmetry scan --preflight PATH --with-trail`) be correlated with the sessions recorded in that workspace. The path itself is never stored or sent |
| `mcp_schema` | `action.type: mcp_schema`, from `agentmetry mcp-proxy` | `{server_id, fingerprint, tool_count, status}`, plus `server_version` and `list_changed` when the server reported them. `status` is `new`, `same`, `changed`, `rebaselined` or `unavailable`. `server_id` is a 16-hex hash, never the server name |

**Note on MITRE**: the object carries both machine ids and human names. Write SIEM
queries against `tactic_id` / `technique_id`; `tactic` / `technique` are display
labels and their wording can change. There is no single combined field.

**Note on detections**: a firing rule is emitted as its own canonical event with
`action.type: detection`, and `action.outcome` carries the severity, so a SIEM can
alert on `action.type:detection AND action.outcome:critical` without knowing
Agentmetry's rule vocabulary.

`initiator.actor_type` is set at `run_skill` from the call site (`manual`, `cron`, `vault_watch`, `ingress`, …) — never from client headers. `approval_response` events keep the run's `initiator` but set `actor.type=user` (the operator who clicked approve/reject).

**Note on DLP**: When an execution is blocked by the local Regex/YARA scanner, `action.outcome` is set to `denied` and `action.reason` is set to `dlp:<rule_id>`. The specific match data is logged in the `dlp` block.

### v1.2 additions (additive)

| Field | When present | Purpose |
|-------|--------------|---------|
| `detection.atlas` | `action.type: detection`, and only for rules that describe an AI-specific technique | `{framework, tactic_id, tactic, technique_id, technique, atlas_version}` |
| `detection.artifacts` | Newly emitted live findings | Optional, bounded snapshots of cited canonical events. Version 1 carries `items`, `referenced_count`, `unavailable_count`, `omitted_count` and `truncated`. See [Detection artifacts](./detection-artifacts.md) |
| `tool.atlas` | `tool_called` where ATLAS says something ATT&CK cannot | Same shape |
| `mcp_schema.atlas` | `action.type: mcp_schema` with `status: changed` | Same shape |
| `mcp_schema.tools_changed` | `action.type: mcp_schema` with `status: changed`, when a per-tool baseline exists | Hashed ids of the tools whose own digest moved |
| `mcp_schema.tools_added` / `tools_removed` | Same | Counts, not ids |

**Detection artifacts are reported observations.** Available tool/server names
are copied from the finding's cited events. Commands and selected path/URL
arguments appear only if those fields were already captured. This adds no
capture, reconstructs nothing from hashes and supplies no OS process identity.
Reported action outcomes and approval inference markers remain attached to
each source item. Existing findings and findings recomputed on read may have
no artifact block. Missing evidence is counted explicitly, not treated as clean.

**Note on `mcp_schema` outcomes.** `action.outcome` is one of `success`,
`changed` or `unavailable`. The first two mean a listing was read: `changed` is
the rug-pull shape and `success` covers a first sighting or a quiet reconnect.

`unavailable` means a `tools/list` was attempted and did not complete, and it
carries no `fingerprint`, no `tool_count` and no `atlas` block. It exists
because silence and unknown are indistinguishable in a trail: without it, a
server nobody managed to read looks exactly like a server that never moved. A
failed listing never advances the stored baseline, so a registry answering 410
intermittently cannot manufacture a rug-pull alert on the next healthy read.

**Note on the tool ids.** `tools_changed` names tools the way `server_id` names
servers: a 16-hex hash, never the tool name. It answers "which one" and nothing
about what the tool says, because the description is where a poisoning payload
lives and the trail forwards to a SIEM. An id resolves only against a baseline
that still holds it, which is why appearing and vanishing tools are counted
rather than named.

An empty listing that later grows is reported as `success`, not `changed`. A
server listed before it finished starting writes an empty baseline, and calling
the first healthy read a change would label a server coming up correctly as an
attack. Going the other way, from a populated listing to an empty one, stays
`changed`.

A 1.1.0 consumer parses a 1.2.0 event and meets one key it does not recognise,
which its JSON parser already handles. Nothing moved, nothing changed meaning,
nothing became required. Consumers pinning the exact string rather than a lower
bound are the only ones that need a change.

## Reported agent account (additive)

When a supported capture surface reports an account, the canonical event may
carry this optional block. It is a client claim, not verified identity, and the
schema version remains `1.2.0`.

```json
"account": {
  "domain": "example.com",
  "source": "hook_payload",
  "organization_id": "org-123"
}
```

`domain` is lowercased and bounded. `source` identifies the reporting surface:
`hook_payload`, `otel`, `local_config`, `session_meta` or `codex_auth`. `organization_id` is
included only when the agent reports one. `account_id` and `user_id` are opaque
IDs that name no domain or address. The full `email` key is absent unless
`AGENTMETRY_LOG_ACCOUNT_EMAIL=1` is explicitly set. That opt-in is personal
data and should be covered by the customer's privacy review.

Coverage is deliberately uneven. Cursor's documented hook payload supplies
`user_email`. Claude Code's documented OpenTelemetry attributes supply
`user.email` and `organization.id`; Claude's undocumented local
`oauthAccount.emailAddress` and `oauthAccount.organizationUuid` fields are a
bounded fallback for hook capture and may change between versions. The local
fallback is skipped when API-key, token, provider, profile, OAuth-token,
federation, or routed-access environment state selects another credential.
`ANTHROPIC_BASE_URL=https://api.anthropic.com` is the one exception: its
official host keeps the fallback, while other, look-alike, or malformed URLs
skip it. Codex's hook input has no account field, but it names the session file,
whose first line carries `creator_account_id` and `creator_user_id`. If the path
is missing or unusable, the file is found by session ID in its name. Those arrive
as `account_id` and `user_id` with source `session_meta`. That format is not a
stable interface and can change between versions, and only a file under Codex's
home (`CODEX_HOME`, else `~/.codex`) is opened. Its domain can come from `auth.json`,
which holds live credentials, so that read is off by default. Set
`AGENTMETRY_CODEX_AUTH_DOMAIN=1` in the environment Codex runs in to turn it on. Then only the `email` claim of `id_token` is read, only the
domain is kept with source `codex_auth` even when `AGENTMETRY_LOG_ACCOUNT_EMAIL=1`,
and nothing else in the file is copied,
stored, logged or sent. The token's signature is not checked, an API-key sign-in
reports no domain. Endpoint
security tools may flag a process reading that file. Antigravity's hook input has no account field,
so its domain comes from `jetski.onboarding.lastLoginUsername` in its undocumented
`app_storage.json`, labelled `local_config`. Like Claude's, that means the account
last signed in on the machine, and the key can change between versions. Only
Windows has been run; the macOS and Linux paths have not. Sessions with an override
and agents with no account claim are absent.

The block is forwarded unchanged in the canonical file and webhook formats.
Elastic ECS keeps the claim under `agentmetry.account.domain` and
`agentmetry.account.organization_id`, rather than ECS `user.*` or
`organization.id`. Google SecOps keeps the values as explicit labels. Splunk
and other consumers can query the nested canonical fields. These fields do not
prove tenant membership, and the sensor does not ship a list of personal
domains. Compare the domain with the customer's approved list in the SIEM.

Example queries:

```spl
index=main sourcetype=agentmetry:json account.domain=*
| where NOT in(account.domain, "corp.example", "subsidiary.example")
```

```yaral
rule agentmetry_unapproved_agent_account_domain {
  meta:
    author = "Customer SOC"
    description = "Coding agent reported an account domain outside the approved list"
    severity = "MEDIUM"
  events:
    $e.metadata.vendor_name = "Agentmetry"
    $label = $e.additional.labels
    $label.key = "agent_account_domain"
    not $label.value in %agentmetry_approved_account_domains
  condition:
    $e
}
```

An event records nothing before installation, and nothing for an agent with no
hook or no documented account claim. The undocumented Claude local file is
read only when it is at most 1 MiB; larger files produce no local-config claim.
`CLAUDE_CONFIG_DIR` is honoured when locating the file because Claude Code
documents it as the directory selector for separate account configurations.
The hook environment can be scrubbed or differ from the Claude session's
environment, so this check cannot be perfect. `apiKeyHelper`, an active
profile, and gateway sign-in are not inferred by the hook because they require
settings or credential-state parsing. `local_config` means “the account this
machine last signed in with”, not “the account that made this call”.
Browser sign-in is outside this sensor's
view; a CASB or vendor audit log is needed for that surface. EU deployments
should have counsel decide the lawful basis, notice, retention, access controls,
employee-representation obligations and whether a DPIA is required before
enabling the full email opt-in.

## MITRE ATLAS (`atlas`)

ATT&CK describes what the agent did to the host. ATLAS describes what was done
to or through the agent. Both blocks can appear on one event, describing
different things about it.

`cursor.Read` on `~/.aws/credentials` is `T1552.001` whether a human, a script
or an agent did it. An MCP server changing its advertised tool schema between
calls has no honest ATT&CK id at all. That gap is why this block exists.

```json
"atlas": {
  "framework": "MITRE ATLAS",
  "tactic_id": "AML.TA0005",
  "tactic": "Execution",
  "technique_id": "AML.T0051.001",
  "technique": "LLM Prompt Injection: Indirect",
  "atlas_version": "2026.07"
}
```

`atlas_version` is the ATLAS content release the id was resolved against.
ATLAS renumbers between releases, so an id in an old trail is not
re-resolvable without it. Query on `technique_id`; `technique` is a display
label and its wording can change, exactly as with ATT&CK.

### Where the block appears, and where it does not

The block sits beside the thing it labels: inside `detection`, inside `tool`,
inside `mcp_schema`. It is never at the top level.

It is **absent on most events**, and that is the design rather than a gap.
A field carrying the same value everywhere is decoration, not signal. Two
techniques are deliberately never emitted for that reason:

- `AML.T0053 AI Agent Tool Invocation` is true of every event this product
  records, by definition.
- `AML.T0050 Command and Scripting Interpreter` is ATLAS restating `T1059`
  with no agent-specific claim attached.

Exactly one built-in detection rule is mapped:

| Rule | ATLAS | Why |
|------|-------|-----|
| `untrusted-input-then-risky-action` | `AML.T0051.001` LLM Prompt Injection: Indirect | Attacker-authorable content enters the session, then an already-risky action follows. ATLAS describes indirect injection as arriving "via a separate data channel ingested by the LLM". |

Rules such as `credential-exfil` and `destructive-delete-burst` carry no ATLAS
block. They are real and serious and they are host behaviour, which ATT&CK
already covers.

### Analyst overrides

A YAML rule in `agentmetry/policies/detection/manifest.yaml` may declare its
own mapping, which wins over any built-in one:

```yaml
- id: my-custom-rule
  atlas:
    tactic_id: AML.TA0010
    tactic: Exfiltration
    technique_id: AML.T0086
    technique: Exfiltration via AI Agent Tool Invocation
    atlas_version: "2026.07"   # optional; defaults to the shipped pin
```

`technique_id` is validated against `^AML\.T\d{4}(\.\d{3})?$` and
`tactic_id` against `^AML\.TA\d{4}$` when the manifest loads. A malformed id
raises rather than being dropped: a mapping silently discarded for a typo
leaves the rule firing while the analyst believes it is tagged.

### Query patterns

Splunk:

```
index=main sourcetype=agentmetry:json event.detection.atlas.technique_id="AML.T0051.001"
```

Elastic. Note the vendor path: ATLAS ids never enter ECS `threat.*`, because
those fields are ATT&CK-typed and an `AML.T****` there would corrupt any
rollup that groups by technique without filtering on `threat.framework`.

```
FROM logs-agentmetry
| WHERE agentmetry.detection.atlas.technique_id IS NOT NULL
| KEEP @timestamp, host.name, agentmetry.detection.rule_id, agentmetry.detection.atlas.technique_id
```

Every ATLAS-labelled finding, whatever the technique:

```
FROM logs-agentmetry
| WHERE agentmetry.detection.atlas.framework == "MITRE ATLAS"
```

### Out of scope

Two ATLAS tactics are not covered and are not planned here, because they need
signals from inside the model that an endpoint sensor at the tool boundary
does not have:

| Tactic | Why not |
|--------|---------|
| `AML.TA0000` AI Model Access | Requires observing queries to and responses from the model itself. Agentmetry records the tool lifecycle, not inference. |
| `AML.TA0001` AI Attack Staging | Proxy training, adversarial-example crafting and model replication happen off this host, before anything reaches a tool boundary. |

Both were renamed from "ML" to "AI" in current ATLAS, and both are commonly
cited under the wrong ids: `AML.TA0004` is Initial Access and `AML.TA0012` is
Privilege Escalation.

The Cloud Security Alliance's *MITRE ATT&CK and ATLAS Agentic Gap Analysis*
(2026-03-27) argues that ATLAS itself has agentic gaps overlapping the surface
a tool-boundary sensor sees. That cuts both ways: some agent behaviour this
product records has no ATLAS technique either, which is why the block is
absent far more often than it is present.

### Re-resolving the ids

Every id here was resolved **by name** against the canonical source, not from
memory or from secondary write-ups:

```
git clone https://github.com/mitre-atlas/atlas-data
# dist/ATLAS-latest.yaml is a symlink; dist/ATLAS.yaml is a deprecated 5.6.0 snapshot
cat dist/v6/ATLAS-2026.07.yaml
```

Pinned release: **2026.07**, format-version **6.0.0**. Resolving by name is
what catches renumbering. Two examples that a from-memory mapping gets wrong:
`AML.T0054` is *LLM Jailbreak*, not indirect prompt injection; and
`AML.T0099` is *AI Agent Tool Data Poisoning*, a different technique from
*AI Agent Tool Poisoning*, which is `AML.T0110`.

## Example (`run/tool_called`)

```json
{
  "schema_version": "1.1.0",
  "event_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "seq": 42,
  "session_id": "sess-abc",
  "correlation_id": "thread-8892",
  "timestamp_utc": "2026-07-12T09:14:22.041+00:00",
  "host_id": "dev-laptop",
  "fleet_id": "consulting-pilot",
  "source_topic": "external/cursor/tool_called",
  "source": {"tier": "external", "app": "cursor", "adapter": "cursor_hook"},
  "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": "dev_01"},
  "actor": {"type": "user", "id": "dev_01", "role": "operator"},
  "action": {"type": "tool_called", "outcome": "success", "reason": ""},
  "agent": {"name": "cursor", "skill_id": ""},
  "tool": {
    "name": "run_shell_command",
    "qualified": "shell.run",
    "input_redaction": "hash",
    "input_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "parameters_redacted": true,
    "mitre": {
      "tactic_id": "TA0009",
      "tactic": "Collection",
      "technique_id": "T1005",
      "technique": "Data from Local System"
    }
  },
  "model": {"id": "gemini-2.5-flash-lite", "provider": "gemini"}
}
```

`model.id` is the model the capture surface reported, and `model.provider` is the provider it stated. Where it reported none, the field holds the source app's name, so `codex` or `claude` there means "not reported", not a model or a company. Codex reports a model id and no provider. Both are claims from the client: neither shows what actually served the request.

## Example (`run/approval_required` with gate binding)

```json
{
  "schema_version": "1.1.0",
  "correlation_id": "thread-8892",
  "initiator": {"actor_type": "human", "trigger": "manual", "operator_id": "dev_01"},
  "action": {"type": "approval_request", "outcome": "pending", "reason": ""},
  "agent": {"name": "agentmetry", "skill_id": "audit_demo"},
  "gated_action": {
    "tool": "vault_fs.read_file",
    "server": "vault_fs",
    "input_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  }
}
```

## Redaction policy

| Field | Default | Notes |
|-------|---------|-------|
| Tool arguments | **HASH** | `tool.input_hash`, 64 hex. Plain SHA-256 by default (`input_redaction: "hash"`). With `AGENTMETRY_HASH_KEY` set, HMAC-SHA256 under that per-fleet key (`input_redaction: "hmac"`): pseudonymised, matchable within the fleet, not confirmable by hashing a guess. `+command` is appended when command logging is on |
| Tool outputs | Not logged on bus v1 | Roadmap |
| Prompts / drafts | Not on tool events | Approval payloads may contain draft text in outbox only |
| `actor.id` | PLAIN | The account that ran the agent: `AGENTMETRY_OPERATOR_ID` if configured, else the OS account (`DOMAIN\user` on a domain or Entra Windows account). Set `AGENTMETRY_OPERATOR_ID` to a pseudonym to keep account names out of forwarded events |

## CLI

```powershell
agentmetry replay <thread_id>     # ASCII timeline of one session from the hash-chained trail
agentmetry export --evidence ...  # Batch compliance pack (separate format)
```

## SIEM ingest

| Stack | Doc |
|-------|-----|
| **Loki homelab (free)** | [integrations/loki-homelab.md](./integrations/loki-homelab.md) |
| **LogQL detections** | [integrations/detections-loki.md](./integrations/detections-loki.md) |
| **Elastic ECS** | [integrations/elastic-ecs.md](./integrations/elastic-ecs.md) |
| **Elastic detections** | [integrations/detections-elastic.md](./integrations/detections-elastic.md) |
| **Splunk HEC** | [integrations/splunk-hec.md](./integrations/splunk-hec.md) |
| **Splunk detections** | [integrations/detections-splunk.md](./integrations/detections-splunk.md) |
| **AiSOC** (built by AiSOC) | [AiSOC connector docs](https://beenuar.github.io/AiSOC/docs/connectors/agentmetry/) |
| **Tenzir** (package in the Tenzir Library) | [`agentmetry` package](https://github.com/tenzir/library/tree/main/agentmetry) |

### Fields an outside consumer maps

Two integrations outside this repository read the canonical event. The fields each one reads are listed here, so a change that would break one is visible before it ships.

**AiSOC.** AiSOC's bundled `agentmetry` template reads these 53 canonical fields. It shipped with the first 24 in [beenuar/AiSOC#1580](https://github.com/beenuar/AiSOC/pull/1580), and [beenuar/AiSOC#1826](https://github.com/beenuar/AiSOC/pull/1826) added the account, supporting-event, heartbeat and MCP schema fields on 2026-11-11.

- Routing, identity and time: `action.type`, `action.outcome`, `agent.name`, `actor.id`, `host_id`, `source.app`, `source.adapter`, `initiator.operator_source`, `event_id`, `correlation_id`, `timestamp_utc`, `schema_version`, `model.id`, `model.provider`
- Tool calls: `tool.name`, `tool.qualified`, `tool.input_hash`, `tool.command`, `tool.mitre.technique_id`, `tool.atlas.technique_id`, `dlp.rule_id`
- Detections: `detection.severity`, `detection.title`, `detection.summary`, `detection.rule_id`, `detection.technique_ids`, `detection.atlas.technique_id`, `detection.event_ids`, `detection.first_seen_utc`, `detection.last_seen_utc`
- Reported account: `account.domain`, `account.source`, `account.organization_id`
- Heartbeat: `heartbeat.interval_seconds`, `heartbeat.hooks`, `heartbeat.hook_profile`, `heartbeat.hooks_uncovered`, `heartbeat.hooks_unverified`, `heartbeat.hooks_silent`, `heartbeat.spool_depth`, `heartbeat.mcp_config_digest`, `heartbeat.mcp_schema_digest`, `heartbeat.mcp_schema_servers`
- MCP schema: `mcp_schema.server_id`, `mcp_schema.server_version`, `mcp_schema.status`, `mcp_schema.fingerprint`, `mcp_schema.tool_count`, `mcp_schema.list_changed`, `mcp_schema.tools_changed`, `mcp_schema.tools_added`, `mcp_schema.tools_removed`, `mcp_schema.unverified_baseline`

The schema changes additively, so none of these is renamed or moved within 1.x. A change that would touch one is announced in [AiSOC Discussion #1577](https://github.com/beenuar/AiSOC/discussions/1577) before it ships. The template reads the record as `canonical` posts it, so keep `AGENTMETRY_AUDIT_WEBHOOK_FORMAT` at its default: the `batch` and `cloudevents` envelopes are not unwrapped. The path was run live on 2026-11-02, from Agentmetry 0.10.4 on PyPI into a local AiSOC v21 stack: every event was accepted, both detections became critical alerts with their technique ids, routine tool calls raised no alert, and the agents appeared in AiSOC's AI estate.

**Tenzir.** The `agentmetry` package in the Tenzir Library ([tenzir/library#211](https://github.com/tenzir/library/pull/211)) maps events to OCSF 1.9.0. It reads these canonical fields: `event_id`, `schema_version`, `timestamp_utc`, `correlation_id`, `host_id`, `fleet_id`, `source.adapter`, `action.type`, `action.outcome`, `action.reason`, `actor.id`, `actor.type`, `agent.name`, `initiator.operator_id`, `tool.name`, `tool.server`, `tool.command`, `gated_action.tool`, `gated_action.server`, `gated_action.input_hash`, `tool_policy.rule_id`, `detection.rule_id`, `detection.severity`, `detection.title`, `detection.summary`, `detection.correlation_id`, `detection.tactic_ids`, `detection.technique_ids`, `detection.event_ids`, `detection.first_seen_utc`, `detection.last_seen_utc`, `mcp_schema.status`, `mcp_schema.server_id`, `mcp_schema.server_version`. The same rule holds: none of these is renamed or moved within 1.x, and a change that would touch one ships with a matching update to the package, which this project committed to maintain in #211. Everything else on the event, including `tool.mitre`, `tool.atlas`, `tool.input_hash` and `dlp`, reaches the OCSF event under `unmapped`.

The optional `account` block is partly inside that promise. AiSOC maps
`account.domain`, `account.source` and `account.organization_id`, so those
three are not renamed or moved within 1.x. The rest of the block, including the
full email and the opaque account and user ids, is mapped by neither
integration: AiSOC leaves them out on purpose, and Tenzir carries the whole
block under `unmapped`.

It also reads a trail line as written, unwrapping `{"trail": {"v", "seq", "prev_sha256", "record_sha256"}, "event": {...}}` and keeping `trail.seq`, so that layout is part of the same promise. [anchoring.md](./anchoring.md) covers how the chain fields are computed. For file tools it looks for a path under `tool.arguments.file_path`, `tool.arguments.path` or `tool.arguments.target_file`. Those keys are named by each agent, not by Agentmetry, so they are outside the promise, and they are present only when full-argument capture is on. Its tests pass on recorded events. The webhook path was run on 2026-11-14, from Agentmetry 0.12.0 on PyPI with the default `canonical` format into `accept_http` and package v0.1.0 on Tenzir 6.22.0: every event the recorder wrote arrived and mapped to OCSF, detections as Detection Findings with their tool calls as evidence, and a Claude Code tool-use ID as `process.uid`. The sessions were replayed into the recorder rather than produced by a live agent. On Windows, check the library out with LF line endings: with CRLF, Tenzir fails to parse the package's operator files.

## Limitations (Tier C)

Agentmetry records:

- **Tier A** — agents running through the Agentmetry governed host
- **Tier B** — external agents you wire in via [`docs/external-agentmetry.md`](./external-agentmetry.md) (Cursor hooks, MCP proxy, ingest API)

It does **not** see unmanaged ChatGPT, Cursor with hooks disabled, or browser copilots without CASB/gateway policy.

### Tier B `source` block (v1.1+)

```json
"source": {"tier": "external", "app": "cursor", "adapter": "cursor_hook"}
```

Agentmetry-native events use `agent.name: "agentmetry"` and omit `source` (implicit Tier A).

`source.app` is one of the allowlisted agents (`KNOWN_EXTERNAL_APPS` in `core/audit/external.py`), or `unknown`. An unlisted name is recorded as `unknown`, with the name the client claimed in `source.claimed_app`, reduced to at most 64 characters of `a-z 0-9 _ . -` (additive; schema stays 1.2.0). Through 0.9.5 an unlisted name was recorded as `cursor`. A missing `source_app` still records as `cursor`, because hooks that predate the field post without it.


## Optional file-digest reader metadata (1.4.0)

This additive version documents three optional fields: `tool.file_digest` and
`net.file_digest` are SHA-256 strings of exactly 64 hexadecimal characters;
`tool.digests` is a list of those strings. They describe file content identity,
never the arguments hashed into `tool.input_hash`. All existing event fields
and required-field contracts remain unchanged. Older events remain readable.

The Phase 1 entity reader consumes these fields only when already present in
canonical JSONL. Current hooks and the external ingest producer do not stamp or
transport these fields. No file contents are read or captured by this change,
and the new rule fires on nothing in today's trails until a producer stamps a
digest. See [entity correlation](detection-rules.md#experimental-entity-correlation-phase-1-539)
for validation, scope and effective retention.


### Gateway retry receipts and downstream execution (optional, additive)

Canonical schema 1.5.0 adds two deliberately independent evidence shapes:

- `tool.receipt` is optional per-attempt metadata. It retains only a printable ASCII `run_id` (1–256 characters), an allowlisted `status` (`succeeded`, `reused_existing_run`, `failed`) and `provenance: gateway_reported`. It is what the gateway reported for that attempt, not proof that a downstream tool ran. Missing, malformed or unrecognized receipts are omitted; request/response bodies, headers and raw idempotency keys are never copied.
- A downstream execution is a separate first-class `action.type: tool_execution` event with its own `execution.id`, opaque SHA-256 `execution.key`, `execution.status` (`succeeded` or `failed`) and `execution.provenance: downstream_observed`. It is not manufactured by joining an attempt's `correlation_id` to a gateway `run_id`.
- When execution evidence is missing, an explicit execution observation may carry `status: unknown` and `provenance: unknown`; it has no fabricated execution key. Consumers must preserve and count independent execution events even when no attempt has a receipt.

The synthetic, service-free examples for deduplicated retry, re-execution and both-responses-lost are in [gateway-retry-traces-v1.5.json](examples/gateway-retry-traces-v1.5.json).
