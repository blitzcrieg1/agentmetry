# Splunk HEC — Agentmetry forwarder

POST canonical agent audit events to **Splunk HTTP Event Collector** (HEC). Works with Splunk Enterprise, Splunk Cloud, and **Splunk Free** (500 MB/day — more than enough for solo agent volume).

**Prerequisite:** [Event schema](../agentmetry-event-schema.md)

---

## Environment

```text
AGENTMETRY_AUDIT_SINK=file,splunk
AGENTMETRY_OPERATOR_ID=dev_01

AGENTMETRY_AUDIT_SPLUNK_HEC_URL=https://127.0.0.1:8088
AGENTMETRY_SPLUNK_HEC_TOKEN=your-hec-token
AGENTMETRY_AUDIT_SPLUNK_INDEX=main
AGENTMETRY_AUDIT_SPLUNK_SOURCETYPE=agentmetry:json
AGENTMETRY_AUDIT_SPLUNK_VERIFY_TLS=1
```

| Variable | Required | Description |
|----------|----------|-------------|
| `AGENTMETRY_AUDIT_SINK` | Yes | Include `splunk` |
| `AGENTMETRY_AUDIT_SPLUNK_HEC_URL` | Yes | HEC base, e.g. `https://splunk:8088` |
| `AGENTMETRY_SPLUNK_HEC_TOKEN` | Yes | HEC token |
| `AGENTMETRY_AUDIT_SPLUNK_INDEX` | No | Default `main` |
| `AGENTMETRY_AUDIT_SPLUNK_SOURCETYPE` | No | Default `agentmetry:json` |
| `AGENTMETRY_AUDIT_SPLUNK_VERIFY_TLS` | No | Default `1`. `0` turns off certificate checks for this sink: use it only in a lab with a self-signed certificate |

URL may be `https://host:8088` or full `.../services/collector/event` — both work.

---

## Enable HEC (Splunk)

1. **Settings → Data inputs → HTTP Event Collector → New Token**
2. Name: `agentmetry`
3. Source type: `agentmetry:json` (or accept automatic JSON)
4. Index: `main` (or dedicated `agentmetry`)
5. Copy token → `AGENTMETRY_SPLUNK_HEC_TOKEN`

---

## Example HEC payload

```json
{
  "time": 1752306862.041,
  "host": "dev-laptop",
  "source": "Agentmetry",
  "sourcetype": "agentmetry:json",
  "index": "main",
  "fields": {
    "action_type": "tool_called",
    "action_outcome": "denied",
    "correlation_id": "thread-abc",
    "actor_id": "dev_01"
  },
  "event": {
    "schema_version": "1.0.0",
    "action": { "type": "tool_called", "outcome": "denied", "reason": "not_allowed" },
    "tool": { "qualified": "shell.run" }
  }
}
```

---

## Splunk searches

**All events:**

```spl
index=main sourcetype=agentmetry:json
```

**Denials:**

```spl
index=main sourcetype=agentmetry:json action_outcome=denied
```

**Reported account domain outside the approved list:**

This search has **not been run against a live Splunk tenant**. It assumes the
canonical nested JSON is indexed and that the customer's approved-domain list
is represented by the two example values below.

```spl
index=main sourcetype=agentmetry:json account.domain=*
| where NOT in(account.domain, "corp.example", "subsidiary.example")
| table _time host_id source_app account.domain account.source account.organization_id
```

The domain is a client claim, not verified identity. Keep the approved-domain
list in the customer's SIEM configuration. Full email capture is disabled by
default and requires `AGENTMETRY_LOG_ACCOUNT_EMAIL=1`.

**Replay correlation id locally:**

```powershell
agentmetry replay thread-abc
```

Detections: [detections-splunk.md](./detections-splunk.md)

Only `action_type`, `action_outcome`, `correlation_id` and `actor_id` are
promoted to indexed fields by the HEC adapter. Nested facts (hook status,
Merkle root, rule id) need `spath` unless you install the Enterprise Splunk
TA (`TA-agentmetry`), which is a private add-on, not a Splunkbase listing.

---

## Combined sinks

```text
AGENTMETRY_AUDIT_SINK=file,elastic,splunk
```

Or `AGENTMETRY_AUDIT_SINK=all` with Elastic + Splunk + webhook env vars set.

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `401` / data not indexed | Check HEC token and index allow-list on token |
| SSL errors on homelab | `AGENTMETRY_AUDIT_SPLUNK_VERIFY_TLS=0`, for a lab only |
| Wrong index | Token may restrict indexes — match `AGENTMETRY_AUDIT_SPLUNK_INDEX` |
