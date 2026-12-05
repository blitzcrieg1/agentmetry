# Agentmetry: working notes for Claude

Read this before doing anything in this repository. It exists because sessions
kept relearning the same facts, and one of those facts has a deadline attached
that is expensive to break by accident.

---

## What this is

A **local-first endpoint sensor for AI coding agents**. It records what an agent
did at the tool boundary, correlates sequences into detections, and forwards
into the SIEM the customer already runs.

It is **not** an agent OS, not a sandbox, not a CASB. An earlier incarnation of
this repo was an agent runtime; that was removed deliberately and is not coming
back. If a change starts to look like "Agentmetry runs your agents", it is the
wrong change.

**This repo stays local-first; Agentmetry Enterprise may be hosted.** Decided
2026-10-02. The open-source sensor records on the machine and never depends on a
hosted service. Enterprise (`agentmetry-enterprise`) can be a hosted fleet
console with managed ingest and cross-machine views. Do not argue Enterprise out
of the cloud on "never a vendor cloud" grounds; that line was withdrawn.

The public framing lives on [agentmetry.ai](https://agentmetry.ai) and in
`README.md`. Use "Agentic OS" only in the README, GitHub description, or
investor material. Never in landing-page copy or a cold first line.

---

## The detection freeze, restarted 2026-08-30

**Do not edit these files.** They are hashed into the ruleset fingerprint, and
changing any of them restarts the four-week dogfood clock that gates beta.

```
apps/orchestrator/agentmetry/core/audit/detection/rules.py
apps/orchestrator/agentmetry/core/audit/detection/traits.py
apps/orchestrator/agentmetry/core/audit/detection/engine.py
apps/orchestrator/agentmetry/core/audit/mitre.py
apps/orchestrator/agentmetry/core/audit/entity_index.py
apps/orchestrator/agentmetry/policies/detection/manifest.yaml
```

`entity_index.py` joined the list with #561: the entity rule reads its digest
and role helpers, so `dogfood` hashes it with the rules.

The clock **restarted on 2026-08-30**, after 0.7.0, and the freeze runs again from
there. The previous run reached 3 of 4 green weeks and was ended deliberately:
four known false positives (#44, #49, #50, #51) were shipping as criticals to
the first external tester, and a clean gate measured against a ruleset that
fires critical on `.env.example` is not worth the weeks it took.

**Week 1 (2026-08-30 to 2026-09-05) scored RED for four days**, on six
untriaged critical and high detections, then flipped to GREEN on 2026-09-09 when
they were triaged. The recorder was never the problem: seven active days, 4,449
events. Only the triage was.

**The gate passed on 2026-10-02: 4 of 4, weeks 1 to 4.** Weeks 2 and 4 had
also scored RED, on one and three untriaged `session-tool-burst` detections, and
turned GREEN when those were triaged that day. The fingerprint did not move
during the run.

**The maintainer ended this freeze after confirming the r/netsec post.**
The trigger was outside
reports saying which rules matter: #431 (a Hugging Face forum critique of the
token rule), #425 (an outside test of copied agent logins), and #433, where
context-mode, a plugin with about 34k stars, routes shell commands through MCP
inputs the command detections could not read. The detection pass merged in
[#435](https://github.com/blitzcrieg1/agentmetry/pull/435) on 2026-11-18.

**State on 2026-12-01: the ruleset has not held still since.** After the pass,
rule changes landed one PR at a time (the #317 slices, bounty contributions,
Guard egress rules), and nine of the ten releases from 0.13.0 to 0.22.0 moved
the fingerprint. `CHANGELOG.md` now states the fingerprint for every release.
The clock was restarted on 2026-11-27 on 0.16.0's ruleset (`0fe872d1`), the
rules moved again the next day, and `dogfood` prints "RULESET CHANGED ... the
run cannot pass". Whether to freeze again for a fresh four weeks or stop
quoting the gate is the maintainer's decision and has not been made. Until it
is, do not quote any green-week number as current.

On 2026-12-02 #542 and #543 merged and moved master to `09c91226`. On
2026-12-03 #550, #551, #549, #560 and #565 merged in that order and moved
it five more times, to `fe68e017`. None of the seven is released yet. A
private replay of the dogfood trail changed no finding at any step:
through #542 and #543, through each of #550, #551 and #549 alone, through
#551 on top of #550, through #549 on top of both, through #560 on top of
all three, and through #565 on top of all four.

On 2026-12-04 #561 moved it to `26199335`. It adds the experimental
`credential-read-bound-egress` rule and makes `core/audit/entity_index.py` a
sixth hashed source. A private replay of 94,470 trail events changed no
finding (67 stored and 64 reclassified, before and after): the rule needs
file digests on events, and no hook or producer stamps them yet.

The recorder on the dogfood machine also sent no agent events from 2026-11-27
to 2026-11-30: Codex last reached the trail at 2026-11-26 18:59 UTC, most
likely because rewriting its hooks put them behind Codex's `/hooks` trust
prompt again. Count events per `source.app` in the trail before trusting a
week, not just the total.

That flip is worth knowing about. **A week scored red on untriaged detections
can be rescued at any time**, because `assess` reads the disposition store
on every run (`core/audit/dogfood.py:290`) rather than freezing a verdict when
the week ends. Too few active days is the only failure that is genuinely
permanent. Two documents in this repo asserted the opposite for a day, both
written from the RED verdict rather than the code.

Do not write an earliest-close date in this file again. It was wrong within a
week both times. The date is whatever the command prints plus seven days per
green week still needed, and a red week moves it. Run it rather than quote it:

```bash
apps/orchestrator/.venv/Scripts/python.exe -m agentmetry.cli dogfood
```

**`dogfood` scores from the SQLite index and the disposition store that the
CLI's settings name, not from the JSONL trail.** On the dogfood machine those
must be the same files the running recorder writes, which its start script
sets. From 2026-10-15 to 2026-10-19 they were not: the recorder indexed into
`audit.db` while the CLI's `.env` still named `agentmetry-trail.db`, frozen at
2026-10-14. Week 7 scored GREEN on 2,325 events instead of RED on 8,022 with
seven untriaged detections, and "1 of 4" was reported for an afternoon. If a week's
event count looks low, count the trail before believing the verdict, and
check that `settings.audit_db_path` matches the recorder's.

Four green weeks measured against four different rulesets is not a number worth
quoting, which is why the freeze is checkable rather than promised. Verify the
fingerprint has not moved before opening any PR that touches
`apps/orchestrator/agentmetry/core/audit/`:

```bash
apps/orchestrator/.venv/Scripts/python.exe -c "from agentmetry.core.audit.dogfood import ruleset_fingerprint; print(ruleset_fingerprint()[:16])"
# expect 26199335c603c96f on master after #561 (2026-12-04, unreleased)
# 0.22.0 shipped 12f089ec97f280a5
```

Every release's value is in `CHANGELOG.md`. Check the recorder that is actually
running too, with its own interpreter: on the dogfood machine that is
`%LOCALAPPDATA%\Agentmetry\recorder-runtimes\<version>\Scripts\python.exe`, not
this checkout's venv.

Four of the five parked detection-precision bugs were fixed in 0.7.0 and are
closed: #44, #49, #50, #51. Fixing them is why the clock restarted.

### The detection pass

One pass, landed together, not piecemeal, so the fingerprint moves once:

- [#55](https://github.com/blitzcrieg1/agentmetry/issues/55): observable
  techniques collapsing into T1059 (moves `mitre.py`)
- #172: the detection-noise pass
- #329: all five false-positive shapes (`hf` in a path, `Remove-Item Env:`,
  `.env` key names only, text in a written file, writing `.env`)
- #425: Codex `auth.json` as a credential path
- #431: tie the Hugging Face token rule to where the secret goes, not to order
- #433: command extraction from MCP inputs, context-mode's `code` and
  `commands` included. This is in `hooks/ingest.py`, which is not frozen, but
  it changes what the rules see, so it lands with the rest

Each change carries an attack case and a benign case in the corpus, and
`benchmark` stays at 0 missed, 0 false positives. Before it merges, replay the
dogfood trail through the new rules and compare against the dispositions, so
the false-positive drop on real traffic is measured rather than claimed. That
figure replaces the green-week streak as the number worth quoting.

The pass shipped in 0.13.0 as `01e0a0c3339f6d80`. Historical results for
`15846a0915769d4a` belong to the previous ruleset (2026-08-30 to 2026-11-14).
#345, #346 and #347 landed in #502 on 2026-11-26 and shipped in 0.16.0
(`0fe872d176eddd56`). An earlier version of this file said they moved the
fingerprint to `ecccbe61f732071d`; no release ever carried that value.
[#55](https://github.com/blitzcrieg1/agentmetry/issues/55) was in the pass:
its four techniques (T1560, T1567.002, T1053.005, T1140) entered `mitre.py` on
the pass branch and shipped in 0.13.0, and #549 and #560 added more cases. This
file called it "still parked" until 2026-12-05, when the issue was closed.

Files in `detection/` that are **not** frozen and are safe to edit:
`disposition.py`, `live.py`, `live_store.py`, `benchmark.py`, `yaml_rules.py`,
`yaml_config.py`, `models.py`.

---

## Where truth lives

In this order. When they disagree, the earlier one wins and the later one is
stale and should be fixed.

1. **The code**, and a command you can run
2. **`CHANGELOG.md`**, what shipped, per release
3. **`ROADMAP.md`**, what is being worked on. Refreshed 2026-10-23, status table 2026-12-01
4. **Open GitHub issues**
5. Everything else

**Do not trust an audit document.** Three external audits in August 2026 each
read a stale `ROADMAP.md` as current and produced findings that were already
fixed, including one that recommended building a feature which had shipped the
previous day. If a document and a command disagree, run the command.

`ROADMAP.md` carries two rules that keep it honest: shipped work leaves the file
for `CHANGELOG.md`, and every item names an issue. Keep both.

---

## Commands

The orchestrator lives in `apps/orchestrator` with a venv at `.venv`. On
Windows the interpreter is `.venv/Scripts/python.exe`.

```bash
cd apps/orchestrator
.venv/Scripts/python.exe -m pytest -q              # the count moves, read it
.venv/Scripts/python.exe -m ruff check agentmetry tests
.venv/Scripts/python.exe -m agentmetry.cli benchmark   # must be 0 missed, 0 FP
.venv/Scripts/python.exe -m agentmetry.cli dogfood     # the beta gate
.venv/Scripts/python.exe -m agentmetry.cli doctor      # install health
.venv/Scripts/python.exe -m agentmetry.cli stats --days 7
.venv/Scripts/python.exe -m agentmetry.cli verify --trail data/agentmetry-trail.jsonl
```

**On the dogfood machine, three tests fail locally and pass in CI.** The
README count is 2 high because of gitignored launch entries, and
`apps/orchestrator/.env` turns on full-argument capture and an anchor log that
the test setup does not pin. So "plaintext arguments must not leave the
receiver" in `test_otel_ingest.py` and a `verify` failure in
`test_trail_chain.py` are this machine's settings, not a leak: move the `.env`
aside and they pass. Anything else that fails is real. Verifying the full
trail takes several minutes; run it in the background.

**A release is the tag plus a GitHub Release.** Pushing `v*` publishes to
PyPI through `release.yml`, which creates no Release page. 0.9.8 and 0.9.9 went
out as bare tags and the Releases page showed 0.9.7 as latest for a week. After
the tag, run `gh release create vX.Y.Z --verify-tag --latest` with that
version's CHANGELOG section as the notes.

Dashboard is `apps/dashboard` (Next 16, React 19, npm, `output: "export"`).
The marketing site is a **separate repo** at `../ai-audit-watch` and uses
**bun**, not npm. Running `npm install` there once produced a broken lockfile;
do not do it.

---

## How to work here

**Commit only when asked.** Do the work, report it, and wait. This is a
standing preference and it is not negotiable by convenience.

**Branch and PR.** `master` is protected with four required checks and
`enforce_admins` on, so nothing merges from a direct push. Match the existing
commit-message voice: what changed, why it was wrong before, what it cost.

**Never skip hooks or bypass signing.** If a hook fails, fix the cause.

**Do not commit** `.env`, a local `drivers.json`, anything under
`apps/orchestrator/data/`, or a real trail. `.agents/hooks.json` holds
machine-specific absolute paths and is frequently dirty; leave it alone unless
the task is about hooks.

**No em-dashes in anything public.** README, site copy, blog posts, LinkedIn,
outreach. Use periods, commas, colons or parentheses. This is a house rule
because em-dashes read as machine-written.

**Invent no number.** Every figure in public copy must come from a command
somebody can run. If a number cannot be produced on demand, it does not go in.

---

## What the project is actually short of

Not code. As of 2026-12-01: 0.22.0 on PyPI (what each release changed is in
`CHANGELOG.md`, not here), 3239 tests collected in CI, zero open code scanning
and Dependabot alerts, OpenSSF Scorecard 8, the benchmark at 126 cases with 0
missed and 0 false positives, `agentmetry demo` runnable with nothing installed
(`uvx agentmetry demo`, checked from a fresh install of 0.22.0), and a dogfood
gate that cannot currently pass (see the freeze section). Walk the README from
a fresh venv before a release, not from the checkout: 0.10.0 shipped without
its dashboard and only a clean install showed it. Check alerts with
`gh api repos/blitzcrieg1/agentmetry/dependabot/alerts?state=open` rather than
trusting this line.

**Outside contributors now exist; outside users still do not.** The bounty
program (#454, Discussion #476) brought the first merged outside engineering
from 2026-11-25: DLP rules, detection traits, corpus cases and the canary
command, credited in `CONTRIBUTORS.md`. No paid round has been announced and
there are no GitHub sponsors, so do not describe bounties as paid. Two sibling
repositories appeared in the same weeks: `agentmetry-guard` (Rust egress
sidecar, v0.4.0) and `spoor` (Rust policy broker). There are still **zero
external users and zero design-partner tenants** on record. The first outreach went out on 2026-10-31: two
critique-asks by email, and integration questions posted as GitHub
Discussions on AiSOC, Shuffle, SigmaHQ and Velociraptor. Recipients and
replies are in the private log. Two earlier sends were recorded on 2026-10-23
and had not happened, so check with the maintainer before treating a pipeline
row as sent. The first buyer first-touch went out on 2026-11-06. The others
for live postings are drafted and not sent; four more wait on finding the
person who joined in each closed role.

**The first outside integration.** AiSOC, the open-source AI SOC led by
Cyble's CEO, shipped a bundled Agentmetry ingest template on 2026-10-31
([beenuar/AiSOC#1580](https://github.com/beenuar/AiSOC/pull/1580)), four and a
half hours after the question in
[Discussion #1577](https://github.com/beenuar/AiSOC/discussions/1577). It is
their code, not ours. The live path was run on 2026-11-02: 0.10.4 from PyPI
posting into a local AiSOC v21 stack in a Codespace, where both detections
became critical alerts and tool calls raised none (README and #367). That run
was the maintainer's, so it is still not a user: nobody is known to run
Agentmetry into AiSOC. An audit on the same day read the older wording of this
paragraph and reported the run as contradicted, which is the stale-document
trap described under "Where truth lives". What it does change is the schema's status: the 53
canonical fields that template reads (24 from #1580, 29 more from AiSOC #1826,
which we wrote on 2026-11-11) are listed in
`docs/agentmetry-event-schema.md`, they are not renamed or moved within 1.x,
and a change touching one is announced in that discussion before it ships.

**The second outside integration.** Tenzir merged an `agentmetry` package into
its library on 2026-11-03 ([tenzir/library#211](https://github.com/tenzir/library/pull/211)),
mapping events to OCSF 1.9.0. We wrote it at mavam's invitation; he simplified
it before merging. The 34 fields it reads, and the `{trail, event}` record
layout, are listed in the same schema section and carry the same promise: a
change touching one ships with a matching package update, which #211 committed
to. Its webhook path into `accept_http` was run on 2026-11-14, from 0.12.0 on
PyPI into Tenzir 6.22 with package v0.1.0: every event arrived and mapped to
OCSF, detections included. The sessions were replayed, not from a live agent.
Like AiSOC, it is an integration, not a user. An offer to try Agentmetry
through it is in the private outreach log; until someone has run it, that is
still not a user.

The fleet installers Cursor drafted in #282 are parked as
agentmetry-enterprise#33 (macOS) and #34 (Intune managed policy), to be built
when a prospect needs one, not before.

Do not merge Dependabot's `mcp <3` widening (#184 and its successors). CI passes
on it because no test imports the file the pin protects; see #174.

When asked "what next", the honest answer is almost always the commercial one,
and the queue is in `agentmetry-enterprise/sales/outreach-log.md` (private, checked out beside this repo as `../agentmetry-enterprise`), with the account
state in `sales/pipeline.md` and the send-ready text in
`sales/first-touch-drafts.md`. It moved out of this repo
on 2026-10-10 because it names real recipients; do not bring names or contact
details back into a public file. Say so plainly rather than offering a
comfortable engineering task instead.

---

## Feature development is stopped

**Status on 2026-12-01: this rule was not followed, and its standing is
undecided.** From 2026-11-18 to 2026-11-30, ten releases shipped new commands
(`canary`, GitHub preflight), detection traits, DLP rules, Guard support and a
bounty program, and no named person or pilot asked for them. The outreach log
has no entry after 2026-11-17. The maintainer has not said whether the rule
below is lifted or back in force. Ask before treating feature work as allowed,
and do not delete this section on your own judgement.

**Decided by the maintainer on 2026-10-23: maintenance only, until a restart
trigger fires.** This applies to every agent working in this repository, not
only Claude.

The same rule was set on 2026-10-03 ("no new features until a prospect
replies") and did not hold: about twenty PRs merged before the first sales
message went out, and four of six hiring signals went stale unsent. With zero
users, every feature is built on a guess, and 0.10.1 left the product in a
state where nothing shippable moves a prospect as much as one reply would.

**Allowed, as maintenance:**

- Weekly triage, so the dogfood gate stays green. One untriaged critical turns
  a week red, and the site prints the streak.
- Security alerts (code scanning, Dependabot) when they appear.
- Bugs that a real person reports, fixed within a day. Responsiveness is part
  of the pitch, most of all during a launch post.
- Doc fixes when a prospect is confused by something.
- Before any release, walking the README from a fresh environment installed
  from PyPI, as 0.10.1 showed is necessary.

**Not allowed until a trigger fires:** new commands or features, dashboard
polish, the MCP fingerprinting backlog, refactors, the fleet items (#313,
#314, #318). The detection pass is the one exception, decided 2026-11-15: its
trigger fired (outside reports in #425, #431 and #433), and it lands after
2026-11-17 as described under the freeze above. Landing it resets the "green
weeks against an unchanged ruleset" line the site shows.

**Restart only when** a named person asks for something, a pilot needs it (for
example the MSI on a real tenant), or a user reports a bug.

**When asked "what next"**, lead with the commercial step. If asked for a
feature anyway, say plainly that it breaks this rule and name the commercial
step it displaces, then do what the maintainer decides. Measure a week by sends
and replies, not by merged PRs. The launch post draft is
`sales/launch-show-hn.md` in the same private repo as the outreach queue.

---

## Self-improvement guardrail

A reflection pass may propose edits to **process documents**: this file, the
skills under `.claude/skills/`, `ROADMAP.md`, `CONTRIBUTING.md`.

It may **never** propose edits to detection rules, traits, the engine, the MITRE
mapping, or the detection manifest while the freeze is in effect. A memory
system that quietly restarts a four-week gate is worse than no memory system.
