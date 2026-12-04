# Contributors

Every number here is counted on `master`, which is what a clone gives you, and
each one is printed by the command beside it.

That sentence used to be untrue. See "A correction" at the end.

Counted on 2026-12-04, at `master` commit `4c10e5c`. Unlike the corpus figures
in the README, commit counts move with every commit, so a test that pinned them
would fail on the next one. They are stamped with a date and a commit instead:
run a command beside a figure with `4c10e5c` in place of `HEAD` to reproduce it,
or as written for the current answer.

## Maintainer

**Ioannis Loutsis** ([@blitzcrieg1](https://github.com/blitzcrieg1)), 930 of the
1005 commits on `master`.

Those commits carry two spellings of the same name against one email address.
[`.mailmap`](.mailmap) folds them into one without rewriting history.

```bash
git shortlog -sne HEAD
```

## External contributors

**[@hvadlamani1](https://github.com/hvadlamani1)** ([#126]), merged 2026-08-27:
three DLP rules for Stripe, Anthropic and generic provider API keys, with six
tests.

Two of those six are near-misses: `sk_live_abc123` and `echo sk-test` have to
stay *silent*, because a rule that fires on every mention of a key prefix in a
comment is worse than no rule. Writing the near-miss without being asked is the
thing this project cares most about in a detection contribution.

**[@jeetsingh008](https://github.com/jeetsingh008)** ([#30]), merged 2026-07-29:
[`e9a1b9c`](https://github.com/blitzcrieg1/agentmetry/commit/e9a1b9c), a neutral
Windows path in an ingest client test fixture.

**[@hossainzarif23](https://github.com/hossainzarif23)** ([#139]) added the
`detections` command for triage. Merged 2026-09-03.

**[@kkkhs](https://github.com/kkkhs)** added the detection disposition command
([#140], merged 2026-09-04) and benign detection corpus coverage ([#145], merged
2026-10-16). [#140] was first closed on 2026-09-02 over the contributor licence
agreement and reopened on 2026-09-04.

**[@surendraSinghKamboj](https://github.com/surendraSinghKamboj)** ([#465],
[#468], [#472], [#474], [#477]), merged 2026-11-25: two DLP rules for Google Cloud
credentials (the `AIza…` API key shape and the service-account key marker),
each with a near-miss test that must stay silent; three benign corpus sessions
(a CI deploy sourcing `.env`, operator `kubectl get secrets`, a bulk `git mv`
rename); host-scoped benchmark coverage that gave `host-subagent-swarm-burst`
its corpus case; and the `dashboard --dev-server` localhost sign-in link fix.
They also removed unused dashboard state from the retired email runtime.

**[@rmanm19](https://github.com/rmanm19)** ([#469]), merged 2026-11-25: three
classifier-bypass fixes, shell-quoted downloaders (`c'u'rl … | sh`), decode-pipes
into a shell (`base64 -d`, `openssl base64 -d`, `xxd -r`), and preceding flags
before `-c`/`-e` no longer exempting an inline script.

**[@NSudeep-Rust](https://github.com/NSudeep-Rust)** ([#470]), merged
2026-11-25, bounty issue [#433]: MCP command extraction across eight alternative
input shapes (`command`, `argv`, `cmd`+`argv`, `commands`, `code`, `input`,
`payload`, `program`+`args`), with attack fixtures that fire and benign ones
that stay silent.

**[@bewfordq](https://github.com/bewfordq)** ([#483]), merged 2026-11-25,
bounty issue [#478]: the `openai_project_api_key` DLP rule covering
`sk-proj-…`, `sk-svcacct-…` and `sk-admin-…` keys, with a near-miss test that
must stay silent.

**[@rumangsanya](https://github.com/rumangsanya)** ([#486]), merged 2026-11-26,
bounty issue [#1]: repeated tool-denial detection with regression tests, a
benign case below the threshold, and a Sigma export. Also merged 2026-11-27:
corpus coverage for `off-hours-activity` with per-case benchmark settings and an
attack/benign pair ([#504]), and the `edits_self_config` trait for agent writes
to its own settings/hooks files ([#505], slice of #317).

Nine more followed from 2026-11-29 to 2026-12-03. Three are #317 traits:
`edits_ci_config` for writes to CI/CD pipeline files ([#521]),
`mcp_schema_change_then_use` for a call to an MCP server whose tool digest has
just changed ([#536]), and `write_outside_workspace` for writes to credential
stores and autostart locations ([#543]). [#542] completed #425 with the other
hooked agents' login files (Qwen, Gemini, Antigravity) as credential paths.
[#550] and [#551] closed the #329 and #431 false-positive shapes in the
spellings the November pass had not covered, including `export HF_TOKEN=…`
counted as provisioning rather than a read. [#549] added the ThreatLabz campaign
rows from #359 and a check for agents pointed at a model endpoint that is not
the vendor's. [#560] mapped a base64 decode flag inside a flag cluster to
T1140, for #55. [#565] fixed #562: git subcommands are now read past git's
global options, so `git -C dir push` after a credential read is seen as a push.

**[@bewfordq](https://github.com/bewfordq)** added the benign Git cleanup preview
fixture ([#490]) and five more provider key DLP rules ([#495]) for OpenRouter,
Groq, Replicate, Perplexity, and xAI, each with a near-miss test that must stay
silent. Both merged 2026-11-26.

**[@im02-crypto](https://github.com/im02-crypto)** ([#496]), merged 2026-11-26,
bounty issue [#293]: the opt-in `agentmetry canary` command for local
honeytoken decoys, with the value never entering the trail.

**[@valeriikupinwork](https://github.com/valeriikupinwork)** submitted a benign
`git clean -nd` preview followed by `git status --short` in [#487]. The
equivalent benchmark scenario later landed in [#490].

**[@zedoraps](https://github.com/zedoraps)** ([#513], merged as [#515] on
2026-11-27, with their commits preserved): three fixes in the Claude Code hook
adapter. Every PreToolUse call was being recorded as `decision:ask`, a decision
nobody made; notifications that ask nothing became inferred denials; and Claude
Code's renamed `Agent` tool no longer counted as a subagent start. All three
are fixed.

**[@anhdttlop9a8-hue](https://github.com/anhdttlop9a8-hue)** ([#530]), merged
2026-11-30, a slice of #317: the `suspicious_pkg_install` trait for typosquatted
or off-registry package installs, mapped to T1195.002. It reuses the scanner's
typosquat check, so pre-run scanning and runtime detection share one
vocabulary.

**[@diyaavirmani](https://github.com/diyaavirmani)** ([#561]), merged
2026-12-04, bounty issue [#539]: a local entity index built from the existing
trail, and the experimental `credential-read-bound-egress` rule, which links a
credential read and an egress carrying the same file SHA-256 in one host
session, in either order and beyond the sequence window. No hook stamps file
digests yet, so the rule fires on nothing today, and the pull request said so
up front. In review the index moved off the ingest path for events without a
digest, and an index failure is now logged instead of failing ingest.

That list is short, and it is listed by name rather than summarised, because
outside contributions on a single-maintainer project are easier to lose than to
add.

Thank you to everyone who contributed. If you are reading this and wondering
whether a small patch is worth sending: it is, and the list above is short
enough that yours would be visible.

## Automation

`dependabot[bot]` has 50 commits on `master`. Dependency bumps are reviewed and
merged by hand, including the ones that are declined: see the closed pull
requests for why several major bumps were not taken.

`github-actions[bot]` has commits in this repository but none of them are on
`master`, so it is not in the count above.

## AI assistance

**532 of the 1005 commits on `master` carry at least one `Co-Authored-By`
trailer** naming the model or agent that helped write them. Those trailers
total 541, because nine commits name two.

| Co-author | Trailers |
|---|---|
| Claude Opus 5.5 | 217 |
| Claude Opus 5 | 97 |
| Cursor | 81 |
| Claude Opus 4.8 | 67 |
| Claude Fable 5 | 41 |
| Mistral Vibe | 32 |
| Cursor Agent | 5 |
| Claude Sonnet 5 | 1 |

`Co-Authored-By` also credits people: contributors whose pull requests were
rebased or combined before merging keep their credit that way, and so does
dependabot. Those trailers are not in the table, which is why the commands
below filter on the AI co-authors' names.

This is disclosed rather than mentioned, because a project whose product is an
audit trail should be able to answer the question about its own history. The
trailers are in the commits and were there before anybody asked.

Every commit was reviewed and merged by the maintainer, `master` is protected
with required checks, and the test suite and detection benchmark gate the
merge. Authorship assistance is not the same as unreviewed code.

```bash
git rev-list --count HEAD
git log --format="%(trailers:key=Co-Authored-By,valueonly)" HEAD | sed 's/ <.*//' | grep -E '^(Claude |Cursor|Mistral Vibe)' | sort | uniq -c
git log --format="%H %(trailers:key=Co-Authored-By,valueonly,separator=%x2C)" HEAD | grep -cE '[ ,](Claude |Cursor|Mistral Vibe)'
```

## A correction

Until 2026-09-03 this file published **382 of 511 commits**, with a maintainer
count of 486, dependabot at 20 and `github-actions[bot]` at 4. Every one of
those numbers was wrong, in three separate ways, and the command printed beside
them did not produce them.

**They were counted across every ref rather than `master`.** This clone holds a
`backup-pre-rewrite` branch and a `refs/original/` backup from a history
rewrite, which together hold a second copy of 116 July 2026 commits, plus around
twenty stale local branches. None of that is pushed. So the larger numbers were
not merely inflated, they were **impossible for anyone else to reproduce**: a
reviewer running the published command on their own clone would get 414, not
511, and would have no way to tell why.

**382 was a count of trailer lines, not of commits.** It was the sum of the four
rows in the table. Seven commits carry two trailers, so the number of commits is
lower than the number of trailers, and the sentence said commits.

**The mailmap note was stale.** It described folding a placeholder
`your-email@example.com` identity into the maintainer's, and that identity does
not appear on `master` at all any more, because the rewrite fixed the author
field. The mailmap still earns its place for the two name spellings, but the
reason it gave was no longer the reason.

It is recorded here rather than quietly edited because the argument this project
makes to everyone else is that a published number should come from a command
anybody can run, and this file was the one place that was not true. It was found
while re-verifying figures for a grant application that cites this file as
evidence, which is roughly the worst place to find it and the best reason to
write it down.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most useful contributions are small
and testable: detection rules, DLP patterns, SIEM adapters, YAML rules and
benchmark corpus cases.

A case that makes a rule fire when it should not is worth more than a case that
confirms it works. Four such reports arrived from strangers on r/mcp in August
2026 and became issues [#103] through [#106], [#111], [#112] and [#120]. Two of
those seven are closed and shipped, in 0.6.0 and 0.7.0. The other five are open,
and they stay open with the original critique attached, because an issue that
records why the first design was wrong is worth more than a tidy tracker.

[#1]: https://github.com/blitzcrieg1/agentmetry/issues/1
[#30]: https://github.com/blitzcrieg1/agentmetry/pull/30
[#465]: https://github.com/blitzcrieg1/agentmetry/pull/465
[#468]: https://github.com/blitzcrieg1/agentmetry/pull/468
[#469]: https://github.com/blitzcrieg1/agentmetry/pull/469
[#470]: https://github.com/blitzcrieg1/agentmetry/pull/470
[#472]: https://github.com/blitzcrieg1/agentmetry/pull/472
[#474]: https://github.com/blitzcrieg1/agentmetry/pull/474
[#477]: https://github.com/blitzcrieg1/agentmetry/pull/477
[#433]: https://github.com/blitzcrieg1/agentmetry/issues/433
[#478]: https://github.com/blitzcrieg1/agentmetry/issues/478
[#483]: https://github.com/blitzcrieg1/agentmetry/pull/483
[#495]: https://github.com/blitzcrieg1/agentmetry/pull/495
[#496]: https://github.com/blitzcrieg1/agentmetry/pull/496
[#293]: https://github.com/blitzcrieg1/agentmetry/issues/293
[#486]: https://github.com/blitzcrieg1/agentmetry/pull/486
[#504]: https://github.com/blitzcrieg1/agentmetry/pull/504
[#505]: https://github.com/blitzcrieg1/agentmetry/pull/505
[#513]: https://github.com/blitzcrieg1/agentmetry/pull/513
[#515]: https://github.com/blitzcrieg1/agentmetry/pull/515
[#521]: https://github.com/blitzcrieg1/agentmetry/pull/521
[#530]: https://github.com/blitzcrieg1/agentmetry/pull/530
[#536]: https://github.com/blitzcrieg1/agentmetry/pull/536
[#542]: https://github.com/blitzcrieg1/agentmetry/pull/542
[#543]: https://github.com/blitzcrieg1/agentmetry/pull/543
[#549]: https://github.com/blitzcrieg1/agentmetry/pull/549
[#550]: https://github.com/blitzcrieg1/agentmetry/pull/550
[#551]: https://github.com/blitzcrieg1/agentmetry/pull/551
[#560]: https://github.com/blitzcrieg1/agentmetry/pull/560
[#565]: https://github.com/blitzcrieg1/agentmetry/pull/565
[#539]: https://github.com/blitzcrieg1/agentmetry/issues/539
[#561]: https://github.com/blitzcrieg1/agentmetry/pull/561
[#487]: https://github.com/blitzcrieg1/agentmetry/pull/487
[#490]: https://github.com/blitzcrieg1/agentmetry/pull/490
[#126]: https://github.com/blitzcrieg1/agentmetry/pull/126
[#139]: https://github.com/blitzcrieg1/agentmetry/pull/139
[#140]: https://github.com/blitzcrieg1/agentmetry/pull/140
[#145]: https://github.com/blitzcrieg1/agentmetry/pull/145
[#103]: https://github.com/blitzcrieg1/agentmetry/issues/103
[#106]: https://github.com/blitzcrieg1/agentmetry/issues/106
[#111]: https://github.com/blitzcrieg1/agentmetry/issues/111
[#112]: https://github.com/blitzcrieg1/agentmetry/issues/112
[#120]: https://github.com/blitzcrieg1/agentmetry/issues/120
