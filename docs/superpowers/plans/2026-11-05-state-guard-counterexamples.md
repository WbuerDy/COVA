# State guard counterexamples implementation plan

> Execute inline with executing-plans, systematic debugging and TDD; one fresh whole-change reviewer before final validation.

**Goal:** Stop treating a condition that admits unsigned wrap as an effective blocker or an unresolved request for the same protection facts.

**Architecture:** Reuse the certified same-version query front end and bounded bit-vector solver. Produce conditional concrete counterexamples; additionally prove risk implies continuation when possible. Only a complete local inventory whose every protection necessarily admits the risk can close a protection state gap. Never infer exploit/state reachability from SAT.

**Tech Stack:** Existing Python/AST/Z3/schema/compact grammar; no new production modules or dependencies.

**Spec:** User-approved next step from work/state-guard-versions-20261105/analysis.txt and chat. Own method, temperature1, fixed full-report metrics/candidates; representative experiments only.

## Constraints and review focus

- Preserve all previous proof gates, unknown handling, independent guards, later rollback, and exact source/operation binding. No contract IDs, label-specific examples or variable-name rules in production.
- Source order does not order sibling effects: no non-builtin calls; conservative writes and alias restrictions remain. Multiple indexed reads of one mapping base do not receive SAT witnesses unless identical.
- Counterexamples only reject their own guard/call alias as blocking evidence; they do not add conditional-risk facts or a vulnerability verdict.
- Close only state_binding with affects=protection, and only with all relevant guards risk-implied, no deferred/missing facts, one report operation, and only guard call aliases/current operation in the complete entry inventory. Additional guard-internal arithmetic conservatively prevents closure. Preserve actionable risk unknown for actual stored operands, including an explicit exception to the existing conditional-risk schema rule; independent/compound policies remain usable blockers.
- Schema, compact grammar and parser must agree. Test padding of wrong guard citations, wrong function/branch, changed states/keys, unknown solver, cached witness mutation, independent and later guards.
- Freeze before calls; retain every failed/no-candidate case and all costs. No full143/ELSA/direct inference. Shared vLLM unchanged.

## Work

- [x] Add failing compiled tests for reversed/equivalent guards, scoped witnesses, gap affects, protected/independent/later cases and conservative vetoes.
- [x] Factor existing same-version queries, implement bounded counterexamples and strict protection-gap closure in existing evidence_semantics.py. Integrate metadata retention, constraints, schema and parser in existing evidence_authority.py/evidence_grounding.py/evidence_grounded.py.14 new focused tests pass; prior15 state-proof tests preserved.
- [x] Fresh review, three findings reproduced/repaired, complete1062 tests pass; before/final hashes saved, no Git operations.
- [x] Freeze exact8 controls, prior12 preflights and320 files. Isolated real requests selected:c045 two repeats; cumulative:c141/c143 two repeats. Controls6/8 to7/8;16 calls/39,799 tokens, no rerun-to-pass.
- [x] Evaluate real expansion gate. Gate failed, all three arm entrypoints reject before calls; no isolated/cumulative real or full143 metrics. Preserve all12 diagnostic cases including c140. Original conditional real step did not run.
- [x] Analyze outcomes and hashes. Remaining model failure changed protection-gap to risk-gap while its text still misread the guard. A compiled initialization-only pair produces identical packets/messages despite different underflow behavior; saved as zero-model diagnostic. See work/state-guard-counterexamples-20261105/analysis.txt.
