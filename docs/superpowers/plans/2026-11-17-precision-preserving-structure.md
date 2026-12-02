# Precision-preserving structural evidence implementation plan

> **For agentic workers:** use subagent-driven-development for disjoint source
> modules and fresh reviews; root owns parent snapshots, integration and scoring.

**Goal:** Maximize source-supported evidence coverage while preserving every
existing candidate/hypothesis and the frozen atomic metric.

**Architecture:** Add independently validated overlays for structural source
roles, never alter parent pools or add unreviewed vulnerability claims. Report
typed evidence coverage separately from historical atomic-statement-v1.

**Tech Stack:** Python, existing Solidity compiler/AST/graph utilities, unittest.

**Spec:** `docs/superpowers/specs/2026-11-17-precision-preserving-structure-design.md`.

## Global constraints

- User has explicitly authorized autonomous execution; no additional approval.
- No Git metadata, commits, worktree deletion, old-file deletion or model training.
- Snapshot all current source/tests/experiments first; retain all 2,560 old IDs.
- No labels in construction, no fake ranges/votes/edges, no full-function credit.
- Precision values require independent gold; unchanged hypotheses are proved by
  identity equivalence, not inferred from retained static votes alone.

## Review focus

- Actual AST identity versus derived source subregion must remain distinguishable.
- Header membership supplies no arbitrary dependency or extra SWC claim.
- Write-only, shadowed and overwritten globals cannot masquerade as seed reads.
- Closing delimiters are diagnostic and require fully covered block operations.
- Three coverage metrics and complete/incomplete precision remain explicitly named.

## Task 1 — scope and delimiter contexts

Create `contract_evidence/source/structural_context.py` and additive real-compiler
tests `tests/source/test_structural_context.py`.

- [x] Write RED tests for signature-only projections, modifier identity/order,
  abstract functions, Unicode, source delimiters and incomplete block exclusion.
- [x] Implement `build_scope_contexts(record,native,pool,atomic)` with the spec's
  exact shared item schema and source validation; defaults elsewhere unchanged.
- [x] Run focused source regressions; deliver source hashes/diff for fresh review.

## Task 2 — initializer dependencies

Create `contract_evidence/source/initializer_context.py` and
`tests/source/test_initializer_context.py`.

- [x] Write RED tests for actual selected-operation reads of global seeds,
  legacy/modern declaration IDs, shadowing, write-only/event-only and overwritten
  values, multi-hop initializers and cross-file/UTF-8 identity.
- [x] Implement `build_initializer_contexts(record,native,pool,atomic)` with
  conservative positive witnesses; source-only unavailable diagnostics otherwise.
- [x] Run focused regressions; deliver source hashes/diff for fresh review.

## Task 3 — precision preservation and scoped quality

Create `contract_evidence/evaluations/candidate_precision.py` and
`tests/evaluations/test_candidate_precision.py`.

- [x] Write RED tests: changed/removed/added hypothesis rejected; duplicated page
  pointers normalized; absent truth stays U; partial labels do not certify P;
  conflict/unknown judgment rejected; complete source-scoped precision gate.
- [x] Implement audit and scoped metrics APIs from spec; no label construction.
- [x] Run focused regressions and review; keep counts/identity/coverage distinct.

## Task 4 — root integration and immutable module experiment

- [x] Capture before inventory, parent-v3 executable source, 2,560 test IDs and
  old-history hashes before any source edit; builder-check the spec/interfaces.
- [x] Integrate source modules into an additive overlay producer plus independent
  validator and a staged controller; use failed tests before production code.
- [x] Exercise source policies on frozen external controls and all baseline arms;
  freeze overlays, identity audits and geometry before annotations are opened.
- [x] Score atomic-v1, typed-structure and delimiter-envelope metrics separately;
  record category limitations, questionable annotations, gains and losses.
- [x] Run full final suite, source/hypothesis/native-vote/history checks and final
  independent review. Print all coverage results and numerical-precision limits.
