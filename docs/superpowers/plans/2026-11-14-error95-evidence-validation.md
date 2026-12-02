# Error95 Evidence Validation Plan

> Execute inline with isolated audit tasks, TDD and one fresh final code review; preserve raw artifacts because this workspace has no Git metadata.

**Goal:** Compare the exact historical95 conservative family false negatives with current evidence behavior, fix demonstrated relation/extraction defects, and measure real-sample changes before any broader experiment.

**Architecture:** Freeze original verifier inputs and report identities, separate protocol restoration from semantic detection, and audit current focused/full candidate context. Repair caller-context traversal so sharing a callee/modifier cannot import unrelated entries. Recognize legacy hash builtins only under complete compiler/source identity. Validate changed real candidates with fixed requests/seeds; retain unknown when no checkable relation is supplied.

**Tech Stack:** Python unittest, existing compiler ASTs/local solc, existing14B service, exact tokenizer and source/hash manifests.

**Spec:** `../specs/2026-11-14-balanced-evidence-training-design.md` section1.1/4 and user's explicit request to compare95 errors and continue improving evidence-insufficient cases.

## Global Constraints

- No new training or broad143 experiment. Existing95 are development errors, not independent test data. Preserve all original predictions, labels and failed runs.
- The95 denominator uses conservative family scoring: failed wrapper gives empty report. Report8 protocol failures and four already-supported failed cases separately.
- Keep original candidates; identify them by original report membership, never assume C/R IDs survive re-projection.
- No cost-based rejection. Token/context limits remain physical constraints, failures explicit. Do not turn unknown into positive merely to reduce insufficient.
- Every claimed model improvement needs actual model output or exact payload+seed reuse validated by the corresponding parser. Offline proof availability is a separate statistic.

## Review Focus

- A shared modifier/helper is not a path from one public entry to another; real ancestors of a reported internal/modifier operation must remain visible.
- Legacy positive builtin references must not promote shadowed names, missing declarations, AST fragments, imports or unresolved inheritance.
- Caller suffixes, modifier suffixes and post-call guards still determine failure continuation; argument helpers with side effects cannot be discarded generically.
- Fixed95 membership includes failed and absent-candidate cases; don't silently shrink denominators or label restored execution as a new detection.
- New extraction can reallocate evidence IDs; exact report identity, source and code hashes bind all comparisons.

### Task1: Frozen95 audit

- [x] Rebuild95 manifest with policy and disjoint failure buckets; verify against prior artifact provenance.
- [x] Snapshot current code; compare current constraints/gaps to historical last-reviewed packets for all95, including full retained context separately.
- [x] Identify affected real candidates and establish source-backed expected relations before model calls.

### Task2: Relation and builtin fixes

Files: `contract_evidence/evidence_grounding.py`, `contract_evidence/compiler_builtins.py`; focused tests for invocation scope and legacy hash identity.

- [x] RED: public entries sharing a modifier/helper do not enter each other's protection or gap scope; real helper/modifier callers and forward nested context remain visible.
- [x] Implement separate backward ancestor discovery and forward context closure in `bindings(packet,candidate)`; no API shape change.
- [x] RED: actual complete legacy sha3/native hash identity works with fully bound local inheritance; user homonyms, omitted nodes/declarations, imported/unresolved bases remain unresolved.
- [x] Implement bounded compiler identity reuse; preserve modern and previous blockhash behavior.
- [x] Run focused extraction, scope, supplement, parser and historical compatibility tests.

### Task3: Actual validation and report

- [x] Freeze after code and same-source95 audit. Compare per-candidate identities and explain any changed memberships.
- [x] Run fixed before/after real-candidate pilot for affected errors and source-audited positive/negative candidates, retaining unproved relations as unknown; preserve all calls, responses and costs. Expand real95 verification only from validated changes; never silently claim unrun cases improved.
- [x] Fresh independent final code review; material findings RED→GREEN, then full suite.
- [x] Publish per-sample95 status table, model-verified improvements/regressions/unknowns, residual bottlenecks and full-run gate decision. Clean only generated caches.

### Task4: Executed-call repair discovered by actual pilot

The first after-pilot supported c008/C6 even though its compiler-bound expression only configures `.call.value(_wei)` and never invokes the resulting function. Preserve the failed pilot and source-only expectations; fix before any broader experiment.

- [x] Reproduce downstream false conditional trigger even with an existing native boundary; require an actual outer invocation and matching native operation (4 tests, RED→GREEN;53focused compatibility tests passed).
- [x] Repair source indexing and call-context extraction; preserve actual legacy/modern calls, argument helper effects and uncertain identities.
- [x] Freeze final code, rerun95 offline comparison with explicit changed-identity accounting, and validate third-arm model outputs. Exact payload+seed reuse may avoid duplicate calls; every reused response must be parsed by final code.
- [x] Run final regression checks and independent review of the new call-identity change.

Validation-driven additions: preserve parenthesized final invocation under exact outer source ranges; singleton callee grouping is not execution itself. For unlocated SWC104 reports with no reported operations, require risk-unknown and an owned source-location gap, never support from nearby state writes. Complete success-only function-body relations are separated from full invocation proof: unverified modifier continuation stays unknown. Preserve both the initial false-positive pilot and the held final-audit revision; use final-v2-audit for the next model-confirmed revision.

## Final outcome

All scoped tasks completed: final-v3-audit verifies95sources/190packets and preserves913original candidates/253truth-family candidates. Actual fixed-context pilot covers7samples/21candidates/two seeds, not full95 inference; other88 remain explicitly untested. Final1717tests passed342.980s and independentreviewclosure matches frozen production hashes.

Candidate repeated-measure counts: true support7→28,insufficient31→9,false positives2→2,erroneousrefutations2→3. Deduplicated10source/site pooled descriptiveP/R/F1:.6667/.3333/.4444→.8333/.8333/.8333; two seeds are not independent samples. One previously correct candidate regressed. First after-pilot with8false positives is preserved, alongwith all held audit revisions.48physicalcalls/423766tokens total, allusageknown.

Full-run gate NOTpassed: residualc059/C4falsepositive, c027/C6,C9seed42 andc022/C9seed73erroneousrefutations, c059/C14seed42regression, and no independent balancedmultifamilyend-to-endvalidation. Nextimplementation is precise return-to-caller/failure-continuation evidence and proof-bound protection claims, as detailed in work/error95-evidence-20261114/report.txt and residual-c059-audit.txt. No newtraining/full143experiment started.
