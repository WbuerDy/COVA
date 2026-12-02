# Selective supplements and concrete loss reasoning

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans inline. User authorizes autonomous fixes and bounded verification.

**Goal:** Stop replaying unchanged candidate checks after evidence expansion, and improve the distinction between a syntactic risk indicator and a concrete loss mechanism.

**Architecture:** Protocol 7 supplements compare each candidate's complete isolated evidence view before and after expansion, including types, dependencies and metadata. Only changed views are rechecked; unchanged accepted assessments remain byte-identical and are replay-audited. Category questions and selection receive the relevant conditional causal relations without converting them into exploit proofs or priority rules.

**Tech Stack:** Python, unittest, JSON Schema, XGrammar, local Qwen2.5-14B at 96K.

**Spec:** This document records the approved scope inferred from the latest user instruction and the 20261102-030443 analysis.

**Final execution status:** Implementation and bounded measurement completed. Semantic acceptance is **not passed**: controls remain 25/26, selected cases remain 7/13, with gains c004/c082 and regressions c036/c087. Token usage on those 13 cases fell 24.49%. See `work/smartbugs-mechanism-supplements-20261102/RESULTS.txt` and the ledger for retained/rejected changes. All execution checkboxes below denote work performed, not successful model semantics.

## Global Constraints

- Candidate verification only; separately preserve coverage gaps and uncertainty.
- No raw Solidity in model inputs; no truth labels or benchmark identifiers in production logic.
- Preserve frozen labels, historical runs, native facts, actual token accounting, strict response validation and output limits.
- No new full143 or other-dataset run in this stage. Validate the 13 changed cases and 26 existing controls, plus offline tests.
- Keep the existing 14B service; no restart, unrelated process termination or GPU changes.
- Repository has no Git. Use before snapshots, manifest, diff and persistent ledger instead of commits or deleting audit files.

## Review Focus

1. Changed shared facts/types or deferred permissions must trigger recheck even if an outcome is attributed to another candidate.
2. Partial responses must not overwrite unchanged checks, omit changed candidates, or permit forged history/scope.
3. Multiple groups/rounds and protocol repair preserve correct preceding versions and complete final coverage.
4. Callback causal relations remain conditional; real safeguards and unresolved deployment conditions are retained.
5. Time/order/public-payout reasoning must retain real positive examples; ordinary state changes alone are not loss proofs.

### Task 1: Selective supplement replay

Files: evidence_supplement.py, evidence_inference.py, run_smartbugs_evidence.py; new tests/test_selective_supplements.py.
Interface: recheck_candidate_ids(before, after, candidate_ids) returns all candidates whose isolated select_packet view changes. Explicit row policy retains legacy all-group replay for historical/other protocols.

- [x] RED: real source-provider expansion rechecks only affected candidate; retain unchanged check verbatim. Assert source boundary after every progress publication.
- [x] RED: shared type/dependency/deferred changes counted; final check/scope/history tampering rejected; legacy tests retained.
- [x] Implement selection, merge and exact replay validation; record selected IDs on supplement events and validate them against packet differences.
- [x] GREEN: focused runtime/provider suite and whole suite. Snapshot diff and ledger.

### Task 2: Loss mechanism and selection context

Final files: evidence_grounded.py, evidence_grounding.py; selection and operation-binding regression tests. Verification questions in evidence_reasoning.py were restored after model regressions.
Interface: selection_data includes all applicable supported causal traces with evidence closure, not just authority traces. Retains supported-only principal selection, unknown constraints, no fixed category ranking.

- [x] RED: cached-credit/return-check traces must survive into selection with exact referenced facts; insufficient/refuted hypotheses cannot inject supported causal claims.
- [x] Evaluate stronger SWC-105/114/116 criteria; retain them only in principal selection after rejecting broader verification-prompt changes and a potential-authorization gate that regressed accepted cases.
- [x] Add RED/GREEN reported-operation citation binding for met risk and supported final witnesses; preserve schema/parser/actual-vocabulary grammar parity, output fields and reserves.
- [x] Complete structural tests and actual 14B bounded paired cases/controls; report unresolved semantic failures rather than declaring acceptance.

### Task 3: Review and bounded acceptance

- [x] Run full tests; one fresh read-only reviewer per executing-plans. Later model-discovered defects covered by RED/GREEN and full-suite reruns; no review loop.
- [x] Freeze code/input hashes. Real-vocabulary grammar and source-boundary preflight before model calls.
- [x] Run 26 controls and 13 changed cases at original per-record budgets, actual usage ledger. No automatic bulk follow-up.
- [x] Save paired label/check/cost results, limits, final hashes and changes.diff; report concrete outcome in Chinese.
