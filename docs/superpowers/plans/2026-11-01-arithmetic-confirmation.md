# Arithmetic confirmation implementation plan

> **For agentic workers:** Execute inline with executing-plans and TDD; one fresh whole-change review after implementation.

**Goal:** Prove applicable unsigned addition/subtraction protection for the three remaining arithmetic controls, without source in model requests.

**Architecture:** A separate Slither/Z3 worker symbolically traverses bounded acyclic function CFGs, using actual unsigned bit widths and array Select/Store for flat mappings. Only UNSAT overflow queries on every modeled reachable path produce a range proof. A statically resolved pure internal/library target may supply a universal arithmetic summary; exact source/report coordinates bind that summary to the actual reported call. Unknown and satisfiable queries do not determine a vulnerability verdict.

**Tech Stack:** Existing Python3.10 Slither0.11.5, explicit solc; pinned z3-solver4.15.4.0; Python3.12 inference host; existing14B/96K service.

**Spec:** User-approved next step in conversation: check actual operands, execution paths and intervening writes; then fixed controls. Native helper/protocol boundaries remain in docs/native-helper-confirmation.md.

## Global constraints

- No source, names, spans, solver expressions, hashes or ground truth in model input; compact anonymous facts only.
- Existing SWC104 worker and artifact remain unchanged. New artifact key arithmetic_confirmation, packet field arithmetic_check, source/compiler/worker integrity checks.
- Only unsigned + and - with known widths. Signed operations, casts not modeled, assembly, loops, modifiers, dynamic calls, inheritance-dependent dispatch and unsupported effects remain unknown. Solver100ms/query, function256steps, helper8levels, worker30s timeout.
- Treat arbitrary incoming state as unconstrained, including state with constructor initializers. Track actual local/state assignments and flat mapping aliasing; do not assume distinct symbolic keys.
- Summarized helpers must be implemented static internal/private targets, with no state writes or modifiers; prove all their arithmetic for every argument value. Do not use function/library names as proof.
- Bind unlocated library reports only to a unique exact native call, independent of whether its arithmetic was proved; never replace an existing different operation binding.
- Keep all nonapplicable messages unchanged. Proofs constrain only their candidate/category; unproven findings stay local audit.
- One frozen26 comparison, max150000 total tokens and50000/record, unknown usage stops. Same source/reports/labels/expectations/model/config; no143 or follow-up queue restart.
- NoGit: keep before snapshots, diffs, hashes and logs. Existing authorization permits implementation/testing without confirmation.

## Review focus

- Unsigned semantics, uint8/uint256 boundaries and zero subtraction.
- A guard on a different mapping key or before an aliasing write cannot prove the target safe.
- One unsafe branch, unmodeled continuation, or solver timeout prevents universal proof.
- A checked library summary cannot protect an unchecked/other/unresolved call.
- Report coordinate ambiguity, stale artifacts and non-SWC101 candidates cannot inherit range proofs.

## Task1 — Native arithmetic execution

Files: scripts/slither_arithmetic_worker.py; contract_evidence/arithmetic_confirmation.py; tests/test_arithmetic_confirmation.py; pyproject.toml optional dependency.

- [x] RED compiler-backed safe/unsafe/unknown tests; range checks, branches, overwrites, mapping aliasing, widths, static checked/unchecked libraries, unsupported scope and budgets.
- [x] Implement analyze_source(source, *, python, solc, timeout=30, max_steps=256, solver_timeout_ms=100) and standalone worker with operation/call findings, reached-path queries and universal pure-call summaries.
- [x] GREEN focused tests and audit all unsupported outcomes.

## Task2 — Exact projection and model protocol

Files: arithmetic_confirmation.py; evidence_packet.py; evidence_semantics.py; evidence_grounding.py; evidence_grounded.py; run_smartbugs_evidence.py; prepare_arithmetic_confirmation.py.

- [x] RED exact coordinate/source/stale proof rejection and source-free real inference-entry tests, including checked library's missing initial binding.
- [x] Attach positive arithmetic_check to bound operations/calls; complete only unique native call binding for unlocated reports, independently of proof status.
- [x] Extend existing blocking_proofs contract with candidate-scoped arithmetic protection, preserving deferred context and required proof citations; append scoped instruction only when such proof exists.
- [x] GREEN tests for mixed/unbound candidates, anonymous packet validation, supplement/replay and actual vocabulary grammar preflight.

## Task3 — Review and bounded comparison

Artifacts: work/smartbugs-arithmetic-20261101/.

- [x] Full suite; fresh read-only whole-change review; reproduce/fix material findings once with RED/GREEN and required suite.
- [x] Freeze code, unchanged originals/labels/expectations/config and enriched artifacts; preflight all26 before model calls.
- [x] Execute one26 comparison, retain every response and cost, analyze paired changes and explanations, verify boundaries/hash/stopped queues.
- [x] Report residual errors and scope limitations honestly; control matching is not full-dataset precision/F1.
