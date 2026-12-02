# Reentry confirmation implementation plan

> **For agentic workers:** Execute inline with executing-plans and TDD; one fresh whole-change review.

**Goal:** Resolve the applied-lock and prepaid-withdrawal false positives using source-bound native protection facts, retaining vulnerable controls.

**Architecture:** A separate Slither/Z3 worker checks two restricted sufficient conditions. Mutex verification checks the actual modifier and all mutable/calling entry points. Ether-accounting verification checks a single sender-keyed credit mapping across all writers and payouts: at each callback, committed credit plus outgoing value cannot exceed incoming credit plus msg.value, with no later credit writes or later value payouts. Exact report binding projects only positive anonymous facts into SWC-107 candidates.

**Tech Stack:** Existing Slither0.11.5, Z3 4.15.4.0 and explicit solc; existing 14B/96K inference service.

**Spec:** User-authorized continuation of the preceding arithmetic stage: verify remaining reentry protections and run the fixed comparison without confirmation. Existing no-source input policy and stopped143/follow-up queues are binding.

## Global constraints

- Use separate worker/artifact, leaving arithmetic and SWC104 workers and historical artifacts unchanged. Hash any reused worker dependency.
- Do not use detector silence, function names, lexical order or benchmark labels as safety proof.
- Mutex scope: one resolved zero-argument straight-line modifier, same boolean checked false/set true before its unique placeholder and cleared after; all relevant external entries use that exact mutex; no alternate reset, unsupported dispatch, delegatecall or assembly.
- Accounting scope: one address-to-unsigned credit mapping; all writes concern msg.sender. Model actual widths and modular unsigned arithmetic, bounded acyclic CFG, conditions and guards. Every mapping writer and Ether payout must satisfy the budget invariant. No credit writes after a possible callback; no value payout after another callback. One-call wrappers preserve msg.value once; other internal dispatch is unknown.
- Other state-only setup functions are outside the credit invariant but must not conceal arbitrary storage mutation or unmodeled internal calls. Read-only/cross-contract oracle safety is not claimed.
- Unknown/budget/solver/compile failure gives no certificate. Defaults256 steps/function,100ms/query,30s worker. Positive proof requires reached target and whole required entry inventory checked.
- Only exact directly bound external calls; every reported operation must be covered before candidate scoped evaluation. Existing output/citation/deferred-context checks remain active.
- One frozen26 comparison against work/smartbugs-arithmetic-20261101/controls, same labels/expectations/config/model;150000 total tokens,50000/record; retain every request/cost. Unaffected inputs must be identical.
- No Git: retain snapshots/diffs/manifests. Existing user authorization waives further approval handoffs; preserve artifacts instead of deleting workflow workspace.

## Review focus

- Alternate public entry or reset can bypass a mutex even when the reported function uses it.
- Wrong mapping key, stale cached balance, conditional/late debit, refund after callback, double msg.value credit or second payout must not obtain a certificate.
- Mutable parameters, short-circuit side effects, unsupported IR, nested/internal dispatch and compiler context ambiguity must fail closed.
- Incorrect source/category/report range, mixed operation binding or stale backend cannot inherit protection.
- A certificate for accounting at an Ether call does not prove unrelated read-only, cross-contract or other vulnerability claims safe.

## Task1 — Native verifier

Files: scripts/slither_reentry_worker.py; contract_evidence/reentry_confirmation.py; tests/test_reentry_confirmation.py.

- [x] Write compiler-backed positive/negative tests for mutex and accounting, cross-entry bypass, wrong key/amount, late/reset/multiple writes, wrapper and unknown/budget cases. Run RED before implementation.
- [x] Implement analyze_source(source, *, python, solc, timeout=30, max_steps=256, solver_timeout_ms=100), with local calls/status/witness inventory and source/compiler/worker/dependency hashes.
- [x] Run focused tests GREEN; preserve evidence and rulings.

## Task2 — Evidence integration

Files: reentry_confirmation.py; evidence_packet.py; evidence_semantics.py; evidence_grounding.py; evidence_grounded.py; run_smartbugs_evidence.py; prepare_reentry_confirmation.py; tests/test_reentry_projection.py.

- [x] RED exact-source/category/operation and source-free inference-entry tests.
- [x] Project only positive reentry_check; candidate-level scoped evaluations require all direct bindings/checks; scoped prompt retains ordinary citation/semantic validation without mandatory SWC107 refutation.
- [x] GREEN protocol/supplement/CLI/negative projection tests; all unrelated messages unchanged.

## Task3 — Review and comparison

Artifacts: work/smartbugs-reentry-20261101/.

- [x] Full suite and one fresh read-only independent review. Fix material findings with RED/GREEN and required suite; record limits.
- [x] Freeze code/input/artifacts; preflight actual-vocabulary grammars and all26 request boundaries.
- [x] Run one fixed comparison, audit paired outcomes/costs and queue state; report remaining errors without claiming dataset Precision/F1.

## Review ruling

Exact location cannot establish a generic SWC107 report subtype. Native reentry checks therefore do not enter blocking_proofs; they supply scoped repeat-withdrawal facts for model assessment. NewContract, unmodeled aggregate storage writes and unlocked mutex readers/getters are conservatively excluded. See work/smartbugs-reentry-20261101/progress.txt and review RED/GREEN logs.

Final outcome: implementation/regression checks pass (748 tests); fixed26 stays23/26. Target model semantic acceptance failed0/2, explicitly recorded in work/smartbugs-reentry-20261101/semantic-acceptance.json and RESULTS.txt. No full dataset restarted.
