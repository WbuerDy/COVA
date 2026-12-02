# Arithmetic Witness Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans to implement this plan inline. A fresh final reviewer checks the change.

**Goal:** Close the demonstrated multi-operation arithmetic gap with exact report binding, checkable successful-input witnesses, and bounded before/after validation.

**Architecture:** Preserve the existing packet and grounded protocol. Fix source-bound multi-quote binding only for arithmetic report site sets. Reuse the existing bounded solver for explicit UNSAT protection proofs and independently replayed SAT assignments against complete supported success/persistence conditions and the effect binding. Feed certificates through the same prompt/schema/parser constraints and remove only resolved gaps.

**Tech Stack:** Python 3.12, local solc 0.4.26, installed Z3, jsonschema/XGrammar, unittest; `.venv-train/bin/python -B`.

**Spec:** `docs/superpowers/specs/2026-11-14-balanced-evidence-training-design.md`, section 1.1. User explicitly requested continuing from relation constraints to feasible-input/protection-effect witnesses.

## Global Constraints

- Quality first; no new training with the unqualified corpus and no full experiment without significant verified quality improvement.
- Unknown, unsupported inputs, incomplete inventories, solver timeout and failed replay yield no certificate.
- New positive witnesses cover only old unsigned subtraction with immutable typed inputs, a complete acyclic modifier-free public/external function and a directly bound scalar state write that persists after all supported checks. No arbitrary storage reachability, aliases, loops, external/helper calls, hidden control, or whole-contract exploit claims.
- Keep raw old results and source identities. Freeze paired inputs/code/config before actual model calls; all failures and usage count. Use seeds 42/73 and temperature 1.
- No usable Git metadata; keep snapshots/hashes under `work/arithmetic-witness-20261114`. Do not delete evidence artifacts.

## Review Focus

- Two distinct exact quotes must bind a set of operations; ambiguous/repeated/missing quotes must not gain proof authority.
- A safe operation cannot refute an unsafe companion; one verified persistent unsafe operation is sufficient to support the candidate.
- Later checks may roll back a write, later writes may erase it, and state/parameter mutations must not be treated as immutable input relations.
- SAT alone is not a witness: assignment, types, exact operation/effect and executed conditions need replay; solver unknown is not safety.
- Decisive gaps close only with completed certificates; solver failures and irrelevant state writes must not fabricate risk or protection.

### Task 1: Exact multi-site arithmetic report binding

Files: `contract_evidence/hypotheses.py`, `evidence_packet.py`, `tests/test_arithmetic_witnesses.py`.

Interface: `_direct_report_operations(item, anchors, index)` returns exactly bound anchor IDs. Single-quote/line behavior stays with `_direct_grounding`; multiple quotes each require one unique exact source occurrence and one matching reported arithmetic anchor, with all quoted sites accounted for. This is a set binding, not hypothesis equivalence.

- [x] Compile guarded/unprotected mixed branches and reproduce missing direct IDs/proofs; test repeated quotes, stale/partial quote sets and multi-statement fragments stay unproved.
- [x] Implement the narrow binding helper and integrate only arithmetic projection; verify existing identity/projection/path tests.

### Task 2: Replayed successful-input certificate

Files: new `contract_evidence/evidence_arithmetic_witness.py`; integrate `evidence_grounding.py`, `evidence_grounded.py`, and retention if required; tests in `test_arithmetic_witnesses.py`.

Interface: `arithmetic_relations(packet, candidate) -> dict` returns execution_witnesses and blocking_proofs lists; `arithmetic_execution_witnesses(packet, candidate) -> list[dict]` exposes the witness list. Each witness binds operation_id, entry_id, effect_id, evidence_ids, input_witness and property scope. Returns no certificate outside supported complete relationships. Blocking requires explicit UNSAT for every reported operation using success constraints before any overwrite exclusion; solver unknown or missing counterexample never proves safety.

- [x] RED: unsafe mixed branch obtains a replayable input and persistent wrap; protected branch set gets existing universal protection proof. Type widths/renaming/equivalent predicates preserve semantics.
- [x] RED: rollback, overwritten results, input mutation, state operands, helpers, modifiers, loops, incomplete metadata, unsupported compiler and solver unknown/fabricated assignment obtain no positive certificate.
- [x] Implement complete conditional checks and exact effect binding; use solver only to propose typed inputs and independently replay relevant expressions, active paths, successful checks and final effect.
- [x] Integrate certificates into constraints, reject contradictory insufficient/refuted claims across transports, bind supported evidence to the witnessed operation, and suppress resolved gap requests without closing unsupported cases.
- [x] Run focused tests, preserving existing known/unknown semantics where no new certificate exists.

Model-driven refinement within this scope: a post-check rollback control remained insufficient after positive witnesses passed. Add universal successful-entry protection, with regression tests for optional/reversed checks, partial multi-site coverage and unknown solver results. Preserve the distinction between an earlier dominating check and a later rollback check. Copy returned model assignments so callers cannot mutate cached proof inputs.

### Task 3: Independent review and actual bounded validation

- [x] Independent read-only code review; fix material findings with RED→GREEN tests.
- [x] Run full project unittest suite and freeze final code hashes.
- [x] Run before/after controls with unchanged original five compiled sources plus positive/negative adversarial variants. Record exact-match counts and all usage; do not infer independent P/R/F1 from these development controls.
- [x] Update plan/ledger/README with actual outcomes and remaining generalization limits. Preserve source/experiment artifacts; clean only new generated caches.

Validation accounting: the first frozen run has 40 calls. Final rollback refinement changes only one of ten request payloads; reuse the other eighteen answers only after full payload+seed equality and final-parser validation, and issue two new changed requests. Preserve all 42 calls and initial misses in the usage/results ledger. After the cache ownership fix, reconstruct all final requests and revalidate all responses on current code; no resampling of byte-equivalent model inputs.

Completion: 1651 tests pass on final code; original controls 6/10→10/10, expanded controls 10/20→20/20. Eight real inputs / fourteen arithmetic candidates have no additional certificate coverage. This bounded implementation plan is complete; balanced corpus construction, new training, independent P/R/F1 validation and full-run qualification are not complete. See `work/arithmetic-witness-20261114/verification.json`.
