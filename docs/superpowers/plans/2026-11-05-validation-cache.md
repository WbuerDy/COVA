# Incremental evidence validation implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans inline; one final independent review.

**Goal:** Remove repeated source derivation and history parsing from the inference path while preserving the complete audit and model-visible behavior.

**Architecture:** A bounded, per-contract content-keyed cache retains successful immutable derivations and checks. All keys use actual inputs, never only caller-provided hashes. Version transitions and response parsing reuse prior successful work; linkage, current request identity, accounting and published decisions are still checked. A final uncached source-bound audit remains mandatory.

**Tech Stack:** Existing Python, unittest, JSON/SHA256; no new dependencies or production modules.

**Spec:** User-approved optimization in this conversation; measured evidence in `work/ours-innovation143-20261104/timing-review.json`.

## Global constraints

- Preserve source, labels, full-report evaluation, temperature=1 and complete pending/failure cost accounting.
- No ELSA/direct baseline or full model experiment during this optimization.
- Preserve historical raw outputs and frozen snapshots.
- No git repository exists; before copies, hashes and `work/validation-cache-20261105/ledger.txt` replace commits/worktree bookkeeping.
- Cache entries cannot share mutable result objects or survive their owning contract. Cache failures never become successes.
- Preserve no-new-facts stopping and changed-candidate-only rechecks. Reduce repeated unsuccessful local supplementation without inventing an early model verdict or changing its stopping policy.

## Review focus

- Mutation after warm cache: source, labels, old packet, identity, request, response, history links and published assessments must still be rejected where uncached validation rejects them.
- Content keys must include every dependency, including protocol, evidence permissions/types, correction attempts and expanded identity maps.
- Pending calls are persisted before validation/transport; unknown usage and exceptions keep their existing accounting semantics.
- Legacy protocols and zero-call cases retain uncached behavior; mixed contracts cannot contaminate each other.
- Bounded memory, eviction, returned-object mutation and failed computations must not alter correctness.

## Task 1: Incremental runtime audit

Modify `contract_evidence/evidence_supplement.py` and `scripts/run_smartbugs_evidence.py`; extend existing `tests/test_selective_supplements.py` and `tests/test_smartbugs_evidence_runner.py`.

- [x] Add failing tests proving repeated real validation reuses source/response work, while mutations after warming still fail.
- [x] Implement bounded `EvidenceCache.run(namespace, inputs, compute)` with detached results and success-only insertion.
- [x] Add optional cache arguments to version/history/boundary validators. Cache source derivation, verified transitions, rendered envelopes and parsed response checks; re-evaluate mutable history links and published conclusions.
- [x] Own the cache inside `execute_evidence`; retain an uncached terminal source-bound audit and existing durable pending callback order.
- [x] Run focused unittest discovery for selective supplements and the runner; record RED→GREEN evidence.

## Task 2: Avoid repeated local supplementation

Modify the existing supplemental provider in `contract_evidence/evidence_grounded.py` and `contract_evidence/evidence_supplement.py`.

- [x] Add failing tests showing repeated requests/no-new-facts reuse the unchanged source baseline, without losing new facts after source/identity changes.
- [x] Reuse content-keyed original/expanded evidence within a supplemental computation and cached transition reconstruction. Preserve request order, outcomes, candidate views and actual model-call decisions.
- [x] Run supplemental-provider, capacity, selective-recheck and grounded runtime tests, including no-new-facts and partial-correction cases.

## Task 3: Verification and timing

- [x] Replay real completed c001/c099/c117/c134 records with cached and uncached audit; compare results and reject tampered warmed records. Measure cold/warm costs separately, with no model calls.
- [x] Run full `.venv-vllm/bin/python -B -m unittest discover -s tests`.
- [x] Obtain one independent review of changes and untested failure modes; resolve material findings with regression tests.
- [x] Record changed-file hashes, actual tests, performance scope/limits and full-audit behavior in the existing work directory; update README concise current status.

## Task 4: User-authorized semantic repair and representative validation

- [x] Repair exact return-check obligations (SWC-104) and source-bound payout/credit reasoning (SWC-105) from confirmed c001/c141/c143 errors. Preserve uncertainty where evidence is incomplete; never consult gold labels in inference.
- [x] Add compiled positive/negative regression tests before implementation, including different call instances, omitted context, modifiers, unrelated guards and correct upper-bound/debit controls. Keep schema and parser aligned.
- [x] Freeze current code/inputs and run a small temperature1 own-method batch: c001/c008/c141/c143 plus c119/c132 regression cases and explicit controls. No ELSA/direct/full run. Retain every response, failed case and token.
- [x] Analyze target recovery, extra reports, ELSA-family bucket metrics and complete costs against historical own-method outputs; selected development cases are not generalization estimates. Record remaining arithmetic/storage/ordering limitations.

Outcome: Implementation and bounded diagnosis complete; semantic validation FAILED (1/6 controls), so no method-acceptance or full-dataset improvement claim. Separate six-case diagnosis retained failed-control status and costs.
