# Relational Evidence Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Constrain risk/protection judgments by operation-specific program relationships, restrict supplement requests to the assessment they can actually change, and verify the changes before any new training/full experiment.

**Architecture:** Keep existing source-derived facts and grounded protocol. Add operation-scoped witness requirements and a shared typed gap-dependency policy, consumed by prompt, output grammar and parser. Repair idempotent supplements without masking substantive mutations; independently audit balance and quality eligibility.

**Tech Stack:** Python 3.12, unittest, installed solc, jsonschema/xgrammar; `.venv-train/bin/python -B` for the full suite. The vllm environment lacks accelerate and cannot execute two existing trainer boundary tests.

**Spec:** `docs/superpowers/specs/2026-11-14-balanced-evidence-training-design.md`, amended by the user's latest focus on checkable risk/protection relations and conclusion-changing gaps.

## Global Constraints

- User authorizes implementation and verification, and cleanup of genuinely unused/obsolete material.
- Balanced data and evidence supervision remain mandatory before new training; no invented negative labels or evaluation leakage.
- Quality first: no cost gate; P/R/F1 must improve before full experiments. No new full run during unqualified validation.
- Preserve raw predictions, source/adapter identity and evaluation denominators. Validation bugs are not model quality gains.
- No usable Git metadata exists. Preserve before copies and hashes under `work/relational-evidence-20261114/`; no commits/worktree creation possible.
- Test new behavior RED→GREEN. One final independent review. Parallel investigations/isolated implementation modules follow dispatching-parallel-agents; coordinator integrates shared files.

## Review Focus

- A multi-operation candidate must not borrow another operation's incompatible guard to justify refutation (Task 2).
- Unknown or incomplete relationship metadata must not silently become a proof (Task 2).
- Risk-only gaps cannot be used to postpone an established risk by calling them protection gaps (Task 3).
- A no-addition replay may preserve reference order but must still reject real evidence or identity changes (Task 1).
- Missing balanced training evidence or confirmation results must never be represented as quality qualification (Task 4).

### Task 1: Idempotent supplement and historical replay

Files: `contract_evidence/evidence_grounded.py`, `tests/test_supplement_idempotence.py`; new read-only replay script in this task's work directory.

Interfaces: existing `supplement_evidence(record, labels, packet, identity, requests, *, cache=None)` and `validate_versions` stay compatible.

- [x] Reproduce legal unsorted evidence references being reordered by a no-addition grounded supplement; assert exact input/identity immutability.
- [x] Run failing tests with real source projection.
- [x] Preserve existing reference order when the operation adds no evidence; retain strict validation of actual fact changes and source identity.
- [x] Verify related provider tests, then rederive the 20 historical failures from source without altering stored artifacts. Save result/usage and source hashes separately.

### Task 2: Operation-scoped protection witnesses

Files: `contract_evidence/evidence_grounding.py`, `contract_evidence/evidence_grounded.py`, `tests/test_relational_judgment.py`.

Interfaces: augment `bindings(packet,candidate)` with `operation_protection_scopes` (operation ID → legal blocking witness IDs derived from existing exclusions). `validate_assessment` and `response_format` enforce compatible witness coverage per reported operation when claiming global protection; `render` exposes the same relationships.

Review refinement: preserve all prior short-list citation orderings. For more than three independent witness requirements, allow an ordered long list with one permitted ID per schema-derived slot; repeated shared witnesses retain satisfiability. `evidence_response_contract.py` exposes these slots and output reservation includes their size. This avoids the old capacity rejection and factorial long-array permutations. It does not certify protection effectiveness.

- [x] Compile a two-branch arithmetic fixture: `if(flag){require(x>=y);n=x-y;}else{n=y-x;}` with both operations in one report. Assert a refutation of y-x citing only the first branch guard is rejected by parser, schema and compact grammar.
- [x] Assert actual separate compatible protections remain admissible and incomplete metadata remains unknown, not a synthesized protection proof.
- [x] Implement shared relational witness requirements without replacing facts or using category labels as verdicts.
- [x] Run focused tests and verify single-operation compatibility.

### Task 3: Typed decision dependencies for gaps

Files: new `contract_evidence/evidence_gap_dependencies.py`, `tests/test_gap_dependencies.py`; coordinator integrates `contract_evidence/evidence_grounded.py` and `contract_evidence/evidence_grounding.py` after Task 2 shared-file edits end.

Interfaces: `gap_assessment_sides(kind: str) -> tuple[str,...]` and `assessment_gap_options` use one auditable policy; risk_relation/loss_mechanism affect risk only; unproven shared context remains available to both assessments. Native unresolved_reentry claims already bind an unknown protection relation: reentry_mechanism retains generic permission for both sides, narrowed by the existing bound claim validator. Source-bound resolved state dependencies still narrow each side.

- [x] Reproduce compiled native payout accepting risk=met/protection=unknown with a risk_relation request marked affects=protection.
- [x] Implement and test the shared policy, including unknown-kind rejection and legitimately shared context.
- [x] Integrate it into advertised gap options, response schema and parser; reject a request whose declared assessment side is already settled or excluded by the typed dependency policy. This is a necessary relevance filter, not complete counterfactual decisiveness verification.
- [x] Verify grammar/parser parity and that true missing risk remains insufficient rather than being forced supported.

### Task 4: Validation, training readiness and repository cleanup

Files: new `scripts/audit_evidence_training_readiness.py` and tests as needed; run reports under the work directory; concise repository documentation update.

Interfaces: read existing frozen corpus, independently count families/targets/negative and evidence-task support, produce `training_ready=false` with explicit deficits when the proposed balanced multi-task requirements are absent. This audit is not a new corpus builder or a teacher label generator.

- [x] Verify current 500-row corpus cannot pass balanced nine-family/evidence-task readiness; derive counts from rows, crosscheck manifest hashes, preserve unknown provenance.
- [x] Run all relevant deterministic controls and the complete project suite, recording exact test counts and failures.
- [x] Compare current versus before-snapshot program constraints on saved real examples; report request/acceptance changes, not synthetic P/R/F1.
- [x] If ready data/qualification is absent, record training/full run as not eligible; never run the old skewed adapter as a newly trained model.
- [x] Audit obsolete material before deletion; remove generated caches and only demonstrably unused disposable code. Preserve referenced compatibility modules, source datasets, checkpoints and raw experiment records.
- [x] Obtain independent code review, fix material findings with regressions, rerun affected checks and full suite after final code changes.

## Scope ruling

The latest user steering makes relational correctness the first implementation milestone. This plan implements and validates that prerequisite; the approved balanced multi-task dataset/training/confirmation design remains the follow-on requirement, and is not claimed completed by unit tests or readiness auditing. If data are not yet adequate, publish the actual deficit and continue feasible code validation rather than train on invalid supervision or start a full study.
