# Grounded evidence v2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans to implement this plan inline, task by task, with one fresh whole-change reviewer at the end.

**Goal:** Repair the observed candidate normalization, false missing-information, unsupported refutation and selection-context failures without resuming experiments.

**Architecture:** New opt-in protocol 7 wraps the existing extraction and transport with audited normalization, local static constraints and richer candidate assessments. Legacy protocols remain unchanged. Model replies are validated and corrected within existing limits, never overwritten by ground truth.

**Tech Stack:** Python 3.12, unittest, existing JSON-schema/xgrammar and tokenizer code; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-01-grounded-evidence-v2-design.md`.

## Global Constraints

- No new model inference, experiment restart, frozen-artifact edits, or label changes.
- No source/ground-truth/sample metadata in prompts; unknown facts remain unknown.
- `grounded_evidence_v2`, evidence-only protocol 7; protocols 3–6 remain replayable.
- Retain before snapshots and verification artifacts because this workspace has no Git repository.

## Review Focus

- A spoofed/mismatched report tool or a known conflicting category must not silently change meaning (Task 1).
- Unknown modifier argument bindings/continuations and unrelated helper calls must not become proven protection (Task 2).
- Safe arithmetic/locks and unsupported alias/control-flow cases must not be forced into vulnerabilities by a static shortcut (Task 2).
- Assessments/citations tampered after a model response must fail causal replay; source-like model text is never promoted into facts (Task 3).
- Larger observations and selection data must fit the same per-request context/output/total budgets; all calls remain counted (Task 3).

## Task 1: Audited cached-report normalization

Files: create `contract_evidence/evidence_normalization.py`, `tests/test_evidence_normalization.py`.
Interface: `normalize_record(record, labels) -> (copied_record, audit)`; raw record is immutable and truth-independent. `prepare_evidence` in the new protocol uses this copy; all supplements use the identical normalization.

- [ ] Write tests for exact unknown detector mapping, legacy storage/short-address projection, known conflicts, tool mismatch, unknown detector, no report, and source/truth invariance.
- [ ] Observe RED with `python -m unittest discover -s tests -p test_evidence_normalization.py`.
- [ ] Implement and observe GREEN. Record command/output and changed-file hashes.

## Task 2: Candidate-local grounding and guarded review

Files: create `contract_evidence/evidence_grounding.py`, `contract_evidence/evidence_grounded.py`, `tests/test_evidence_grounded.py`.
Interfaces: `bindings(packet, candidate) -> dict` and `constraints(packet, candidate) -> dict` in grounding; new method provides `prepare_evidence`, `instruction`, `render`, `response_format`, `parse_checks`, `gap_options`, `supplement_evidence`, `output_reserve`, and selection helpers mirroring existing call sites. Checks retain the existing core plus a validated `assessment` object.

- [ ] RED: resolved modifier rejected as missing; unresolved target/argument binding retained; unrelated discarded-call gaps excluded; unsafe subtraction/known callback pattern reject the observed not_met response; constant safe arithmetic, checked arithmetic, pre-call update, locks and unknown alias/loop contexts retain honest outcomes.
- [ ] Implement conservative typed-fact rules, operation/protection binding, bounded complete observations and assessment preservation.
- [ ] GREEN: run `test_evidence_grounded.py`, compile native grammar for positive/negative/unknown/report-only cases. No fabricated verdicts or truth-based branches.

## Task 3: Runtime, selection, budgets and replay

Files: modify `contract_evidence/evidence_inference.py`, `evidence_supplement.py`, `evidence_groups.py` as needed; `scripts/run_smartbugs_evidence.py`, `scripts/validate_evidence_controls.py`; create `tests/test_evidence_grounded_runtime.py`.
Interfaces: `analyze_evidence(..., reasoning_method='grounded_evidence_v2', execution_steps=True)` emits protocol 7; boundary and history validation route to the matching method. CLI accepts `--reasoning-method grounded_evidence_v2`. New selection retains assessment references and never permits unsupported IDs.

- [ ] RED: real runtime fake-transport tests prove invalid-to-corrected accounting, normalization at preflight, full selection references, immutable history, source/gold exclusion, valid supplement rerender, and legacy mode identity.
- [ ] Wire all consumers; ensure selection planning reserves the enriched envelope and maximum bounded output.
- [ ] GREEN: targeted runtime/runner/grammar tests; then full `python -m unittest discover -s tests`.

## Task 4: Saved-case offline acceptance and review

Files: diagnostic driver and logs under `work/grounded-evidence-v2-20261101`; update `docs/evidence-staged-reasoning.md`.

- [ ] Offline acceptance on c129/c110/c087/c016/c001/c094/c025 and negative/unknown controls. Save packet/input hashes, outcomes and no-model-call declaration.
- [ ] Compare candidate coverage on all 143 using extraction only; do not report new accuracy/F1. Check exact protocol 6 history remains valid on prior recorded responses.
- [ ] Run required full suite and native grammar checks; obtain one fresh whole-change code review, fix material findings with RED→GREEN, and report remaining limits.
