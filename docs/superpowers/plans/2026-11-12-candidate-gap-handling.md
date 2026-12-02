# Candidate gap handling implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Explain each unresolved candidate's actual supplementation history and next diagnostic action without changing accepted findings or fabricating evidence.

**Architecture:** Derive candidate diagnostics from accepted checks, evidence packets and supplement events. Publish them with runtime results and supported-report projections; validate stored diagnostics by recomputation. Audit the paused c001 result using the same projection and original source.

**Tech Stack:** Python standard library, existing unittest suite.

**Spec:** User-approved conversation: classify insufficient candidates, preserve supported findings, diagnose no-new-facts rather than retry identical evidence, starting with c001's five insufficient candidates.

## Global Constraints

- Keep the paused experiment paused; no new model calls or changes to frozen experiments.
- Keep verdicts, prompts, evidence permissions, supplementation budgets and evaluation denominators unchanged.
- A provider outcome is an acquisition result, never proof of vulnerability, safety or model error.
- Retain all candidate-specific stopping reasons and the distinction between unreviewed and insufficient.
- Old result files without diagnostic metadata remain readable.
- This workspace has no usable Git metadata; preserve pre-edit copies and verification artifacts under work/candidate-gap-handling-20261112 instead of creating branches or commits.

## Review Focus

- A group containing both unavailable and no-new-facts requests must not assign the group's aggregate reason to every candidate.
- Supplement facts proposed before budget/transport failure must not be presented as accepted or model-reviewed evidence.
- A later successful assessment must clear active missing gaps while preserving history.
- An earlier outcome for a repeated gap is historical, not proof the latest evidence resolves the gap.
- Partial, prepared and legacy results must retain supported findings and clearly distinguish candidates never reviewed.

### Task 1: Candidate diagnostics and integration

**Files:** Create contract_evidence/evidence_diagnostics.py and tests/test_evidence_diagnostics.py. Modify contract_evidence/evidence_inference.py, contract_evidence/report_evaluation.py, contract_evidence/evidence_supplement.py and tests/test_evidence_supplement.py.

**Interfaces:** candidate_diagnostics(row: dict) -> list[dict], validate_diagnostics(row: dict) -> None. Each entry identifies the candidate, category, verdict (or unreviewed), current missing requests, acquisition history, stop reasons and recommended diagnostic actions. Actions are advisory and never scheduled model calls.

- [ ] Write tests for mixed candidate outcomes, round/budget stops, unavailable dependencies, retained deferred context, resolved and unreviewed candidates, historical gaps and non-mutation.
- [ ] Run the tests and observe failure for missing diagnostics behavior.
- [ ] Implement deterministic projection and integrate it into runtime publication, report projection and optional stored-history validation.
- [ ] Test runtime loop publication, old rows, tampered diagnostics, preserved findings, no extra model calls and unchanged cost.
- [ ] Run focused unittest modules and record results.

### Task 2: Reproducible c001 audit and verification

**Files:** Create scripts/audit_candidate_gaps.py, tests/test_candidate_gap_audit.py, docs/candidate-gap-handling.md; store c001 audit artifacts under work/candidate-gap-handling-20261112.

**Interfaces:** Offline CLI consumes a stored result path and writes JSON diagnostics plus readable text to a new output directory. It records input SHA256 and original usage, performs no inference and does not edit the input.

- [ ] Write/run a failing CLI test for mixed supported/insufficient output and input preservation.
- [ ] Implement the offline CLI and document statuses/actions and limitations.
- [ ] Audit c001 and c003, check all five c001 gaps against the original source and actual candidate views, and record conclusions separately from automatic action recommendations.
- [ ] Run the full test suite, inspect failures, and obtain a fresh code review.
- [ ] Record final source hashes, test results and audit limitations; deliver file links and findings.
