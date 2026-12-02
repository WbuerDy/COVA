# Decidability Reference and Cross-Project Audit Implementation Plan

> **For agentic workers:** Root implements the bounded offline tooling with executing-plans and TDD; independent agents inspect data provenance and review the final change. The user explicitly authorized this next step. No Git metadata is present: retain immutable inputs, logs and hashes instead of commits.

**Goal:** Make avoidable unresolved decisions measurable against independently reviewed source-scoped references, and establish an honest cross-project review queue within the current nine benchmark families.

**Architecture:** A new offline reference auditor validates source spans, artifact hashes, target identity and review completeness, while explicitly declining to certify semantic truth or project independence. A paired scorer keeps the full fixed case inventory and separates correct resolution, wrong determinations, genuine uncertainty and missing execution. A source-only inventory stages annotation-backed cases as unreviewed; neither annotations nor existing narrow prover coverage become reference truth automatically.

**Tech Stack:** Existing Python/unittest, strict JSON and taxonomy helpers; local source and annotation files only.

**Spec:** `../specs/2026-11-14-balanced-evidence-training-design.md`, especially §§1.2, 3.3, 4 and 6.

## Global Constraints

- No training, full143 or new model calls. Existing inference and prior experiment artifacts stay unchanged.
- Scope is the frozen nine-family legacy policy and registered native mechanisms; no data-dependent category expansion.
- `resolvable`, `genuinely_insufficient`, and `unreviewed` are independent review states, never inferred from verdict, missing certificate, timeout or tool support.
- World truth and evidence sufficiency are separate. Null truth withholds complete-scope P/R/F1; unfinished cases remain visible.
- Artifact integrity is not semantic verification. The tool cannot grant full-run/training qualification or certify held-out independence.
- Existing95/143 and previously inspected78 remain development/exposed. Project/clone/repair/derived-source relationships are not erased by new paths or names.

## Review Focus

- A stale source/review artifact or changed operation span must not inherit a reference assessment.
- Genuine unknown transformed into a lucky correct binary label is not a successful evidence resolution.
- Missing predictions, new IDs and mismatched target scope cannot shrink paired denominators.
- Same-source/project/explicit lineage components crossing splits must be reported transitively; lack of a detected edge is not proof of independence.
- Missing gold, incomplete review, empty denominators and only one represented family cannot appear as complete nine-family qualification.

### Task 1: Offline reference integrity

Files: create `contract_evidence/evidence_reference.py`, `tests/test_evidence_reference.py`.

Interfaces: `audit_reference(bundle, root) -> dict`; `scope_digest(case, sources) -> str`. Bundle schema binds source artifacts, case categories, authorized materials, environment assumptions, operation byte spans, review artifacts and lineage links. The audit emits material-only target digests, counts, project components, split conflicts and explicit unverifiable criteria; it does not import runtime/model modules.

- [x] Write failing tests for source/span/artifact integrity, reviewed vs unreviewed requirements, separate world truth, project/lineage leakage, and false qualification.
- [x] Implement strict read-only validation with existing taxonomy/digest helpers; malformed input fails rather than silently dropping records.
- [x] Verify focused tests and preserve RED/GREEN logs.

### Task 2: Paired metrics and CLI

Files: create `contract_evidence/evidence_reference_metrics.py`, `scripts/audit_evidence_reference.py`, `tests/test_evidence_reference_metrics.py` and CLI integration tests in `tests/test_evidence_reference.py`.

Interfaces: `compare_references(audit, baseline, current) -> dict`, where each prediction has a known case ID, the exact material-only target digest and a supported/refuted/insufficient/unfinished verdict. Missing rows are explicit unfinished outcomes and protocol deficits; extra/duplicate/mismatched rows fail. Metrics are target-scoped diagnostics, not full-contract detection performance. CLI audits a reference file and optionally scores two frozen prediction files, writes a fresh output and records input hashes.

- [x] Reproduce wrong hard decisions making the unknown count look better; require zero correct-resolution credit.
- [x] Test fixed resolvable/baseline-unresolved denominators, genuine-unknown retention, wrong-decision counts, original-correct retention, missing execution, zero denominators and missing gold.
- [x] Test CLI read-only behavior, existing-output rejection and source/target mismatch.
- [x] Implement and verify without model calls or changing runtime report scores.

### Task 3: Source inventory and initial review queue

Owner: reference_data_inventory. Files under `work/decidability-reference-20261115/inventory/` only.

- [x] Inventory raw source/annotation availability and all discoverable selected training/dev exposures, independent of model predictions and current proof grammar.
- [x] Record exact/project overlaps and unresolved clone/provenance checks; do not certify independence.
- [x] Stage a deterministic mechanism-balanced review queue from available annotations, retaining unsupported/missing families explicitly. All unadjudicated cases have null world truth and unreviewed reference status.
- [x] Run the new auditor on the staged queue and publish coverage/deficits, not new P/R/F1 or qualification.

### Task 4: Independent review and final verification

- [x] Fresh final review of code, count definitions, CLI and real inventory provenance; fix material findings with RED/GREEN controls.
- [x] Run appropriate full unittest suite after final code stabilizes, preserving logs and input hashes. Actual result:1832 tests,16 errors from6 missing historical fixture paths,3 skips; full suite is not green. New20 tests and4096 independent paired probes pass. Missing fixture audit records1exactly recoverable input and5unresolved files; no tests were bypassed or fixtures fabricated.
- [x] Verify prior122 runtime files and previous experiment artifacts unchanged; publish report, remaining work and explicit no-performance/no-generalization-claim boundary.
