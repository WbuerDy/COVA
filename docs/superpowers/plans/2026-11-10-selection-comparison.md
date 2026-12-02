# Grounded Principal Comparison Implementation Plan

> **For agentic workers:** Use subagent-driven-development for the bounded protocol task and independent review. User already authorized fixes and experiments without another approval. Keep checkbox state and evidence in work/elsa-rare-20261110/v7-selection/.

**Goal:** Make principal selection compare eligible claims explicitly, while preserving ELSA full-report semantics.

**Architecture:** A small comparison helper owns the versioned schema, rendering guidance, scope and consistency validation. Existing selection, inference and audit paths integrate it without changing candidate assessments.

**Tech Stack:** Python 3.12, unittest, existing xgrammar and vLLM service; `.venv-vllm/bin/python -B`.

**Spec:** `docs/superpowers/specs/2026-11-10-selection-comparison-design.md`.

## Global Constraints

- Original143, fixed taxonomy, same 27B service/temperature1/thinking2048/output8192.
- No truth/history/sample IDs/category priority in inference; no modified accepted checks or ELSA reports.
- Explicit new selection policy; legacy rows keep legacy parsing, new rows cannot downgrade.
- Preserve every source snapshot/result/cost; no Git is available.
- Five controls and seven predeclared probes precede one full143 run; all three protected sets remain required.

## Review Focus

1. `established` must describe a local mechanism premise rather than an invented public exploit proof.
2. Citation permission must include visible uncited local counterevidence but exclude unseen/deferred or other-candidate facts.
3. History/boundary verification must reject a new-policy response downgraded to ID-only.
4. A large supported-candidate set must not overrun output/context/token accounting or silently omit comparisons.
5. The full ELSA report and same-category path must not depend on comparison rankings.

### Task 1: Versioned comparison protocol

**Files:** Create `contract_evidence/evidence_selection_comparison.py`, `tests/test_selection_comparison.py`; modify `contract_evidence/evidence_selection.py`, `contract_evidence/evidence_inference.py`, `contract_evidence/evidence_supplement.py`, `scripts/run_smartbugs_evidence.py` and directly affected test fixtures only.

**Interfaces:** Keep legacy selection defaults; add shared comparison builder/parser used by new grounded runtime and exact model-boundary/history replay. Store `selection_policy='premise_comparison_v1'` on new grounded rows that select a principal. Schema name is `supported_candidate_comparison`. The existing prediction remains copied through `prediction_for`.

- [x] Write behavioral tests for the five review cases, including choosing either class under the same generic statuses, all-unverified selection, malformed/duplicate/missing comparisons and immutable inputs. Run and retain the expected failures before production edits.
- [x] Implement `premise_status`, `observation`, `evidence` comparisons keyed by all eligible IDs, followed by `candidate_id`, with shared source-bound evidence scope. Use schema-derived field guidance in the actual model messages. Legacy ID-only remains available only under the legacy policy.
- [x] Integrate runtime request/capacity, recorded policy, model-boundary reconstruction and accepted-response history replay. Preserve all earlier assessment requests and output schemas byte-for-byte against frozen v6 for representative rows.
- [x] Run focused tests and actual grammar compilation, retain literal accepted/rejected examples, then report stable source hashes and the test evidence. Coordinator performs final suite and independent review once source is stable.

### Task 2: Qualified launch

**Files:** New versioned drivers/source snapshots/probe artifacts under `work/elsa-rare-20261110/`; new formal output `experiment_results/ours-elsa-rare143-27b-20261110-v7`.

- [x] Independently review Task1; resolve important findings; freeze reviewed source and run full unittest suite with before/after hashes.
- [x] Check all143 assessment-preparation invariance and new selection capacity/grammar on baseline and v6 eligible sets. Pin unchanged inputs/model settings and preserve all rejected costs.
- [ ] Run fresh five controls and seven original real probes. Reject any loss in exact-report, detected-family or principal-correct protected sets; require new detection. Do not retry unchanged candidates to obtain favorable outputs.
- [ ] Start one durable143 experiment and final offline auditor only after qualification. Verify live process/request evidence and leave full143 acceptance pending.

Final implementation:1421full tests passed301.514seconds;210source hashes unchanged. Final review pins213source/driver entries with no unresolved Important/Critical findings. Actual105multi-category eligible sets from150saved rows all compile and fit capacity (max72996input,7911output including thinking). A template-only empty-scope defect was discovered during CPU preparation, fixed with18focused/3real-material checks, and the first preparation was archived without any model calls. Actual selection audit dependencies are unchanged by that fix.

Fresh control worker1753624 and advancement controller1753625 launched2026-11-10T13:03:23UTC. First actual control request confirmed. Formal143 input preparation is ongoing; full inference has not started. Current progress remains `work/elsa-rare-20261110/advancement-v7-progress.json`.

Final143freeze completed2026-11-10T13:06:14UTC. Original input bytes and every assessment packet/message/request-plan hash remain identical to v6;0preparation differences. Largest group86128input+8192output=94320within98304context. New principal comparison requests are separately covered by the105eligible-set capacity/grammar audit. Formal model calls remain0until live qualification passes.

Prospective control revision after original v7panel4/5: preserve failed blockhash_observation and6calls/36923tokens. Independent oracle review identifies ambiguity against standalone-generator benchmark semantics, not a basis to relabel the old result. New control blockhash_discarded is prospectively declared with an unused native hash read and unconditional literal return. Revalidate four unchanged actual v7receipts and run only the new negative; keep all consumed costs including the old failure. Work-only continuation requirements: work/elsa-rare-20261110/control-revision-v7/continuation-brief.md. Production, model settings, real7cohort and all three protected-set gates remain unchanged.
