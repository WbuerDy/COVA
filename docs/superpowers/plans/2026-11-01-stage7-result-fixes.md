# Stage 7 result-driven fixes

> **For agentic workers:** Use executing-plans inline, task by task. The user has authorized implementation and comparison without another confirmation.

**Goal:** Remove observed protocol losses, supply bounded local evidence for high-frequency gaps, and validate actual semantic behavior before reporting improvement.

**Architecture:** Introduce protocol v5 while retaining v4 decoding for frozen histories. Complete factual inventories are fixed by the input; model judgments remain model judgments. Selection returns a supported candidate ID only. Supplements append source-derived facts to the requesting candidate and never assert unresolved relationships as proven.

**Tech Stack:** Existing Python/unittest, JSON Schema/xgrammar, local Qwen2.5-14B at 96K.

**Spec:** `docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md`; diagnostic evidence in `work/stage7-decision-20261031/result-analysis/diagnostics.json`.

## Constraints and review focus

- Candidate verification only; no new detector, no source/truth/model narrative in evidence, no change to evaluation denominator.
- Do not deduplicate a required complete inventory to conceal missing IDs. Redundant optional references may be normalized only after scope/type/count validation, without adding IDs or changing verdicts.
- Preserve old histories and snapshots; all new requests are versioned and logged, including invalid/repair/supplement calls.
- Same-label supported candidates may be collapsed for contract classification with a deterministic existing witness; different labels require model selection among supported candidates.
- No fictitious supplements: unavailable local targets stay unavailable, repeated facts produce no_new_facts, unrelated candidates and original facts stay unchanged.
- Semantic claims must be checked on vulnerable and safe examples; protocol acceptance is not semantic acceptance.
- No Git repository is present. Use a before snapshot, diff, and persistent ledger instead of worktree/commits; preserve these audit artifacts.

## Task 1: Output protocol and selection

Files: `contract_evidence/evidence_steps.py`, legacy v4 module, `evidence_inference.py`, `evidence_supplement.py`, runner/control validators, corresponding tests.

- [x] Add failing tests: a grammar must reject repeated/incomplete required inventories; optional duplicate citations retain the same distinct evidence and verdict; a same-label result needs no selection call; mixed-label selection cannot choose an unsupported ID or cross-copy citations; old v4 histories remain valid.
- [x] Implement v5 fixed complete inventories, bounded normalization, candidate-ID selection and deterministic same-label witness. Update causal history and model-boundary reconstruction together.
- [x] Verify targeted tests, native grammar acceptance/rejection, and the existing suite.

## Task 2: Local supplement providers

Files: `contract_evidence/evidence_supplement.py`, `tests/test_evidence_supplement.py`.

- [x] Add failing fixtures for state-neighbor/control-flow/call/modifier expansions; assert new facts are local, append-only, candidate-scoped and idempotent; unresolved external targets do not invent bodies.
- [x] Reuse original ID maps and structured projection to expand only functions bound to the requested fact; retain the existing library provider. No new symbolic solver or stronger alias claim is implied.
- [x] Replay old gap requests offline and report added/no-new/unavailable separately. Validate end-to-end causal history.

## Task 3: Semantic regression and focused repair

Files: bounded semantic regression script/tests and, only after reproducing a specific failure, its inference/projection module.

- [x] Freeze real errors c091/c094/c018 and safe counterparts, with source kept local and expected outcomes outside model messages.
- [x] Run fixed 14B/96K controls, preserving every response/cost. Diagnose remaining wrong effects before altering behavior; never turn a missing proof into an automatic positive/negative label.
- [x] Add minimal consistency checks or evidence representation fixes only with a reproducing test; rerun affected positive/negative controls and suite.

## Task 4: Review and comparison

- [x] Fresh code review focused on v4 replay, candidate permissions, append-only supplements, selection provenance, and semantic overclaims; fix important findings with regression tests.
- [x] Freeze revised code and start a fresh SmartBugs143 direct/full development comparison using the same model, context and labels; include failed/no-candidate cases and all actual inference cost.
- [x] Report implemented changes, measured tests/control results, remaining semantic failures, and actual experiment state. Do not label this an independent held-out evaluation.
