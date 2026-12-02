# Verified Terminal Correction Implementation Plan

> **For agentic workers:** Use subagent-driven-development for implementation and independent review. Do not delete the workspace; Git metadata is unavailable.

**Goal:** Supply a genuine corrective training signal for an observed verified all-bad zero-variance terminal group without altering GRPO or falsely claiming supervision is RL.

**Architecture:** A pure selector validates a matched prepared teacher terminal. An opt-in trainer path performs one existing action-only SFT update after a GRPO skip and keeps independent accounting. Frozen paired runs isolate that option.

**Tech Stack:** Python, unittest, PyTorch/PEFT, existing local Qwen2.5-Coder-3B-Instruct and data11.

**Spec:** `docs/superpowers/specs/2026-11-16-verified-terminal-correction-design.md`

## Global Constraints

- Preserve every R9/data11 file and all older runs. No environment, prompt, reward, source inventory, teacher-query policy or test-prediction changes.
- Default mode is unchanged. Pending groups perform neither GRPO nor corrective updates.
- Only TRAIN, fully verified/schema-valid/all-negative/all-incorrect zero-variance groups can match one existing terminal teacher.
- State and prompt IDs must match exactly; no artificial source observations, labels, query-prefix supervision or invented advantages.
- Correction uses genuine existing SFT at the current RL learning rate, one step per group maximum, and is never counted as RL.
- Reference remains frozen. Counts, queue records, actor lineage and exposures distinguish GRPO, correction and control.
- No query/token/budget reward. Same frozen parent/data/views/seeds/primary72 for both experimental arms.
- No Git commits or destructive cleanup; use immutable baseline snapshots and review diffs.

## Review Focus

- A single pending sample disables both updates, including when a teacher is otherwise available.
- An all-correct or mixed-success group must never receive extra supervision.
- Equal prompts with unequal full states, or equal states with unequal token IDs, do not authorize correction.
- Four duplicate failures cause one update, and only terminal action tokens receive its loss.
- Supervised updates change actor weights and physical/lineage counts but neither RL counters nor frozen reference tensors.

### Task 1: Selector and opt-in trainer integration

**Files:** Modify `contract_evidence/evidence_completion_training.py` and `scripts/train_evidence_completion.py`; create `tests/test_verified_terminal_correction.py`.

**Interface:** `select_verified_terminal_correction(item, trajectories, *, info)` returns `None` or `{decision, teacher_decision_index, matched_trajectory_indices, base_episode_id, view_id, view_seed}`. `apply_verified_terminal_correction(model, item, trajectories, optimizer, args, *, info)` returns `{optimizer_updated, selection, metrics}` and defaults to no update unless `getattr(args, 'verified_terminal_correction', False)` is true. Metrics come from the existing `supervised_update` with a one-element decision list.

**Accounting:** `teacher_correction_optimizer_steps`, `teacher_correction_decisions` and `teacher_correction_action_tokens` are independent counters. `optimizer_steps` includes correction; `policy_lineage_optimizer_steps` includes current-run warmup + GRPO + correction, not control or inherited updates. Original `trajectories.optimizer_updated` remains GRPO-only; add a clearly named group correction flag. `rl-progress.weighted_group_loss` stays `None` for a GRPO-skipped corrected group. Write actual correction targets/states/metrics to `teacher-corrections.jsonl`, never to policy rollout logs. Include correction exposure separately. The run algorithm explicitly identifies the hybrid option.

- [x] Write meaningful failing tests for eligibility, exact match, one-step deduplication, real CPU actor gradient, frozen reference, terminal-only loss and independent counters.
- [x] Observe semantic RED against current code, implement the smallest selector and dispatcher, then GREEN.
- [x] Add `--verified-terminal-correction` default false, explicit hybrid algorithm metadata, separate correction counters/exposures/receipts and actor lineage.
- [x] Record initial RL RNG hashes without consuming randomness. Preserve all legacy behavior when disabled.
- [x] Read actual R9 group29 through the new selector and verify it selects the existing 48-token teacher terminal without editing the run.
- [x] Independent task review; fix actual scope findings and rerun covering tests.

### Task 2: Replay diagnostic and paired-run verification

**Files:** Create `scripts/probe_verified_terminal_correction.py`, `scripts/compare_evidence_correction_runs.py`, and `tests/test_evidence_correction_experiments.py`. The independent full-run auditor is a newly frozen adaptation under the experiment workspace, never an edit of R9's audit. No GPU/model loading in unit tests.

**Consumes:** Task1 selector and update path, immutable R9 artifacts, common adapter-sft and unchanged data11.

- [x] Implement a single-step supervised replay diagnostic for R9 group29, validating source state and teacher before GPU loading; record before/after target NLL/action and exact reference preservation. Never label this replay as an on-policy rollout.
- [x] Implement paired-run verification of common parent/data/reference/RNG/views and exact sampled prefix through the first correction; report a mismatched prefix instead of claiming causality.
- [x] Implement independent checks for correction counters, physical optimizer counts, current-run lineage, pending skips, four checkpoint receipts and source hash integrity; actual completed-run invocation remains Task3.
- [x] Full unittest regression and independent final code review. Preserve failures if a check fails; do not loosen checks to obtain a pass.

### Task 3: Frozen execution and direct results

- [x] Freeze code, configuration, parent and data receipts before GPU; CPU preflight and independent readiness audit.
- [x] Run the supervised replay once at LR2e-5; report a neutral or negative result honestly.
- [x] Run pure and correction arms sequentially, with identical predeclared 72-group conditions; no manual interim model evaluation or mid-run edits.
- [x] Audit both completed runs and compare all six dev tasks with pending bounds; direct chat reporting follows final review. Strict pairing failed and correction was untriggered; do not claim efficacy.
- [x] Update README/training docs and ledger with what changed, test evidence, actual outcome and limitations. Do not start another experiment automatically.

## Execution ledger

2026-11-16: user authorizes continued code adjustment and experiments. Root freshly reproduced R9 group29 rewards [-.75]*4, all advantages zero, missing E537 already visible and no failed requests. All four current core files byte-match the audited R9 snapshot. Git rev-parse confirms no repository metadata; no AGENTS.md found on the workspace ancestor chain.

Decision: isolate exact terminal teacher correction first because its missing-gradient mechanism and teacher match are proven; do not simultaneously change prompts or reward classification. Availability-ledger salience and the separate pending/mechanical-error priority hole are retained findings, not claimed fixes. Risk: independent bookkeeping/critic limitations can still affect outputs; pending remains safely excluded from optimization.

Task1 completed: final full regression 1998 tests, three existing fixture skips, exit0; independent specification and quality review PASS. Actual R9 group29 selects exactly one existing 48-token terminal. See work/verified-terminal-correction-20261116/task-1-report.md for hashes and RED/gradient evidence. No production-model improvement is inferred from CPU tests.

Task2 completed: final revision full regression2011 tests/369.897s, three existing skips, exit0. Focused22 pass; malformed nested receipt RED reproduced/fixed, independent review confirms P2 resolved/specification PASS/quality PASS. Independent auditor review PASS with11 focused tests.313 frozen files and both actual144-view CPU preflights passed, both static audits exit2/preflight_verified (not training success). GPU readiness bound in work/public-evidence-rl-20261116/terminal-correction-pair/gpu-readiness.json. One declared GPU replay started; paired runs remain pending.

Task3 execution completed: single supervised replay exit0, same-target CE0.0075515336→0.0035732579, real actor update/reference exact, greedy already correct before/after. Both arms72×4 completedexit0 and independent completionaudits exit0; each13RLupdates/0teacher-correction/physical85/currentlineage13/inheritedSFT252. R10devS2P4F0 (bounds2/6–6/6),R11S2P3F1 (2/6–5/6),controlbothS5P1F0. CombinedRLlossmeans−0.0260053077/−0.0283296712,last−0.0676471743/−0.0775206799. Wholemeanrewardnull. Strictcomparator exit1/paired_validfalse at SFTconfig filebyte order; secondary full288sampleprefix diagnostic independently detectsfirstLPdifferenceg3/t0 andfirstactiondifferenceg11/t3,prior to anyCE. ActualCEpath untriggered,realg18teacherstate/prompt mismatch excluded; g29candidate3success/1fail usesnormalGRPO. Thus no new correction efficacy or overallRLbenefit established; no extra GPU runs. README/docs updated,final independent result review requested.

Final independent result/docs review PASS after correcting derived KL to groupmean (Σweight×KL/4); no source/trajectory or comparison tolerance edits. Fresh final hashes/data/parent/audit inventories and13newdoclinks verified,full2011-testlog unchanged,GPUidle. All planned work complete; outcomes remain negative/untriggered/invalidpaired rather than efficacy success.
