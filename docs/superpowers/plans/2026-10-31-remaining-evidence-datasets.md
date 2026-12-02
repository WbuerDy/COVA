# Remaining Evidence Datasets Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans or subagent-driven-development task by task. Independent bounded work is dispatched under dispatching-parallel-agents.

**Goal:** Queue634 fresh evidence-only samples after currentSmartBugs143 without interrupting it.

**Architecture:** Generalize the frozen single-dataset runner; reuse unchanged joint inference with exact category allowlists. A durable serial queue waits for the active predecessor then runs three independent frozen configurations.

**Tech Stack:** Existing Python/unittest, local exact tokenizer, existing14B vLLM service. No dependencies or Git repository.

**Spec:** docs/superpowers/specs/2026-10-31-remaining-evidence-datasets-design.md

## Global Constraints

- Registered scopes: SmartBugs143; SolidiFI350; DAppSCAN59 with truth sets; ZKP225.
- Model14B/context98304/output4096/temp0/seed42; strict no-source requests; one active worker.
- No edits to active frozen snapshot. Fresh outputs; frozen completed direct comparators. No automatic uncertain retries.
- All fixed-denominator rows retained, including deterministic zero-call capacity/no-candidate outcomes.
- Semantic control mismatches are disclosed; model-response/source/accounting failures remain blocking.

## Review Focus

- Dataset-specific identities/counts and DAppSCAN truth sets cannot be flattened or leak to prompts.
- SolidiFI category allowlist must not admit arbitrary metadata or collapse distinct target labels.
- Oversized/candidate-empty rows cannot silently disappear or fake successful inference; unexpected extraction exceptions block preparation.
- Queue must not overlap a still-running predecessor or restart a failed child; stale PID and incomplete completion markers must fail closed.
- Frozen artifacts, comparator rows, active SmartBugs outputs and model service must remain unchanged by preparation.

### Task1: Dataset-aware runner (independent implementer)

Files: scripts/run_smartbugs_evidence.py; tests/test_smartbugs_evidence_runner.py.
Interface: freeze(..., dataset='SmartBugs-curated', include_old_full=True, record_control_mismatches=False); CLI --dataset NAME and --without-old-full-comparator. One selected registered dataset/config. Existing runtime --config remains.

- [x] RED tests for exact scope/count, DAppSCAN set-hit, optional old comparator, accountable deterministic preflight skips.
- [x] Replace fixed global dataset/count dependencies with validated selected metadata; adapt preflight/proofs/reporting and zero-call reason validation.
- [x] GREEN targeted and whole-suite checks; preserve current SmartBugs behavior.

### Task2: Taxonomy support and CPU audit (independent implementer)

Files: contract_evidence/evidence_packet.py; tests/test_evidence_packet.py. Audit output under/tmp only.

- [x] RED exact seven SolidiFI labels vs arbitrary strings; preserve existing SWC packet behavior and distinct labels.
- [x] Minimal allowlist extension; no inference semantics change, truth access or source text.
- [x] Audit all634 records with exact tokenizer, report eligible/ineligible counts and hard errors; no model calls.

### Task3: Durable serial queue (independent implementer; parent coordinates)

Files: scripts/run_evidence_queue.py; tests/test_evidence_queue.py.
Interface: --freeze --output DIR --after SMARTBUGS_DIR --runs RUN1 RUN2 RUN3; then frozen --config queue.json. Record pinned configs/freezes, method/service compatibility, exclusive start and progress. Queue launches each frozen existing supervisor and awaits successful terminal completion.

- [x] RED tests for running/completed/failed predecessor, malformed completion, input/code tampering, serial child failure and duplicate launch.
- [x] Implement bounded polling, immutable queue manifest and reports; retain shared service on all exits.
- [x] GREEN tests; independent final review; resolve material findings.

### Task4: Freeze and enqueue

- [x] Prepare all634 using final snapshot and exact tokenizer; verify same inference method and source boundary.
- [x] Run frozen whole-suite checks; freeze/launch durable queue after activeSmartBugs; verify actual waiting/running state and count/scope.
- [x] Record receipts, progress links and limitations; automatically produce per-dataset final comparisons.

## Execution Ledger

- Scope expanded by user's explicit “其他数据集也跑”. Existing active run081000 remains unchanged; at inspection22/143, processingc023. Old source-bearing queue remains paused. Direct baseline has completed777/777, including all634 other samples.
- No new approval checkpoint: user execution instruction is clear and persists. Use snapshots/hashes instead of unavailable Git commits/worktrees.

- Audit found a deterministic taxonomy integration gap: SolidiFI native target labels never occur in raw static reports, which use SWC codes. Extend packet category adapter via a fixed semantic codebook; SWC104 yields distinct unchecked-send/unhandled-exception hypotheses and original provenance remains local. No truth-based mapping or model prompt changes. Existing SWC packet outputs must remain unchanged. Without this integration fix, all350 would incorrectly receive zero calls.
- Queue implementation delegated independently under dispatching-parallel-agents; source ownership remains disjoint. Parent coordinates integration, artifacts and final review.

- Tasks1–3 complete: packet32+runner28 targeted tests and queue26 independent checks; deployed whole suite410/410 passed, and frozen DAppSCAN snapshot410/410 passed. Independent review cleared all areas after capacity-code and completion-publication race fixes.
- Final CPU audit634/634,0 hard errors,0 model calls. SolidiFI170 eligible/180 knownzero(127 no-candidate,53outputcapacity); DAppSCAN30/29no-candidate; ZKP84/141no-candidate. Total284eligible/350zero, allkeptdenominator. Every retained operation uses lexical fallback because these634 inputs lack compilerAST. Three realdataset representative hashes and mappedSWC104 packet match seeds0/1/42.
- Fresh frozen runs under experiment_results/remaining-evidence-only-14b-96k-20261031-083345/datasets; SolidiFI and DApp sealed, ZKP exactfreeze finishing. Parent launch script waits seals, then freezes/tests/launches serialqueue. No newGPUcalls yet; activeSmartBugs untouched.

- Task4 complete: allthree datasets sealed. Frozen dataset410/410 and frozen queue26/26 tests pass. All634 independent audit packet/message token counts and reasons match frozen preflight. QueuePID171740 launched08:47:08UTC, observed waiting_for_predecessor with freshheartbeat and correct634scope. enqueue-verified.json records identity/currentSmartBugs status. No extra model service, active snapshot unchanged; final per-dataset comparisons/queue summary are produced automatically.
# 历史计划归档说明

2026-11-03：本文件描述的旧队列入口已退出当前三方实验代码。相关脚本及专属测试从活动源码树删除，复现使用 `work/three-way-20261103/before-code/` 或原实验自身的 `code_snapshot/`；以下历史任务记录保留原样。当前计划见 [三方完整报告实验](2026-11-03-three-way-comparison.md)。

