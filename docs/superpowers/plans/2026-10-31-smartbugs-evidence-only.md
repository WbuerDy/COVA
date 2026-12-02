# SmartBugs Evidence-only Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement task-by-task. Steps use checkbox syntax.

**Goal:** Correct evidence packaging and joint decisions, then start a fresh evidence-only SmartBugs143 run on the existing14B96K service.

**Architecture:** Local source analysis produces an allowlisted semantic evidence packet and a separate private audit. A single joint candidate adjudication/classification request replaces routine verify+classify; durable isolated runner freezes and evaluates143 outputs against the completed same-model direct baseline.

**Tech Stack:** Existing Python modules, unittest, deployed local tokenizer/vLLM; no new dependencies or Git repository.

**Spec:** `docs/superpowers/specs/2026-10-31-smartbugs-evidence-only-design.md`

## Global Constraints

- Strict no source/snippets/raw expressions/benchmark hints in model-bound content.
- Only SmartBugs143 new formal samples; reuse existing completed direct baseline as labeled comparator.
- Model14B,98304 context,4096 output,temp0,seed42; pending usage must be saved before transport.
- Never retry unknown usage or alter frozen old code/predictions.
- Current user execution request supersedes additional plan-approval prompts; proceed with explicit documented assumptions.

## Review Focus

- Source/AST/report canaries must not survive any packet or correction message path.
- Unknown, ambiguous and missing guards cannot imply safety; candidate coverage exclusions must be disclosed.
- Unrelated SafeMath and sibling/late guards cannot prove protection.
- Joint checks and prediction must be consistent without pre-locking labels; long candidate lists remain accounted if truncated.
- Durable worker must count all143, distinguish zero-call insufficiency from failed transport, and leave foreign GPU processes untouched.

### Task 1: Strict semantic packet

**Files:** create `contract_evidence/evidence_packet.py`, `tests/test_evidence_packet.py`.
**Interface:** `prepare_evidence(record,labels)` returns packet/audit; `validate_packet(packet)` validates model boundary. Packet candidates expose id/category/evidence_ids and shared evidence rows expose id.

- [x] Write meaningful canary, scope/order, library, provenance and unknown-coverage regressions; observe RED.
- [x] Implement local projection of selected aligned candidates and relevant context with typed AST semantics; no raw source serialization.
- [x] Run targeted tests and all143 CPU packet/preflight checks; retain local audit/source identity.

### Task 2: Joint inference and accounting

**Files:** create `contract_evidence/evidence_inference.py`, `tests/test_evidence_inference.py`.
**Interface:** `analyze_evidence(record,tokenizer,model,api_base,total_budget=1048576,context_window=98304,max_output_tokens=4096,timeout=1200,transport=None,labels=None,dry_run=False,on_progress=None)` returns standard result/ledger plus local packet audit. Expose schema/parser helpers for installed-backend tests.

- [x] Write RED tests for joint consistency, wrong-reference repair, unlocked correction, unknown usage no-retry, no-source wire, zero-candidate insufficiency and context/output bounds.
- [x] Implement one joint call, at most one accountable correction, fresh local packet validation before every transport, exact tokenizer/server usage checks.
- [x] Compile schema with deployed XGrammar on CPU; run targeted and whole-suite tests.

### Task 3: Frozen SmartBugs runner

**Files:** create `scripts/run_smartbugs_evidence.py`, `tests/test_smartbugs_evidence_runner.py`; independent experiment directory under experiment_results.

- [x] Write RED tests for fixed143 denominator, baseline/input identity, failed/zero-call accounting and no automatic uncertain retry.
- [x] Implement preflight, freeze verification, synthetic controls, durable per-row pending publication, supervisor heartbeat and final comparison report. Do not import old frozen full predictions into new run rows.
- [x] Snapshot final code/inputs/service identity; verify all143 prepared/bounded and source-free; run frozen checks.

### Task 4: Review and launch

- [x] Fresh independent review for source boundary, evidence fidelity, joint protocol and accounting; resolve Critical/Important issues with regressions.
- [x] Launch background SmartBugs-only queue on existing14B; verify actual control/formal responses and active progress.
- [x] Record counts, artifact paths and remaining limitations honestly; preserve paused source-plus-evidence artifacts.

## Execution ledger

- 2026-10-31: Old full run paused752/777, zk0201 calls0/pending0; model retained. Source-only clarification controls new work. New requests will not contain source.
- Initial diagnosis: original target candidates562,max34; grounded505,max17. Unknown-category reports3438 remain audit+coverage, avoiding universal taxonomy cross-product and full-program metadata expansion.
- Source/evidence audit on750 first requests confirms old SmartBugs full_evidence879229tokens vs source_body72813tokens; old packet itself is excessively verbose. This is not evidence that a minimal semantic packet must be larger than source.
- Independent packet implementation and protocol investigation are delegated under dispatching-parallel-agents; parent coordinates joint inference/integration. No concurrent GPU/model calls authorized to subagents.

- Joint inference implemented:15 tests pass, including broad joint correction changing refuted to supported, exact pending-accounting publication, known zero upstream requirement, report-only support rejection, and no arbitrary response text in correction. Installed XGrammar compilation passed before final incremental parser regressions.
- Runner implemented:19 tests pass; fixed143 scope, pinned direct/old-full comparators, strict boundary check before transport, all six controls semantically gated, durable progress and report.txt. Full suite independently reported360 green during concurrent development; root final run still required after stable packet.
- Packet review fixes: matched real block identities across operations/guards, exact denomination normalization, deterministic nested-call relation tie-breaking. Remaining reviews address old-solc numeric/variable/result bindings, compact compiler/type facts and final all143 hash-seed reproducibility.
- Diagnostic exact-token preflight before final fidelity patches:143 prepared, median2993 input tokens, maximum88110,cumulative712640 first-input tokens.15 records have no target-category candidates and must remain explicit zero-call insufficiencies in all143 denominator; no fabricated safety. Final frozen preflight pending.

- Final packet SHA e74ef5457fdeec71c6443d49cc9b5c53adbb1edd1c98b44cfd603de6235fc168: legacy compiler numeric/state/call-result identities fixed; lossless identifier-type table dedup preserves facts. All143 packet hashes identical across PYTHONHASHSEED1/2. Independent final review clear.
- 2026-10-31 07:59 UTC: workspace and frozen snapshot suites both367/367 pass. Fresh frozen output: experiment_results/smartbugs-evidence-only-14b-96k-20261031-075820. All143 exact preflight pass: median3153/max93587 input tokens, max+4096=97683<98304.128 planned initial calls;15 zero-candidate insufficiencies; sum planned initial input746749tokens. This is still larger than source-only input; token savings must be measured, not assumed.
- Supervisor launched PID157553 on existing API66016/engine66214. Six synthetic semantic controls gate all formal143 inference; no other datasets queued. Actual control/formal validation pending.

- First GPU control attempt075820:2/6 matched;7calls12,357tokens; no formal calls. Generic reasoning instruction corrected after packet facts were independently confirmed present. Second GPU attempt080340:4/6 matched;7calls14,029tokens; checked_negative and locked_negative still semantic false positives. All records preserved; no benchmark truth used.
- Latest user steering: “启动大模型先跑”. Proceed with formal measurement while recording model semantic control errors as known limitations. New explicit frozen control_semantic_policy=record_and_continue supersedes the prior all-semantic-match launch gate; strict source boundary, response protocol and unknown-accounting stop rules remain. Regression verifies that semantic mismatch may continue but malformed output/unknown usage cannot. This is a development experiment, not a claim of semantic correctness.

- Final freeze/launch:experiment_results/smartbugs-evidence-only-14b-96k-20261031-081000.370 frozen tests pass; independent final runner review SHAe76eb533b8cdd64d9cc321a58013c52b6f18dab15f12cc692b970037959a5c23 clear.143 preflight; max93852+4096=97948<98304. Supervisor162071; formal started08:11:23UTC. Firstc001 terminalok,1call,input3735/output98; packet equals frozen preflight and all wire/source/response/accounting checks verified. Controls4/6 semantic matches; two false positives explicitly retained under user-directed proceed policy.15 no-target-candidate cases remain143denominator. Final report generated by durable queue at completion.
