# 143份实际推理与ELSA静态工具对齐

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement task-by-task. Static recollection is independent and delegated under dispatching-parallel-agents.

**Goal:** All 143 supplied contracts enter real 7B inference with Mythril, Slither and SmartCheck execution records; missing alerts or unreliable legacy locations no longer skip an entire contract.

**Architecture:** Preserve the existing grounded-candidate route. An explicit `--full-source-fallback` switches empty or ungrounded candidate sets to nine taxonomy-wide source-review questions, with complete verbatim file snapshots and honest unresolved facts. These questions are labeled system-generated review scopes, never static findings. Static tools are recollected independently with raw logs and terminal outcomes for every tool/sample.

**Tech Stack:** Existing Python modules/stdlib, local Qwen2.5-7B tokenizer/vLLM, installed Slither/Mythril/SmartCheck.

**Spec:** User instructions: “我需要跑143个全量实验”; “和ELSA使用的静态工具保持一致”; research_assets/Appendix.pdf main experimental tables.

## Global Constraints

- No benchmark truth enters inference prompts or source-review selection.
- No invented tool coverage, tool success, reports, or warning coordinates.
- Keep strict category/candidate/evidence checks; insufficient evidence is not no_target.
- Preserve supplied source verbatim, including modifiers, guards, library bodies and dependencies.
- Keep 96K request window, 1M total tokens/sample, actual token accounting and unknown-usage stop.
- All143 enter the evaluation denominator; goal here additionally requires all143 have model calls.
- Shared model files and unrelated GPU job remain untouched; no usable git exists, use frozen snapshots/backups.

## Review Focus

- Empty tools/alerts still produce real inference rather than an automatic safe label.
- One rejected or unlocated warning does not suppress analysis of the supplied program.
- Complete source/dependencies and unresolved import/modifier facts remain available.
- New review questions cannot masquerade as actual analyzer findings.
- Static three-tool collector handles compiler errors/timeouts without dropping samples or fake success.

### Task 1: Full-source review route

Files: new contract_evidence/source_review.py and tests/test_source_review.py; workflow.py, context.py, joint_cli.py and focused workflow/CLI tests.

- [x] Write and observe failing tests: empty unknown-scope record calls model across all configured labels; ungrounded warning calls model without modifying original evidence; raw complete files/unknown facts retained; insufficient cannot classify safe.
- [x] Implement `build_source_review(aligned, labels) -> (candidates, context)` using actual whole-file source IDs and system-generated category questions. Retain original warnings separately and retain source-derived unknowns.
- [x] Wire explicit `full_source_fallback=False` keyword/CLI flag, provenance fields, source-review instructions, final material and exact token accounting. Existing default behavior remains tested.
- [x] Run focused tests and the full suite.

### Task 2: Actual ELSA three-tool collection (parallel owner static143)

Files: scripts/collect_elsa143.py, tests/test_collect_elsa143.py; analyzers.py only for reproduced native parser defects.

- [x] Test compiler/provenance/parser behavior before fixes.
- [x] Smoke real installed tools, preserve argv/version/raw output/error/status.
- [x] Start CPU collection across all143, producing atomic per-sample outputs and a complete records/manifest when all3 runs per sample terminate.

### Task 3: Verification and new full batch

- [x] Fresh review of final routing/collection changes and fix important findings with regressions.
- [x] Real-tokenizer preflight on original143:143 prepared; first35 fresh three-tool records also35 prepared. Completed new143 gate is required automatically before model startup.
- [x] Freeze final code/settings. Start a background pipeline waiting for full collection, then freeze audited inputs, require143 prepared, run all143, record real calls/sample, evaluate full denominator and release owned model afterward.
- [ ] Verify health, actual request start and durable progress; document exact state without claiming completed metrics.

## Execution ledger

- Ruling: implement within existing workspace; git/worktree unavailable, prior frozen experiment code provides a recovery snapshot.
- Root-cause audit:28 contracts have no historic alerts/unknown coverage;16 include ungrounded warnings. All44 have nonempty source.
- ELSA main suite confirmed locally from Appendix.pdf: Mythril, Slither, SmartCheck; current imported data omits SmartCheck.
- Existing wide run is being stopped before rebuilding the input/protocol; its raw ledgers stay preserved.
- Ruling: unmapped native rules cannot be silently assigned benchmark labels. Their raw exports remain audited; only explicitly mapped target findings are active candidates. Mixed style rules do not replace reliable target candidates; no usable targets or ungrounded target positions trigger whole-program review.
- Ruling: output allowance4096 allows nine source questions plus joint review under capacity checks; timeout7200 supports the existing CPU-offloaded long-context service. No core token accounting changed.
- Final fixed: anchorless declarations lost known missing definitions — regression RED→GREEN; collect all program-source unknowns independently of risk anchors.
- Final fixed: empty native exports falsely declared successful scope — native envelope/zero-export tests RED→GREEN; real SmartCheck and Slither zero-finding formats remain accepted. Frozen in-flight collector is repaired through read-only output audit, without rerunning tools.
- Final fixed: request reservation is not proof of actual inference — HTTP-rejection/known-response/model-and-usage/truncation regressions RED→GREEN. Completion requires179-tested response coverage validation for all143, not calls>0.
- Final fixed: refresh frozen code and correct actual three-tool provenance before relaunching queue; hashes and live/frozen files match.
- Full suite: `python3 -B -m unittest discover -s tests -q` →179 passed.
- Fresh static preflight:50/50 prepared,42 static-candidate route and8 full-source route. Final143 gate remains required after collection.
- Background: static collector PID3507146; final queued full pipeline PID3650625; see respective progress/STATUS artifacts. Prior queue was stopped before edits, with zero model calls.
