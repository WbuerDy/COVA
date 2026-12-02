# ELSA Original Comparison Implementation Plan

> **For agentic workers:** use executing-plans inline. User already authorized execution and opted out of confirmation.

**Goal:** Queue an original-source ELSA seven-tool OneShot comparison after ours v8 finishes.
**Architecture:** A separate original-source adapter executes audited author functions with an accounted transport. A frozen standalone runner waits for ours, prepares native input, runs once and scores both methods.
**Tech Stack:** Python 3.12, existing Qwen vLLM, local compiler/analyzers and Docker.
**Spec:** docs/superpowers/specs/2026-11-11-elsa-original-comparison-design.md

## Global Constraints

- ELSA-main and ours v8 frozen inputs/code/results remain untouched.
- No model calls until predecessor completes all143 and releases the worker.
- Source-derived input only; no truth-driven OS, output filtering or favorable retries.
- Use identical model/resource envelope; preserve all costs and failed samples.
- Freeze adaptations and source/native identities before the first call.

## Review Focus

- Original imports have top-level filesystem writes: execute only isolated functions/modules.
- Long-source .sol.sol path must resolve the matching author compressed file, not another contract.
- Thinking tokens must not exhaust the original 1024-token summary answer budget.
- Native tool failure must not become a successful empty/safe vote.
- Duplicate queue or predecessor interruption must never start another inference run.

### Task 1: Original author runtime

Files: create contract_evidence/elsa_original.py and tests/test_elsa_original.py.
Consumes: frozen author tree/manifest, source/AST and seven native reports, common model settings.
Produces: analyze_original_report(...) with terminal findings, tool votes and request ledger.
- [x] Write and observe failing tests for author consensus/WI parity, label isolation, thinking accounting, empty/failed responses and compression aliases.
- [x] Execute actual author functions, instrument model transport and preserve original outputs.
- [x] Run focused tests and verify original source unchanged.

### Task 2: Queue, preparation and comparison

Files: create scripts/run_elsa_after.py and tests/test_elsa_after.py; create separate work/experiment artifacts.
Consumes: task1 runtime, ours completed input/results, pinned Docker/native artifacts.
Produces: frozen experiment, durable waiting process, comparison.json and per-contract CSV after completion.
- [x] Write and observe failing tests for predecessor gate, duplicate exclusion, source identity and retained failure scoring.
- [x] Implement offline preparation, exact process ownership, bounded native collection, sequential inference and evaluation.
- [x] Verify all143 inputs and actual tokenizer offline, run full suite, obtain independent review and address material findings.
- [x] Freeze reviewed code, launch queue and verify waiting process with zero model calls and current experiment still running.

## Verification and launch record

- Full suite: 1471 tests passed in 305.450 seconds; log `work/elsa-original-20261111/full-tests.log`.
- Independent review identified five material integrity/failure-accounting issues. Added failing regressions, fixed them, and received a narrow follow-up review with no remaining launch blocker. Focused suite: 23 passed.
- Verified 4258 supplied author files unchanged, 217 Python sources equal to the frozen snapshot, 15839 external runtime files pinned, all143 sources and tokenizer preflight checked, and three long-source aliases bound to the matching author originals.
- All seven native tools have a successful synthetic CPU smoke execution and an original-filter output. Manticore also reproducibly fails on the pure-function fixture; retain such backend errors as unavailable inputs. Synthetic runs are not benchmark results and perform no model calls.
- Frozen output: `experiment_results/elsa-original143-27b-20261111-v1`. Queue PID1841210, start_ticks226542852, waits on predecessor worker1797703/start220671930 and supervisor1797694/start220671901. No automatic restart or duplicate inference.
- Completion remains asynchronous: after all143 predecessor rows and process exit, freeze its evaluated reports, collect fresh native reports, execute original ELSA functions with the local Qwen transport, then write `comparison.json` and `per-contract.csv`. No ELSA model results exist at queue launch.
