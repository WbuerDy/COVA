# 27B recovery and rerun implementation plan

> **For agentic workers:** Use executing-plans and test-driven-development with independent parallel domains and a fresh final review. User explicitly authorized fixes and rerun without confirmation; no approval gate is pending.

**Goal:** Correct the observed long-response abort and evidence gaps, qualify realistic27B requests, and start a new durable143-case experiment.

**Architecture:** Keep immutable prior results. Distinguish token exhaustion with verified identity/accounting from malformed or unauthenticated responses. Bind modern payouts and compile synthetic controls with existing supported compilers. Select an actually supported reasoning policy from installed vLLM code, pin it in requests/preflight, and retain incomplete samples and costs.

**Tech Stack:** Python3.12, local solc, existing typed-evidence pipeline, vLLM0.30, Qwen3.6-27B-FP8.

**Spec:** User request and `work/precision-result-analysis-20261107/report.txt` plus its raw-source manifest.

## Global constraints

- Original143 records, labels, full supported reports, temperature1; no retrospective filtering or relabelling.
- Model27B at8127; current server PID1287144. No unowned process cleanup or touching stopped historical jobs.
- Preserve unknown and true unsafe controls; guard presence alone is no proof.
- Keep unknown usage/model mismatch/invalid transport as hard failures. Verified truncation is explicit coverage loss, never a valid verdict.
- Bounded recovery; no unbounded retries or hidden-cost samples.
- No Git repository; before-code snapshot and SHA manifests under work/recovery-27b-20261107.

## Review focus

- Empty content with length must not bypass usage/model checks; null content with stop remains malformed.
- Same bounded correction limit for truncated partial JSON and all-thinking empty content; repeated exhaustion stays visible.
- Modern call options must bind actual receiver and value; never infer authorization or safety from a refund flag alone.
- Compiler controls must use unchanged source/expected outcomes with source-matched AST provenance; unsafe variants remain detectable.
- Reasoning policy must be enforced by the installed runtime and frozen into request hashes; do not claim an unsupported budget.

## Tasks

- [x] T1: Add RED regressions for actual c002 null+length response and unknown usage/wrong-model/null+stop boundaries. Modify evidence_inference.py and evaluation.py only, then demonstrate GREEN bounded recovery and preserved costs; coordinate runner acceptance with root.
- [x] T2: Add RED modern call_options payout tests. Extend evidence_payout.py only, preserving lexical/AST provenance and no automatic authorization proofs. Validate real checked-negative and paired guarded/unsafe examples.
- [x] T3: Inspect installed vLLM/template reasoning controls read-only. Root chooses a concrete supported policy, tests payload/budget/hash behavior, and integrates registered profile plus runner. Compile six controls from unchanged sources using existing solc.
- [x] T4: Reproduce control schema/context issues and add bounded evidence-based fixes only where justified; actual safe/unsafe qualification must distinguish blocked mechanisms from missing context without parsing natural-language verdict claims as facts.
- [x] T5: Run focused and full tests, independent review, all143 offline coverage, exact tokenizer/grammar and reverse reconstruction. Freeze real qualification inputs before calls, including c002 long groups and representative repaired cases.
- [x] T6: Run actual27B qualification, settle all costs and analyze mismatches. Freeze and launch new full143 supervisor/observer; verify live model, first settled response, and explicitly report current stage. Continue through formal start when feasible; preserve any blocked attempts.

## Launch observation

2026-11-07 07:07 UTC: supervisor1384374, worker1384378, observer1384375 started. Actual c002 qualification passed; full1215 tests and reverse143 plans verified. Current stage: six controls, then automatic formal143. Two original context-limit cases remain explicitly incomplete. See work/recovery-27b-20261107/launch-observed.json.
