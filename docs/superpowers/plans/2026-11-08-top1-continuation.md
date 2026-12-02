# SmartBugs Top-1 and continuation implementation plan

> **For agentic workers:** Use the applicable execution, debugging, TDD, and final review skills. No new user confirmation is needed; the user approved implementation and previously authorized launching the full run.

**Goal:** Restore an evidence-based single-family classification experiment and prevent isolated inference failures from aborting the batch.

**Architecture:** Keep candidate review and principal selection separate; project only the final selected category for primary scoring. Extend bounded response recovery, then isolate per-sample failures in the runner while preserving integrity checks, raw outputs, and unknown accounting.

**Tech Stack:** Python, unittest, local vLLM, frozen JSON artifacts.

**Spec:** docs/superpowers/specs/2026-11-08-top1-continuation-design.md

## Global constraints

- Fixed original 143 records; no truth enters inference or selection.
- All original raw checks, responses, and actual usage retained; unknown usage never zeroed.
- At most one correction per inference phase; no replay of uncertain transport calls.
- New policy/configuration explicitly frozen; old configs retain their behavior.
- No edits to historical runs or ELSA-main. Nongit workspace: snapshot and hashes replace commits.

## Review focus

- Selected native SWC subtypes must map to the same family vocabulary as truth without altering raw predictions.
- Empty stop/null responses must be recoverable without accepting wrong model/usage or extracting reasoning.
- Persistent malformed output and transport loss must not lose the next sample or fail report generation.
- Incomplete rows and unknown cost must remain visible in the fixed denominator and budget reports.
- Frozen preparation, controls, supervisor, and primary/supplementary metrics must agree on the new protocol.

### Task 1: Response recovery

- [x] Reproduce c034 stop/null in tests before edits.
- [x] Extend envelope receipt checks and bounded empty-answer correction; preserve strict identity/accounting.
- [x] Test recovery, repeated emptiness, no reasoning leakage, correction budget, malformed envelope rejection.

### Task 2: Single-family primary output

- [x] Add regression tests for selected-native-family projection, fixed nine-family macro F1, full-report supplement, and no truth-based selection.
- [x] Register an explicit principal output mode in runner freeze/CLI/protocol; run existing selection instead of full-report early return.
- [x] Keep complete checks and source-independent stage coverage diagnostics.

### Task 3: Sample failure isolation

- [x] Add tests for an accounted empty-output failure and an unknown-cost transport failure followed by a successful next sample.
- [x] Implement explicit record-and-continue policy, durable failure record/accounting, control behavior, and supervisor compatibility.
- [x] Preserve fatal frozen-integrity and user interrupt behavior.

### Task 4: Verification and launch

- [x] Run focused regressions and original failure replay.
- [x] Run full unittest suite and obtain a fresh independent review; fix important findings.
- [x] Freeze all 143 inputs/configuration/code, verify native grammars and primary selection feasibility.
- [x] Run bounded live protocol qualification against the existing 27B service, accounting every call.
- [x] Launch a new durable full run, confirm worker progress and a real response, publish paths/status.
