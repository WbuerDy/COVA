# Grounded adjudication repair and 143-contract rerun

> **For agentic workers:** Use executing-plans inline, with regression tests before each implementation change.

**Goal:** Repair the diagnosed protocol failures and rerun the frozen 143-contract development inputs on the same 7B model and budgets.

**Architecture:** Keep grounded analyzer candidates when source review is added. Decode a final prediction through a branch for one supported candidate, its category, and its evidence. A supported finding may be selected while unrelated hypotheses remain explicitly unresolved; no_target still requires every hypothesis to be refuted.

**Tech Stack:** Python standard library, optional jsonschema tests, existing local vLLM and tokenizer.

**Spec:** `experiment_results/joint-7b-143-elsa3-20261029-133235/低准确率诊断_20261030.md`, authorized by the user's request to fix these issues and rerun.

## Global Constraints

- Preserve original experiment records; create a new timestamped output and frozen code/input hashes.
- Same Qwen2.5-7B-Instruct, BF16, YaRN factor 4, 98304 context, 1048576 total tokens/sample, 4096 output, temperature 0, max_rounds=2, max_repairs=1.
- Never feed truth labels to inference or rewrite verdicts based on benchmark answers.
- Retain pending request ledger, exact token accounting, unknown-usage stop, grounded citation validation, and all 143 samples in the denominator.
- Initial preference was GPU-only weights. User subsequently requested starting despite insufficient VRAM; use the baseline's verified prefetch CPU weight offloading without interrupting other users. Keep the same model, precision, context and token budgets.
- Current directory has no accessible Git repository; use existing historical snapshot as baseline and file hashes instead of Git worktree/commit helpers.

## Review Focus

- Supported plus insufficient must permit only the supported label and preserve the unresolved IDs.
- Refuted plus insufficient must never become no_target.
- A candidate with the wrong category or unrelated evidence must be rejected both by grammar and validator.
- A grounded candidate must survive a sibling stale/unlocated alert; stale alerts must not become citable evidence.
- Multi-group verification must finish later groups when an earlier group remains uncertain.

## Task 1: Prediction grammar and uncertainty policy

Files: `contract_evidence/adjudication.py`, `tests/test_adjudication.py`.

Interface: `response_format(..., checks=None)` constrains classify to supported checks when supplied. `parse_final` requires all checks present, but permits supported findings alongside explicit uncertainty; no_target requires all refuted. The final schema selects exactly one principal location, making label/location/evidence dependencies expressible with bounded branches.

- [ ] Add schema-negative tests for empty citations, wrong category, foreign evidence, refuted/insufficient labels, and parser tests for supported+unknown and all-refuted.
- [ ] Run tests and observe failures against old implementation.
- [ ] Implement candidate-specific final branches and explicit no_target gating; clarify source/category reasoning in prompts.
- [ ] Run `PYTHONPATH=tests .venv-vllm/bin/python -B -m unittest test_adjudication -q`; expect pass.

## Task 2: Preserve candidates and finish verification

Files: `contract_evidence/source_review.py`, `contract_evidence/workflow.py`, `contract_evidence/joint_cli.py`, associated tests.

Interface: `build_source_review(aligned, labels, grounded=())` keeps grounded candidates, adds category questions for uncovered categories or ungrounded target alerts, binds every candidate to complete source snapshots. Workflow records unresolved candidate IDs, runs all groups, then classifies only if a supported candidate exists or every check is refuted. Classify passes checks into Task 1's schema. Protocol version increments to 5.

- [ ] Add routing/uncertainty/multi-group regressions; run to observe expected failures.
- [ ] Implement additive fallback, uncertainty preservation and version update; keep requests and supplemental rounds bounded.
- [ ] Run targeted tests then full `unittest discover -s tests -q`; expect all pass.

## Task 3: Frozen GPU rerun and reporting

Files: new experiment directory, experiment runner/status artifacts, README.

- [ ] Fresh code review; fix important findings with tests.
- [ ] Freeze code and byte-identical original inputs; dry-run all 143 with real tokenizer; require all prepared.
- [ ] Validate new grammar with local decoding compiler and real inference smoke before bulk execution.
- [ ] Launch full GPU server when memory permits; execute frozen inputs once, preserving actual responses and budgets.
- [ ] Compute full-denominator metrics, compare with baseline, and record limitations (development set, combined changes, GPU mode).

## Progress ledger

- Baseline: 190 tests pass, 2026-10-30. No Git available, so worktree/commit scripts are inapplicable.
- Pre-flight: Task 2 consumes Task 1's new checks parameter and uncertainty validation. Task 3 snapshots Tasks 1/2 only after tests pass. No conflicting interfaces.
- Authorization: user explicitly requested implementation and rerun after the diagnosis; proceed without a redundant design-approval gate.
- Task 1: complete. New regression cases failed against the old schema/parser, passed after repair.
- Task 2: complete. Routing, multigroup uncertainty, exhausted supplemental-budget handling, unresolved expansion requests, and one-location validation reproduced before repair. Full suite: 200/200 pass with both system Python and production vLLM Python.
- Independent read-only review: two important boundary findings and one minor parser/schema mismatch; all reproduced with failing tests, repaired, and included in the 200 passing tests. Grammar compilation passed with installed XGrammar.
- Task 3: 143/143 real-tokenizer dry runs prepared, byte-identical baseline records and labels frozen, new code and runner hashes recorded in `experiment_results/joint-7b-143-v5-20261030-042116/protocol.json`. Report comparison identity check passed on 143 baseline records.
- Resource ruling: user explicitly requested starting without sufficient GPU-only memory. The zero-inference wait attempt was stopped and archived; restart uses baseline prefetch offloading (2 of 3 layers), 6 GiB KV cache, GPU utilization 0.27. No model request repeated. Smoke, actual batch, and final metric verification remain pending.
