# Fixed state arithmetic risk implementation plan

> **For agentic workers:** Use executing-plans inline, test-driven-development, and one fresh whole-change reviewer.

**Goal:** Consume certified fixed scalar values to evaluate old unsigned arithmetic and close the corresponding operand-value risk gap without asserting path reachability.

**Architecture:** Reuse the existing lifecycle certificate in evidence_semantics; expose exact arithmetic evaluations in constraints and share them with the existing in-range proof. Filter only resolved risk requests in schema and parser, leaving independent protection and unknown state intact.

**Tech Stack:** Python, compiler AST, Z3, jsonschema, xgrammar, local Qwen2.5-14B.

**Spec:** User's continuation of the next step recorded in work/state-initialization-20261106/analysis.txt; scope above is the accepted narrow repair.

## Global constraints

- No name, candidate ID, label or expected outcome rules. No broader lifecycle certificate.
- Preserve independent guards, rollback, mutable state, deferred context and incomplete bindings.
- Reuse the exact 16 control jobs and 24 development jobs; two arms, temperature 1, no rerun to pass, unchanged model/runtime/token ceilings.
- Require 16/16 treatment controls before development; make zero development calls if no selected requests changed. No full143 model runs in this stage.
- Preserve every prior artifact; no Git repository, so retain file snapshots and hashes.

## Review focus

- Fixed risk values must not certify guard passage or execution reachability.
- Mixed reported operations and dynamic operands must not accidentally close unknown state.
- Arithmetic widths, bool/int distinction, invalid literals and old compiler versions must fail conservatively.
- JSON schema, compact grammar, assessment validation and parse_checks must agree.
- Frozen experiment accounting must include every failed/supplement call and unchanged-input noise.

## Task 1: Certified arithmetic and risk consumers

Files: contract_evidence/evidence_semantics.py, evidence_grounding.py, evidence_grounded.py; tests/test_fixed_state_risk.py.
Interface: state_initialization_evaluations(packet,candidate) returns exact fixed operand/result rows; constraints exposes fixed_state_arithmetic_evaluations and resolved_risk_state_ids; assessment_gap_options filters affects=risk only.

- [x] Write compiled regressions for 0-1, 255+1, 1-1; known risk missing rejected by all four transports, independent/later guards still admissible, and unknown lifecycle/dynamic operands unchanged.
- [x] Run new tests and observe missing evaluations and accepted known-value gap failures.
- [x] Factor existing certification, compute exact bounded integer arithmetic, expose observations and filter resolved risk state requests. Keep safe proofs solver-backed.
- [x] Run focused state tests: expected all pass. Capture changed files/diff and obtain one fresh read-only reviewer; fix important findings with failing regressions.
- [x] Run .venv-vllm/bin/python -B -m unittest discover -s tests -q: expected all pass.

## Task 2: Frozen bounded validation

Files: work/fixed-state-risk-20261106 scripts/logs; experiment_results/ours-fixed-state-risk-temp1-20261106; README.md.
Consumes Task1 code; produces frozen paired requests, all raw costs and acceptance report.

- [x] Snapshot before/current code, reuse previous jobs/config/service identity, correct descriptive dataset counts, preflight both arms (40 each, zero calls), and compare request messages/schema/plans.
- [x] Audit all143 inputs offline for unchanged candidate identity and fixed arithmetic coverage.
- [x] Freeze all inputs before calls; run baseline and treatment controls once each. Require 16/16 treatment controls; no changed real requests means no real calls even if gate passes.
- [x] Verify raw ledgers, token use, frozen hashes and original artifacts. Update README, analysis and final ledger with actual outcomes, limitations and next failure if present.
