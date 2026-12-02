# Lossless Context Sharing Implementation Plan

> **For agentic workers:** Use executing-plans or delegated independent work with TDD and fresh review. User authorization already covers execution; no further confirmation needed. This nongit workspace uses snapshots and hashes instead of commits.

**Goal:** Make the two large SmartBugs records runnable without discarding evidence or interrupting the current experiment.

**Architecture:** An explicit reversible JSON sharing codec reduces repeated structures before exact token planning. Original facts remain the authority; the runner reconstructs the encoded request at every model boundary.

**Tech Stack:** Python, unittest, existing local tokenizer and 27B vLLM.

**Spec:** docs/superpowers/specs/2026-11-08-context-sharing-design.md

## Global Constraints

- Context 98304, output reserve 8192, total budget 1048576; thinking budget 2048.
- All candidates, unknown facts and original IDs retained; no truth enters model input.
- Encoding is opt-in and frozen; current experiment and model service remain running.
- Separate repair evidence and costs; never overwrite or silently merge official results.

## Review Focus

- Shared aliases must not expand citation permissions or hide modified facts.
- Correction and selection envelopes need the same policy as initial groups.
- Repeated nested structures can create unused definitions or excessive expansion.
- An initial request fitting does not establish supplement or selection capacity.
- Code, policy, tokenizer, request hashes and actual costs must agree.

### Task 1: Reversible codec

Files: new contract_evidence/evidence_encoding.py and tests/test_evidence_encoding.py.

- [x] Write and run failing tests for realistic repeated expressions, exact equality, stable IDs, small-input preservation, collision/cycle/reference/expansion validation.
- [x] Implement POLICY, encode_shared(data), expand_shared(data), lowercase references and reversible shared object layouts per spec.
- [x] Verify codec tests and measured real-envelope round trips; preserve red/green logs.

### Task 1b: Dependency overlap packing

Files: contract_evidence/evidence_groups.py plan_requests, tests/test_context_packing.py.

- [x] Write failing behavioral tests for nonadjacent closure sharing, exact context/output gates, preserved candidate coverage, and legacy identity.
- [x] Add opt-in dependency_overlap_v1 grouping and context_bound_v1 selection reserve; validate matching policy and full coverage in runner.
- [x] Measure all c023/c133 groups against the unchanged total budget.

### Task 2: Inference and runner integration

Files: contract_evidence/{evidence_groups,evidence_grounded,evidence_inference}.py, scripts/run_smartbugs_evidence.py, new tests/test_shared_context_runtime.py.

- [x] Write failing tests for encoded grouping/correction/selection, unchanged legacy mode, policy drift and tampering rejection.
- [x] Add input_encoding and --shared-context, freeze/row/proof propagation, and boundary reconstruction.
- [x] Verify focused runtime tests and adjacent suites.

### Task 3: Qualification and separate repair experiment

Files: work/context-capacity-20261108 qualification/launch artifacts, README.md.

- [x] Run complete unittest suite and independent review; resolve important findings.
- [x] Run 143-record CPU preflight and both records' expanded-context/selection checks; verify native grammar support and exact token counts.
- [x] Freeze a separate two-record repair run, start durable analysis without interrupting the existing run, confirm a real encoded request/response and record paths.
- [x] Report capacity evidence, current execution status, and limits on claims of better accuracy.
