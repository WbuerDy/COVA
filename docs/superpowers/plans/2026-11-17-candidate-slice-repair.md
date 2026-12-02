# Candidate Slice Repair Implementation Plan

> **For agentic workers:** Use superpowers:subagent-driven-development with
> disjoint implementation and independent review. Steps use checkbox tracking.

**Goal:** repair truth-free syntax extraction so complete-code slice coverage
measurably reaches>=136/221 and diagnose all39/52/33 requested populations.
**Architecture:** source-bound statement/header selection feeds existing bounded
extraction and trusted-input validation; independent BS literal repair keeps
syntax validity separate from semantic certificates.
**Tech Stack:** Python, cached Solidity ASTs/local solc, unittest; CPU/offline.
**Spec:** ../specs/2026-11-17-candidate-slice-repair-design.md

## Global Constraints

No truth/annotations to generation; no fake coordinates/graph edges/consensus.
Keep24segments/4096unique chars/3hops/4096per segment and current evaluation rules.
Preserve2313baselineIDs/assertions,145inputs,807protected files and originalwork.
No Git metadata: use baseline.tar.gz+hashes/review diffs; no commits/Git init.
No network/install/model/GPU/analyzer/full-vulnerability experiments.

## Review Focus

Nested calls/declarations/returns must close syntax without copying sibling code.
If headers must respect AST children, comments/strings and optional braces.
Source/AST/witness tampering must fail independent reconstruction.
Budget exhaustion must remain explicit and preserve whole syntax segments.
Units must preserve literal identity/zero flow and cannot forge arithmetic guards.

### Task1: Evidence and baseline

- [x] Independent39/52/33 read-only audits and exact before-state tables.
- [x] Archive source/tests/docs and hash inputs/history before product edits.
- [x] Fresh builder check of spec and interfaces; settle routine issues locally.

### Task2: Syntax closure

Files: source/evidence_slices.py; optional focused source/slice_boundaries.py;
new tests/source/test_slice_syntax.py. No grouping/evaluator/metric changes.
Interface stays extract_evidence_slice(files,graphs,seeds,policy) and existing
EvidenceSliceValidator; typed boundary witnesses and versioned policy are local.

- [x] RED nested require, scalar/tuple declaration, return and if-call cases.
- [x] Implement bounded validated ancestry closure and source/AST if headers.
- [x] GREEN positives plus body/gap/tamper/comment/Unicode/budget negatives.
- [x] Review task diff, resolve material findings, freeze source.

### Task3: Denomination syntax

Files: source/blind_spots/context.py and a focused literal helper if useful;
only narrowly needed arithmetic/builtins identity hooks; new unit tests.
Consumes cached compiler literal/source identities; no new discovery heuristics.

- [x] RED source-bound denomination and BS3-effect example with fake/zero guards.
- [x] Implement literal syntax validation and unit-safe identity/zero handling.
- [x] GREEN BS rules/legacy calls/throw/current certificates covering suites.
- [x] Independent review and source freeze.

### Task4: Verification and final audit

- [x] Full CPU unittest suite in exact .venv-train offline environment.
- [x] Fixed143cachedmodule replay, generation artifact before annotation load.
- [x] Retained114old full-slice and136strict sites; full-code>=136 actual.
- [x] Independent artifact-only comparison,39row closure tracking and52/33sample
      findings;0invalid slices; all protected/input hashes unchanged.
- [x] Output39rows directly in chat; retain internal rollback/evidence files.

Verified result:2343tests/0failures/3existing skips;143cases/0generation errors/
0structural issues/0invalid slices. Full-code114->155, all114retained; core136
unchanged;37/39recovered plus4other gains; c082:21/c117:233 remain unsupported.
Guard-complete20->22 under the finite policy. Bounds/evaluation/registry/inputs
unchanged;30newtests, all2313baselineIDs and240oldtestfiles preserved.

Tasks2/3 have disjoint ownership. Root owns coordination/docs/artifact generation,
fullsuite and final claims. No controller product edits skip independent review.
