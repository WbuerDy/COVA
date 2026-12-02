# Candidate Recall Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** Diagnose remaining core misses and improve source-only discovery and atomic statement coordinates.

**Architecture:** Keep warning identity, candidate grouping, and new syntax coordinates separate. Use a bounded discovery-only legacy adapter rather than weakening compiler proof certificates. Independently verify source-owned generation before loading annotation sidecars.

**Tech Stack:** Python unittest, cached solc, Solidity compact/legacy AST.

**Spec:** `docs/superpowers/specs/2026-11-17-candidate-recall-design.md`

## Global Constraints

Default max_ambiguity_sinks=3; no truncation. No truth in generation, forged native coordinates, inferred compiler references, or additional consensus votes. Preserve strict metrics and source/PC conflicts. Inputs/history/fixtures immutable. CPU/offline `.venv-train/bin/python -B`; full suite `-m unittest discover -s tests -t . -q`. No Git operations or historical work cleanup.

## Review Focus

- Coarse/unknown report with conflicting bytecode or quote evidence must not expand (Task 1).
- Four sinks, duplicate report copies, noise, contract-only ownership must not earn three precise targets (Task 1).
- Inline if/for bodies and independent sinks inside one statement must not become causal equivalents (Task 2).
- Native solc0.4.9 differs from converted modern fixtures; shadowing and unknown helper returns fail closed (Task 3).
- Identical frozen baseline/new atomic policy must precede annotations and not silently change core/slice definitions (Task 4).

### Task 1: Category-agnostic bounded high-risk expansion

Files: `collection/report_locations.py`, `collection/semantic_alignment.py`, `evidence/model/semantic_alignment_projection.py` if needed; additive tests under `tests/collection/` and `tests/evidence/`.

Interface: `bind_report_locations` retains current signature. New location association precision `category_agnostic_expansion`, flags `is_expanded`, `category_agnostic`, and existing uncertainty fields. Local initial sites retain flags. Public projection exposes controlled precision (source-free), no coordinate dump.

- [x] RED: unknown security function warning with 1/3 actual sinks expands, 4 refuses; noise/PC/conflict/contract-only cases do not; no native votes/precise anchors.
- [x] Implement source-bound HIGH-only post-binding refinement using the same verified scope/risk policy as routing. All graph sinks must have corresponding verified AST endpoints; reject incomplete inventory rather than select subset.
- [x] GREEN: targeted location/semantic/projection tests. Fresh diff review, fix scoped findings.

### Task 2: Atomic statement coordinates and validation

Files: new `source/atomic_spans.py`; group attachment in `collection/semantic_alignment.py` (sequential integration after Task 1); `evaluations/alignment_validation.py`; additive source/evaluation tests.

Interface: source-only per-group `atomic_statement_spans` plus policy metadata. Operation identity unchanged. Evaluator reconstructs from trusted original input AST before annotations and rejects tampering. Add explicit atomic overlap count/site group IDs, retaining current coverage keys.

- [x] RED: multiline call/statement and if-header annotation token aligns; body/signature/function-envelope does not. For-header clause ownership tested before statement early return; unsupported loops retain original coordinate or decline expansion.
- [x] Implement bounded source AST ancestry/token witness. Reuse existing verified boundaries where safe without changing evidence-slice policy.
- [x] GREEN: source/evaluation/tampering tests, fresh diff review.

### Task 3: Legacy discovery identity and flow

Files: new discovery adapter under `source/`; minimal `semantic_dependencies.py`, `blind_spots/context.py`, `builtins.py`, `flow.py` seams as demonstrated by audit; additive tests under `tests/source/`.

Interface: readonly discovery semantic lookup separate from raw native attributes. Actual declaration IDs may be referenced as source-derived with explicit basis; do not inject `referencedDeclaration` into compiler artifacts. Keep `_Check` unchanged.

- [x] RED: actual cached solc0.4.9 AST bare root/null literal token/missing state/reference fields reproduces loss. Test primitive public parameter state arithmetic and supported native old syntax.
- [x] Implement smallest bounded source/AST identity adapter, lexical resolution, and old literal handling. Reject collisions, stale source, inheritance/imports unsupported by absence proof, false native fields, unknown helper return paths.
- [x] GREEN: native old/later/modern fixtures plus shadows/refusals, fresh diff review.

### Task 4: Same-input validation and result reporting

Files: new-work audit scripts, new-work validation artifacts, updated design progress. No benchmark input modifications.

- [x] Freeze source and run complete test suite once stable.
- [x] Generate all 143 inventories before loading annotation sidecar. Independently validate anchors, spans, and slices.
- [x] Replay frozen baseline groups through identical source-only atomic policy for all cases, then evaluate. Report original strict retention/gains/losses and separate atomic/slice coverage; assess all85 without using their labels to guide generation.
- [x] Verify archived baseline test IDs, fixtures, all145 inputs and protected history hashes. Fresh whole-change review; summarize actual diagnosis, gains, remaining gaps in Chinese.
