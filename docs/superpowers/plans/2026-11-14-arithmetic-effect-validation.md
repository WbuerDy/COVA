# Arithmetic Effect Witness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans inline and a fresh final independent code reviewer.

**Goal:** Resolve the two demonstrated addition-overflow misses using typed feasible inputs and independently replayed retained effect differences.

**Architecture:** Extend the existing entry-query eligibility with an opt-in arithmetic operator set; its default stays subtraction. A separate bounded addition witness module translates immutable input expressions and complete supported checks, seeks overflow plus a retained effect difference, then independently evaluates the returned assignment. Only a unique target occurrence within one scalar write is admitted. The reference evaluation suppresses wrapping at that occurrence only, while downstream arithmetic keeps native semantics; it is a mathematical diagnostic, not a second executable transaction or exploit proof. Existing certificates and model payloads keep priority.

**Tech Stack:** Python, installed Z3, local solc0.4.26, unittest, Qwen2.5-14B-Instruct service at port8114.

**Spec:** `docs/superpowers/specs/2026-11-14-balanced-evidence-training-design.md`, sections1.1/4; user explicitly continued the proposed addition/value-propagation step.

## Global Constraints

- No new training or full experiment. Preserve existing negative controls and unknowns. Independent P/R/F1 and balanced corpus qualification remain outside this bounded step.
- Only old unsigned arithmetic, immutable uint/bool parameters, complete acyclic modifier-free public/external entry, exactly one direct scalar state write. Reject state reads, locals/aliases, unsupported calls, loops, mutation, multiple writes, incomplete inventories and deferred facts.
- A complete input must pass relevant branches/checks, avoid zero division on required expressions, overflow at the exact reported addition, and retain a differing write RHS when only that addition is evaluated without wrapping.
- A unique structural occurrence plus a complete arithmetic inventory binds the target within the RHS. Repeated identical expressions at different sites do not gain occurrence identity.
- Solver SAT proposes an assignment only; independent Python replay is mandatory. Unknown/resource limit/fabricated model/erased difference produce no witness and never a safety certificate.
- Whole-body metadata is retained only for completed new witnesses. Legacy subtraction payloads remain unchanged. Before snapshots and hashes replace unavailable Git history; preserve failures and raw calls.

## Review Focus

- Nested modulo may erase a wrap; compare actual/reference final RHS, not merely nonzero overflow.
- Later rollback, unreachable branch, zero divisor and alternate branch checks must not generate a feasible witness.
- Exact reported-site completeness and unique expression identity are mandatory even if candidate metadata omits an operation without a deferred flag.
- Symbolic and concrete uint widths, lazy Boolean operators and reference evaluation must agree; reference values are not claimed as executable typed storage.
- Helpers, state dependencies, callbacks, aliases and later overwrites must fail closed; limited local success is not deployment/Gas/exploitability.

### Task 1: Addition and retained-effect certificate

Files: new `contract_evidence/evidence_arithmetic_effects.py`; modify `evidence_semantics.py`, `evidence_authority.py`, `evidence_grounding.py`, conditionally `evidence_grounded.py`; new `tests/test_arithmetic_effects.py`.

Interfaces: `_entry_queries(packet,candidate,*,arithmetic_operators=('-',))` preserves defaults. `addition_effect_witnesses(packet,candidate) -> list[dict]` returns operation/entry/effect IDs, exact expression path, typed inputs, operation actual/mathematical values and actual/reference write values. Solver helper accepts a canonical immutable query and returns parameter assignments or None; replay validates every published certificate. Existing `arithmetic_execution_witnesses` protocol consumes these alongside prior witness types.

- [x] RED: prior direct `n=x%d+2` and exact inner `x+1` in `n=(x+1)%17+1` gain witnesses with independently checked arithmetic values and different effects.
- [x] RED: `%16` erased difference, success guard excluding overflow, rollback after write, zero-only divisor, safe bounds, wrong paths, state/local inputs, mutation, helpers, loops, repeated targets, multiple writes and incomplete report/inventory metadata get no new witness.
- [x] Implement bounded typed symbolic proposal and independent concrete replay; add missing/invalid solver assignment and cache-ownership regressions.
- [x] Retain only certified metadata, integrate witness into constraints/prompt/schema/parser/gap closure, force exact witnessed operation citation; preserve old mechanism diagnostics.
- [x] Run focused existing/new arithmetic, relation, history replay tests.

### Task 2: Review and bounded model validation

- [x] Independent final read-only review; reproduce and fix material findings with RED→GREEN tests. Full project unittest suite must pass.
- [x] Freeze source/AST, code, requests, seeds42/73 and temperature1 before new calls. Reuse existing valid range controls only with exact payload+seed equality and parser validation; report additions separately and retain all historical costs.
- [x] Validate both formerly missed positives, erased-effect unknown, rejecting guard and rollback unknown, positive branch bypass, zero-divisor unknown. Unknown control expectations concern protocol/evidence scope, not safe-contract labels.
- [x] Re-audit the same eight real inputs/fourteen candidates without reading gold; report coverage honestly and keep full-run eligibility false without independent quality evidence.
- [x] Record actual tests/model results, source hashes, scope limits, invalid/unknown cases and cleanup in plan/ledger/README/verification report.
