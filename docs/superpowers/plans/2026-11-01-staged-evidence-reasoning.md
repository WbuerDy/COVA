# Staged Evidence Reasoning Implementation Plan

> **For agentic workers:** Use executing-plans inline. Existing user authorization waives another confirmation; the stopped143-case batch remains stopped.

**Goal:** Implement an opt-in source-free staged reasoner that separates supplied facts, risk/protection assessment and decisive-gap verification.

**Architecture:** Add `evidence_reasoning.py` with deterministic reading cards, targeted gap eligibility, protocol6 schema/parser and rendering. Reuse budget, bounded correction, append-only supplements and principal selection through explicit version routing. Keep protocol3/4/5 unchanged.

**Tech Stack:** Python/unittest, JSON Schema/xgrammar, existing local14B96K service.

**Spec:** `docs/superpowers/specs/2026-11-01-staged-evidence-reasoning-design.md`

## Global Constraints

- No raw source/names/truth/sample-specific rules in model requests; retained candidates only.
- Same14B,98304 context,4096 output,temperature0; unknown usage stops; all calls charged.
- Old histories and results immutable; opt-in mode only; no whole-dataset restart.
- No forced positive/negative labels. Reject invalid evidence/reasoning relationships and let the model reassess once.
- No Git: before snapshots, diffs and ledger replace commits/worktrees.

## Review Focus

- Unknown helper/modifier/control facts must remain expressible; irrelevant callee outcome must not block an assumed-false caller review.
- Shared facts/cards preserve candidate permissions; no arbitrary source text can enter readable cards.
- State-write inventory includes supplied relevant writes without asserting path feasibility/dominance or ignoring locks.
- Plans and replay reconstruct the actual rendered messages, grammar and every corrective/supplement/selection call.
- Old versions must replay byte-exact; no-candidate coverage cannot become a safety prediction.

## Task1: Fact preparation and decision protocol

Files: new `contract_evidence/evidence_reasoning.py`, new `tests/test_evidence_reasoning.py`.

Interfaces: `instruction(packet)`, `render(packet,labels,instruction,feedback=None,*,execution_order=False)`, `response_format(packet,labels)`, `parse_checks(text,packet,labels) -> (checks,prediction)`, `output_reserve(packet)`, `gap_options(packet,candidate)`.

- [x] RED: ignored-call fixture's external target/aligned location/fully structured expression cannot be decisive gaps; unknown helper/control/modifier gaps remain. Cards use opaque typed facts; source/truth canaries absent; input packet unchanged.
- [x] GREEN: deterministic shared fact readings and candidate cards, fixed category questions and risk scenarios; original typed packet retained. Gap options remove only locally demonstrable non-gaps, never inferred runtime safety.
- [x] RED: supplied state write cannot be omitted from107 inventory; risk/protection/verdict conflicts reject; resolved claims need candidate-scoped witnesses; missing request records risk/protection dependency. Genuine unknown remains valid. Native compact grammar accepts all valid outcome branches and rejects invented IDs.
- [x] GREEN: finite protocol6 risk/protection states, consistency grammar/parser; normalize into existing candidate checks for supplements/selection, preserving full typed review in raw ledger.
- [x] Verify focused tests and native vocabulary compatibility.

## Task2: Runtime and history integration

Files: `evidence_inference.py`, `evidence_groups.py`, `evidence_supplement.py`, `scripts/run_smartbugs_evidence.py`, `scripts/validate_evidence_controls.py`, related tests.

Interfaces: `analyze_evidence(...,reasoning_method=None)` accepts `staged_evidence_v1` only with execution_steps=True; `plan_requests(...,renderer=None)` uses actual rendering; runner config carries opt-in. Protocol6 uses new module; older routes unchanged.

- [x] RED: transport sees readable cards and protocol6; a rejected invented gap produces bounded correction with recorded cost; supplementary packet re-renders cards; principal selection copies existing witness; tampered card/response/selection history rejects.
- [x] GREEN: explicit renderer/protocol routing in engine, planner, native preflight and replay. Add known semantic feedback codes. Configuration/CLI selects new method without altering defaults.
- [x] Verify focused/full tests, old frozen history replay and source-boundary checks.

## Task3: Bounded actual controls and review

Files: bounded control driver under work directory, method documentation, test/review artifacts.

- [x] Freeze original23 developmental controls plus actual c001,c003,c013 and unchanged expected outcomes. New assertions separately assess failure mechanism (e.g.104 candidates supported) without redefining benchmark truth.
- [x] Freeze code/config/input hashes, compile real-vocabulary grammars, run only bounded controls through production boundaries. Preserve every failure and actual usage. No dataset continuation.
- [x] One final fresh code review, fix important findings with failing tests and rerun affected checks. Save diff/ledger and Chinese method instructions.
- [x] Report measured targeted improvements, safe/unknown regressions and remaining limitations separately. No final accuracy/F1 or global-success claim from developmental controls.
