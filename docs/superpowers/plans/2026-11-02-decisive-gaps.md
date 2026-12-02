# Decisive gap handling and settled authority comparisons

> **For agentic workers:** Use executing-plans inline, TDD, and one fresh final read-only review. User explicitly authorizes autonomous repair and bounded validation.

**Goal:** Fix c036's premature external-gap requests and c087's unresolved request for an already determined symbolic equality, without fabricating safety or vulnerability.

**Architecture (retained):** Preserve the original targeted/deferred gap alternatives. A narrowly checked straight-line compiler-bound public setter/comparison/payout sequence exposes the evaluated equality and eliminates only redundant gaps and invalid blocking witnesses. Original verification questions, source privacy, operation binding and selective rechecks remain intact.

**Tech Stack:** Existing Python, real Solidity 0.4.26 compiler controls, JSON Schema/XGrammar and local 14B96K service.

**Spec:** This document plus the diagnosed failures in work/smartbugs-mechanism-supplements-20261102/acceptance-final/actual/c036.json and c087.json.

## Global constraints

- No truth IDs or labels influence production rules. No source text enters model calls.
- State identities alone are not exploit certificates; funding and actual deployment are explicit premises.
- Only exact public ordinary entry, sole unconditional setter write, simple comparison and native address payout are eligible for settled-authority treatment. Constructors, guarded/private setters, extra predicates, control transfers, helpers, missing or deferred facts retain uncertainty.
- Keep current scoped native proofs and reported-operation citation binding.
- Reuse only terminal model results with identical complete current request boundaries, config and source inputs; record actual new and reused usage separately.
- No full143 or other-dataset job; retain original model service and historical artifacts.
- No Git: snapshots, hashes, diff and ledger replace worktrees/commits.

Full-body completeness uses compiler-derived fixed-vocabulary body_shape and modifier_count on function facts, independent of the candidate-union omission counter. Bounded comparisons permit only these two audited metadata additions; original facts, source and labels must remain identical.

## Review focus

1. Early exit/revert, conditional writes, or hidden effects must not be mistaken for a callable setter.
2. Constructor initialization, private payout, additional guards or changing authority must not become a bypass proof.
3. Native address transfer must not be confused with a contract method named transfer.
4. Context routing must preserve typed native reentry alternatives and source-derived supplement history.
5. An unchanged safe control must not become supported; report all model regressions and actual cost.

### Task 1: Context before unavailable gaps (trial rejected)

Decision: tested, then fully rolled back after c059 regressed to SWC-128 and135022 tokens without fixing c036 main selection. No category-specific exception. Original targeted call/state requests remain legal alongside candidate_context.

Files: evidence_grounded.py; tests/test_decisive_gaps.py.
Interface: gap_options returns candidate_context alone while a non-native candidate has retained deferred facts; all ordinary options return after expansion. Native scoped reentry options retain their existing protocol.
- [x] RED: observed deferred c036-style candidate cannot request an unrelated call target first; known context expands through the normal audited source provider.
- [x] Implement and GREEN: runtime replay, actual missing context and no-deferred alternatives preserved.

### Task 2: Strict evaluated authority comparison

Files: new evidence_authority.py, evidence_causality.py, evidence_grounded.py, evidence_packet.py; tests/test_decisive_gaps.py.
Interface: evaluate the simple authority trace into nonblocking_ids, closed_gaps and conditional_evaluations. Shared generation/parser gap options enforce the same restrictions; no hard-coded verdict or category priority.
- [x] RED: observed state_binding unknown and owner-equality blocker rejected only for the strict simple pattern.
- [x] Add real-compiler positive and negative cases: constructor, private/guarded setter, private payout, extra guard, branch, revert, state overwrite, helper and contract-token receiver.
- [x] Implement minimal structural eligibility and explicit condition value; keep unsupported paths unchanged.
- [x] GREEN: focused suite, full suite, real vocabulary schema/grammar/token/parser replay.

### Task 3: Review and bounded model acceptance

- [x] One fresh whole-change reviewer; material findings fixed RED/GREEN, no rereview loop.
- [x] Freeze code/input, preflight and compare the same 26 controls + 13 changed cases against the immediately preceding accepted-work snapshot; use original full143 comparator only as supplementary context.
- [x] Verify c036/c087 target behavior, retained positive/safe cases and actual tokens. Record unresolved failures, not just successful labels.
- [x] Save final report, manifest and diff; no automatic bulk continuation.

## Model acceptance findings and bounded repair

The first 39-row batch recovered c087 and c036 candidate support, but unrelated whole-function metadata perturbed c038/c082. Keep only certificates used by a settled comparison. c087 also called an applied, satisfied guard not_applicable; generation and parsing now require an effectiveness assessment when risk is met, leaving risk-not-met available. Both findings reproduced RED then GREEN; no truth-dependent ranking. Final acceptance reuses only fully identical request/source boundaries from either immutable prior batch; all costs and superseded outputs retained.

## Final acceptance decision

Retain only the strict authority equality evaluator, complete-AST certificates restricted to eligible functions, redundant authority gap closure, and applied-guard effectiveness semantics. Reject the context-first trial entirely: it increased c004/c059 cost, regressed c059, and did not correct c036 main selection. c036 remains an open issue. Existing immutable responses may be reused only when every current request/source/history boundary validates exactly. The rejected batches remain under acceptance and acceptance-final; the retained configuration is acceptance-retained.
