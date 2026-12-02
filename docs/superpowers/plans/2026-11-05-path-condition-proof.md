# Path condition proof implementation plan

> Execute inline with executing-plans and TDD; one fresh final whole-change reviewer.

**Goal:** Reject an impossible local risk hypothesis when compiler-bound execution conditions contradict it, preserving unknown outside the supported model.

**Architecture:** Extend existing compiler function metadata with an acyclic statement/branch inventory certificate. Reuse existing proof consumers and replace the narrow two-statement authority checker with one bounded typed-predicate evaluator for unsigned subtraction and fixed-sender native effects. Only UNSAT is proof; SAT/unknown never creates a vulnerability label. Keep source/candidates and model settings fixed.

**Tech stack:** Existing Python, Solidity compiler AST, optional existing Z3 dependency, grounded schema/parser. No new production modules.

**Spec:** User-approved direction, prior operation-protection analysis, and current instruction to continue fixing known semantic failures.

## Constraints

- Temperature1, existing Qwen2.5-14B service, complete reports, same scoring. Never restart shared vLLM.
- No contract names, IDs or truth labels in production logic. Do not expand discovery.
- Compiler certificate must cover the complete function, all if guards and operations. No inference of dominance from a bare source ordinal.
- Only immutable parameters/message sender and typed literals; assignments to relevant parameters, state/alias dependencies, modifiers, loops, transfers and unsupported expressions cannot acquire proof authority.
- Existing proof-specific explanation may change with the proof capability; candidate generation, global model settings and scorer do not.
- All failures/correction/supplement tokens retained. No full143, ELSA or direct baseline.
- No Git metadata; use immutable before copies and study snapshots. User has authorized edits and bounded experiments.

## Review focus

- A guard on a sibling/narrower path or inside an effectful argument cannot prove it executes before the effect.
- Partial guard/operation inventories and stale mutable operands cannot prove a contradiction.
- A fixed caller proof settles unauthorized invocation only, not arbitrary target-code safety or all operations of a mixed report.
- Boolean weakening, operand width, comparisons and conversions must not be translated as stronger conditions.
- Solver failure/timeout/absence and unsupported AST syntax must stay unknown; cached formula results must include every logical input.

## Tasks

- [x] Compiled regressions for arithmetic and authority guards, renaming/equivalent predicates, bypasses, loops, mutations, incomplete metadata and mixed reports. Initial14 RED failures; final14 test methods pass including solver-unknown/cache regressions.
- [x] Modify existing evidence_packet.py, evidence_semantics.py, evidence_authority.py and evidence_grounded.py; remove superseded authority checker. Final1010 tests pass. Source-derived direct arithmetic location bindings are now projected for acyclic functions; proof-specific instructions change only when proofs are present.
- [x] One independent review; Important hidden expression-level branching flaw reproduced in3 compiled cases and repaired conservatively. Parent also reproduced/fixed identical wrapper at another operation site. Final patched version verified by parent, no second review claimed. Unsupported conditional expressions, unordered tuples and effectful short-circuit expressions do not receive acyclic certificate.
- [x] Freeze227 inputs and run the ten predeclared controls,3 repeats each. Both arms lack native arithmetic artifacts. Baseline22/30 vs treatment28/30; protected8/15→15/15, unsafe14/15→13/15. Gate remains failed; all60 observations retained.
- [x] Evaluate conditional development gate: blocked before new real model calls because two treatment observations failed. c132 two historical observations replay exactly in both arms, zero new calls. No new real-data performance or generalization claim.
- [x] Record results/costs/limits in work/path-condition-proof-20261105/analysis.txt and results.json.61 new calls,173591 tokens, one correction, no unknown usage. No full/ELSA/direct launch. Remaining bypass interpretation and irrelevant state supplement are explicit next issues; whole method remains unaccepted.

Frozen preflight decision: candidates identical in all38 jobs per arm; c001/c008/c141 plans change (two repeats each), c132 unchanged and exactly replayed offline (two observations, zero model calls). The three changed real sources do not initially trigger a new path proof; their representation changes include direct report binding, so any aggregate metric changes cannot all be attributed to solver certificates. This is recorded before model outcomes, not a post-hoc sample selection.
