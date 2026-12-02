# Storage identity and loss witness implementation plan

> **For agentic workers:** Use executing-plans inline, TDD, and one fresh whole-change review. User authorizes autonomous implementation and bounded validation without confirmation.

**Goal:** Improve candidate precision without concealing missed real vulnerabilities or increasing certainty beyond supplied facts.

**Architecture:** Recover compiler-proven storage aliases and distinguish declared struct members from builtin address members. Bind state writes and conditional callback risk to the canonical slot path. Require a compact counterfactual loss assessment during SWC-114/116 verification, with source-bound effect/entry references; loss criteria run even when no final selection call occurs. Unknown remains unknown, not automatic safety.

**Tech Stack:** Existing Python, Solidity compiler AST, JSON Schema/XGrammar, original local14B96K service.

**Spec:** This document and the diagnosed c036 retained output, user precision/false-positive goal, existing PPT candidate-verification scope.

## Global Constraints

- No truth labels, benchmark IDs, category ranking overrides or source text in model requests.
- Preserve originals, labels and historical predictions. No Git; snapshots, diff and ledger stand in for commits/worktrees. Do not delete them.
- Keep original optional targeted/deferred gap choices. The rejected mandatory-context expansion is not revived.
- Compiler bindings only for storage alias normalization; memory copies, ambiguous aliases and unsupported control flow are not silently treated as state writes.
- Counterfactual narratives remain model claims. Source-bound references are necessary, not a formal exploit certificate.
- Evaluate positive retention, safe-control false positives, abstentions, main-label accuracy and tokens separately. No full143 claim from selected samples.
- Same Qwen2.5-14B,98304 context,4096 output,temperature0,seed42; no new server or bulk follow-up.

## Review Focus

1. Storage vs memory, rebinding and mutable mapping keys must not create false shared-slot identity.
2. Struct fields named balance/call/transfer must remain distinct from builtin address members.
3. Cross-branch/other-user debit must not become a same-balance callback premise or a protection certificate.
4. Loss witnesses must bind to the candidate and an observable effect; generic time/state presence alone is not evidence of harm. Schema/grammar/parser must agree.
5. No automatic refutation from absent projected facts; real timestamp randomness, deadlines, ordering rewards and existing native proof controls must remain representable.

### Task1: Compiler storage identity
Files: evidence_packet.py, new evidence_storage.py if needed, evidence_grounding.py; tests/test_storage_identity.py.
Interface: canonical compiler expressions with original opaque IDs, accurate state_write classification and state relation access records. Conditional callback risk consumes exact normalized slot equality.
- [x] RED real-compiler alias debit/guard state link; memory, reassignment, different-user and pre-call debit negatives.
- [x] Implement minimal dominance/stability checks and fixed-vocabulary projection; no source strings.
- [x] GREEN focused tests and packet/source-boundary replay.

### Task2: Candidate-stage loss assessment
Files: new evidence_loss.py, evidence_grounded.py, evidence_grounding.py and runtime reserve/packet boundaries as necessary; tests/test_loss_witness.py.
Interface: category-scoped policy for114/116; structured model claim binds mechanism, two scenarios, distinct outcomes, affected entries/effects and claimed security loss. The generation schema and parser share policy. Unsupported effect binding stays unknown; no predetermined category priority.
- [x] RED observed timestamp-presence-only response cannot become supported; unrelated effect/entry citations rejected; positive contrasting witness remains legal.
- [x] Enforce candidate-stage criteria and bounded compact claim; preserve negative and unknown routes, source boundary, supplemental history and output accounting.
- [x] GREEN grammar/parser/actual-vocabulary replay; real positive and safe control fixtures. Model semantic results are tracked below.

### Task3: Acceptance and one review
- [x] Full suite, then one fresh independent whole-change reviewer. Material findings RED/GREEN; no rereview loop.
- [x] Freeze same26 controls+13 changed cases and additional clock/order positive/safe controls. Compare against immediate retained baseline, reuse only exact complete validated boundaries. Audit all packet changes against unchanged source inputs.
- [x] Bound model acceptance, record all attempts/cost, retain only justified changes, report unresolved semantics and coverage separately.
- [x] Final manifest, diff and report; leave shared model service and stopped datasets unchanged.

## Acceptance-driven scope adjustment

The first 47-case trial improved selected main labels from 8/13 to 9/13 and new safe-control false positives from 4/5 to 1/5, but regressed c038 and lost a real order-reward positive. The final retained design must not treat this as acceptance.

Group-specific instructions and preservation of conditional risk facts during selection were added after reproducing the c038 request-boundary issue. An earlier debit of the guarded sender-credit slot now creates an explicit protection-assessment obligation, not an automatic safety certificate. Different slot/branch and different guard-credit counterexamples remain excluded. Regression tests precede each change.

The SWC-114 mandatory loss-claim trial failed its positive control twice (unknown, then false refutation). Its code and test version is archived under `work/smartbugs-loss-witness-20261102/rejected-order-protocol/`. **Retained loss-claim scope is SWC-116 only.** SWC-114 returns to the established verification protocol and retains existing final-selection loss criteria. Its old false positive remains visible in the retained comparison. This is an explicit rejected feature, not a successful semantic acceptance.

Retained acceptance uses the same 47 cases and original baselines, with exact-boundary validated reuse of previously observed calls and fresh calls for changed requests. c036 still requires independent final-label diagnosis even though its reentrancy candidate is now supported.

## Final verified outcome

The last semantic refinement recovered compiler-confirmed `this` as `current_contract`, fixing the clock-lottery positive's missing balance identity. Final code passes 823 tests and 10 actual-vocabulary parity checks. `acceptance-final/` completed all47 cases with42 exact-boundary reuses and5 freshly inferred cases. New positive controls3/3 retained; safe-control false positives4/5→1/5, with3/5 now abstentions rather than proven safe. Original controls remain25/26. Selected main labels8/13→11/13: c029/c036/c049 recovered, no previously correct principal-label regression. c036's two timestamp candidates are unknown and its reentry is supported. c070 and c080 remain wrong/unknown; c080's true SWC116 candidate also regressed to insufficient and is explicitly reported.

Comparable13-case tokens233349→236441 (+1.33%). All actual model attempts in this stage:99 calls,579143 tokens, including rejected trials. Full143 was not run. Original inputs and all code snapshots were hash-verified; dataset stop marker unchanged. See `work/smartbugs-loss-witness-20261102/RESULTS.md`, `cost-and-provenance.json`, `changes.diff`, and `final-verification.log`. This completes the bounded implementation iteration, not a claim that all precision/recall defects are solved.
