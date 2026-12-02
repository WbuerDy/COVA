# Guard bypass and state-gap validation plan

> Execute inline with executing-plans and TDD; one fresh final whole-change review.

**Goal:** Stop using a demonstrably bypassable caller-only predicate as an authorization proof, and stop requesting irrelevant state for complete local arithmetic inputs.

**Architecture:** Reuse the existing bounded compiler-certified path evaluator. First expose scoped counterexample assignments and restrict only the implicated guard citations; preserve independent target restrictions, other protection and unknowns. Then compute arithmetic state dependencies from complete local facts, including later rollback checks; destination-only writes are not reads. Freeze a stage-A intermediate for separate ablation.

**Stack:** Existing Python/AST/Z3/schema/grammar; four existing modules, no new production modules or dependencies.

**Spec:** User's approved generic evidence-first workflow and current continuation; previous path-condition analysis identifies the two errors.

## Constraints and review focus

- Same Qwen2.5-14B service, temperature1, fixed candidates/source/labels/full-report scorer; do not restart shared service.
- SAT is not an exploit proof. Only predicates containing immutable sender/literal comparisons and independent boolean input parameters may receive this caller-only counterexample. Multiple authorized literals, target restrictions, state, aliases, modifiers, mutation and hidden control must remain sound.
- Missing metadata cannot grant counterexample or gap-closure authority; solver unknown cannot grant a counterexample. Stage-B dependency closure is independently established from complete AST facts and does not use a SAT/UNSAT outcome. Retain necessary compiler provenance before pruning.
- Schema, grammar and parser agree on disallowed blocking witnesses; padding with unrelated citations cannot rescue a false guard claim. Valid independent guards remain allowed.
- State relevance includes conditions after the operation; unknown helpers, external effects, aliases and incomplete expression inventories keep prior gap options.
- No contract IDs/names/truth labels in production. No candidate expansion/full143/ELSA/direct runs. All failure/correction costs retained.
- No Git: before hashes and frozen snapshots. User authorization is sufficient; no additional confirmation gate.

## Tasks

- [x] Stage A compiled RED regressions, shared query extraction, scoped counterexample facts and citation validation. Focused GREEN; freeze stage-A copies.
- [x] Stage B compiled RED regressions for parameter subtraction vs storage reads/later guards/helpers; close only proven irrelevant state gaps. Focused GREEN.
- [x] One independent review; resolve mandatory findings with RED/GREEN regressions; final full suite once final code is ready. Parent reproduced and repaired both Important findings; reviewer did not re-review repairs. Final suite: 1026 tests; intermediate snapshot: 25 tests.
- [x] Freeze three arms (baseline, stage A, stage A+B): 338 frozen files. Same previous10 controls ×3 repeats, plus zero-call broader regressions. Baseline29/30, A30/30, A+B30/30; final protected15/15 and vulnerable15/15. A's observed repair had an unchanged initial request: do not attribute that improvement to A. All91 calls and261866 tokens retained; final tokens +0.46% vs baseline. Local semantic gate passed; whole-method acceptance remains false.
- [x] Before model calls, compare all eight predeclared real initial request plans. All are identical across three arms, so freeze `development_model_ids=[]` and block real calls before transport regardless of gate outcome. Replay both historical c132 traces in every arm with exact wire requests and uncached terminal audits (zero new calls). Initial-plan equality does not prove later trace equality or real accuracy.
- [x] Analyze repairs/regressions, scoped versus whole-method acceptance, costs and limitations; update report and README. Results: `work/guard-bypass-gap-20261105/analysis.txt`, `results.json`, `controls.csv`, `result-manifest.json`. No new real-data performance conclusion. Prior149 full-data raw files and227/191/191 prior study frozen files verified unchanged.
