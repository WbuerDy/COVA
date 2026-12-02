# ELSA-aligned evaluation and rare-family evidence repair

The user requests ELSA-compatible primary evaluation, improved small-class detection, and protection against regression of previously correct samples. Earlier authorization permits implementation and new experiments without another confirmation. The existing Python framework and Qwen3.6-27B-FP8 service remain the implementation platform.

## Evaluation and regression contract

Use every supported finding, projected through the existing fixed SmartBugs family taxonomy, for ELSA contract buckets: TP = all truth families and no extras; FP = all truth families plus extras; FN = any truth family missing. Primary P=TP/(TP+FP), R=TP/(TP+FN), F1=2TP/(2TP+FP+FN). Preserve standard multilabel metrics and principal-family diagnostics, clearly named. Category-set matching remains an explicitly approximate paper alignment (`matched_reproduction=false`); do not claim paper location-level reproduction.

Scoring policy must be independent of inference output policy. Retain the existing principal-selection inference path and its costs to compare old correct selections; promoting the full-report score must not silently change prompts, budgets, plans, checks, or old results. New freezes may opt into the new evaluation policy; historical configs retain their meaning.

Reference experiment: `experiment_results/ours-accuracy143-27b-20261109-v4`. Its 143 records and labels are unchanged. Baseline protected sets are 30 exact family reports, 120 reports containing the annotated family, and 103 correct principal selections. Evaluate losses and gains in each set independently. A larger total cannot hide regressions. A candidate is not accepted as meeting the user's non-regression objective until all reference samples have terminal paired results and none of these protected sets loses an item. Before completion, acceptance is pending. Stochastic generation can regress; we must measure this rather than guarantee it. Do not merge predictions by sample ID, truth, or historical correctness.

## Targeted mechanism repairs

Investigate the already documented compiler-to-evidence loss of legacy local struct storage references (c110/c113) and randomness candidates anchored to unrelated early block-number reads (c133). Changes must derive from source/AST facts, preserve source identity and uncertainties, and create neutral candidates rather than assert vulnerabilities. Initialized storage, memory variables, protected mechanisms, and unrelated uses of environmental values are negative controls. Coordinate any shared evidence-packet edits before implementation.

Do not solve low minority recall by class priorities, prompt answer hints, broad positive verdict rules, label-dependent selection, or deleting coexisting findings. Do not treat matching a category as proof of exploitability. Broader reasoning changes require separate evidence and tests; this iteration favors narrow, justified repairs.

The first frozen live control run exposed a related protocol omission: compiler-confirmed memory location and explicit initialized storage bindings were visible to the model, but no checked counterevidence witness made the `risk_status=not_met` output branch available. The model described these contrary facts while selecting a contradictory positive enum. This candidate is not eligible for a full launch. Add narrowly scoped SWC-109 counterevidence only when every reported write is compiler-bound to memory, or a complete conservative local trace proves its storage reference is already bound. A declaration initializer marker alone cannot prove current binding. Keep ambiguous, mixed, rebound and incomplete traces unresolved, and preserve the positive/unknown choices unless a separately justified existing rule constrains them. Freeze and test the repaired candidate separately; retain both versions' calls and failures.

## Execution and evidence

Preserve active source before edits under `work/elsa-rare-20261110/before-code`, since this workspace has no Git metadata. Work through failing regression tests, minimal implementation, an independent review, and the full project test suite. Retain all rejected variants and their costs.

Prepare real-source small-class cases and vulnerable/protected synthetic controls for fresh inference. Freeze source/config/inputs and validate request capacity and output grammars before inference. Regressions in changed mechanisms must be investigated before a full run. Launch at most one qualified full143 candidate run; retain failures/abstentions in the denominator and all costs. Preserve the robust owned-process supervisor and record-and-continue sample failure behavior. A final evaluator reports regression sets and small-class changes automatically without editing inference results. Full143 may still fail acceptance; report it honestly.

This is development-set improvement, not independent generalization or a new ELSA baseline comparison. Do not run ELSA/Direct arms as an incidental side effect of this repair.

## Verified scope refinements before final inference

The final development cohort retains the original five cases and adds c048/c120, two affected previously-correct contracts, before any final-candidate model calls. The seven-ID manifest and selection reason are frozen in `work/elsa-rare-20261110/reference-cohorts-v3.json`.

Modern free `blockhash(...)` calls need an exact source-site discovery question and an exact-span alignment path. Broad line-only reports retain their earlier scopes. A mixed native warning that also points outside the hash call cannot suppress that exact question; native reports themselves remain intact. A neutral hash/value/comparison/payout trace does not establish attacker control, feasibility, profit, or a verdict. The earlier proposed height-guard bridge was removed before final qualification.

Free builtin identity must distinguish user functions and partial compiler ASTs. Modern ASTs require exact compiler builtin type identity; legacy positives require a tested compiler version and complete, self-contained source/AST coverage with no imports, inheritance or source shadowing. Compiler0.4.25 compatibility is tested with the installed0.4.25 binary before adding it to the same narrow rule.

## Continuation after v4 live diagnosis

V4 controls matched3/5. The initialized-reference case received the correct initializer and a legal refutation branch, but the model reversed the assignment. The randomness case received the dependency card and legal positive branch, but treated the extractor's `unknown` scope markers as unavailable evidence. These are observed interpretation failures; the diagnostics do not establish that any particular wording change will fix them. Identical requests also produced differing compiler claims, so individual successes cannot prove general stability.

The next candidate changes the presentation of proven relations, not labels, verdicts, thresholds or inference settings. For SWC-109, expose a compact relation from the checked initializer's source state path to the exact reference and reported write, only under the existing complete conservative binding proof; memory counterevidence likewise names its exact reference/write. Keep unsupported, ambiguous and rebound cases unchanged. For SWC-120, distinguish the extractor's limited proof scope from the tasks still to be assessed by the model using the full supplied facts. Preserve unknown reachability and economic effect rather than asserting either. No forced positive/negative verdicts, no test-label hints, no changes to unrelated prompts or source indexing.

Retain v4 and its failed outputs. Freeze the new candidate separately, run the same five controls and seven predeclared real probes with the same model settings, and preserve every call. Full143 launch still requires the predeclared gates; final non-regression remains a separate full143 comparison.

## Output contract visibility repair

V5's first three storage controls matched, and initialized-reference refutation now names the correct initializer. However, actual raw replies contain guessed-format prose inside factual observation fields. Read-only tracing confirms the compact output grammar goes to vLLM sampling constraints, not the model messages; those messages say to return a schema object without exposing the full field contract. The model explicitly guesses a different output shape. There is no evidence of transport corruption, and changing the thinking budget is not demonstrated to help.

Before full launch, provide a compact model-visible response contract: the `checks` object keyed by every candidate ID, the required assessment fields with their meanings/types, the distinction between observations and status enums, the shape of missing-evidence requests, and applicable structured loss/reentry claim shapes. Derive any dynamic claim fields from the actual response schema or its existing authoritative builders, to avoid inventing unsupported keys. Keep the actual JSON schema, grammar, parser, evidence facts, citation eligibility, category rules and result scoring unchanged. The description is guidance for expressing an assessment, never evidence or a preselected answer. Avoid embedding the complete enormous enum-expanded output schema; preserve capacity through measured full143 preflight. Model settings and existing control expectations remain unchanged.

V5 controls finish for the record, while its automatic advancement was stopped before any real probes or full inference. Its completed143preflight changed only c112's messages by116inputtokens; all143packets and output grammars were identical to v4. This does not establish v6 capacity or empirical benefit. Freeze and validate the response-contract repair separately before fresh qualification.
