# SmartBugs correctness improvement toward 130/143

The user asks to modify the method based on the completed 27B experiment and reach at least 130 correct out of the same 143 contracts. This is an empirical acceptance target, not a promised result. Current baseline is 87 correct, macro P/R/F1 51.92/42.27/42.57. Earlier authorization explicitly permits implementation and experiments without another confirmation.

Keep the original records, single principal-family scoring, nine-class vocabulary, model Qwen3.6-27B-FP8 and temperature 1. Preserve all 143 in the denominator, raw responses, actual token costs, failed/incomplete rows and old frozen runs. No truth, IDs, filenames, benchmark-specific label priorities, historical predictions or answer lookup may enter inference. The 143 already examined records are development data; hitting the target does not establish held-out generalization.

Keep typed evidence and existing risk/protection reasoning as the method. Candidate discovery generates neutral source-grounded questions, not verdicts. Do not relax native identity, citation, schema, token or transport validation to turn failures into positives. Do not blindly turn on every category for every statement. Any new semantic rule must distinguish a vulnerable example from a nearby protected variant.

Repair the observed failures at their causal layers:

* Protocol: candidate-context request anchors must remain valid when a different group expands or reorders evidence. Deferred context must not remove a locally proved refutation while permitting equally local support; unresolved context must remain explicit when actually decisive.
* Discovery: add precise, bounded investigation of state-growth loops, allowance replacement ordering, and historical native mechanisms missing from the source questions. Preserve source identity, category limits, distinct tools and neutral polarity. Existing safe patterns must remain questions rather than automatic supported findings.
* Adjudication and principal selection: explain native category mechanisms and prioritize demonstrated failure, path applicability and reachable trigger over hypothetical uint256 extremes or the mere presence of conditional_risk. Preserve original checks; never change verdicts by matching prose keywords or selecting the known truth.

First obtain deterministic regression evidence and source-level coverage changes, then a fresh small live development panel with vulnerable/protected controls. Separate these results from the full 143 benchmark. Freeze reviewed code and run all 143 after regression and live protocol qualification; report the actual correct count against 130. If below target, preserve failures and analyze the next concrete mechanism before another change. No repeated full runs on unchanged code or arbitrary seed search.

Workspace is not a Git repository. `work/accuracy130-20261109/before-code` and `before-source.json` replace a branch baseline. Work and review diffs remain local; historical experiment snapshots are immutable. Implementation choices not specified by the user are ours and recorded in the ledger.
