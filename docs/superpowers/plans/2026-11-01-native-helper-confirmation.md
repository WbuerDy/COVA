# Native helper confirmation implementation plan

> **For agentic workers:** Use executing-plans inline, test-driven-development, and one fresh whole-change review before freezing model controls.

**Goal:** Resolve statically bound boolean helper calls when checking whether a reported low-level failure must revert, then run the unchanged26 semantic controls.

**Architecture:** Extend the existing Slither worker with bounded call frames, bind actual IR arguments to formal parameters, follow returns back to caller continuations, and require all modeled paths to revert before granting a blocking proof. Export compact counterfactual predicate values with anonymous guard references, so a known helper result is not mistaken for a missing callee. Preserve source/report/operation binding and all unknown outcomes.

**Tech Stack:** Existing Python3.12 host / Python3.10 Slither0.11.5 / explicit solc0.4.24,0.4.26,0.5.17; existing14B/96K inference service.

**Spec:** User-approved next-step description in conversation; docs/reference-static-confirmation.md supplies existing artifact/proof boundaries.

## Global constraints

- Keep source, names, hashes and CFG ranges local. Only fixed-vocabulary evidence and IDs reach the model.
- No truth/sample identity/detector vote selects outcomes. Native status not_proven is not a vulnerability verdict.
- Freeze and retain original26 inputs/labels/expectations; enrich only with native artifacts using source/compiler data, never expected labels.
- Modifier execution, inheritance-dependent/dynamic dispatch, recursion, loops, state/reference writes and external helper effects remain unknown. Maximum call depth8 and shared256-step default budget.
- Source and exact direct report coordinates must match before promoting any operation proof to a candidate proof.
- Per-record model allowance50000 tokens, global250000 tokens,4096 output,98304 context,temperature0,seed42. Refuse new record if remaining budget cannot fund its full allowance; unknown usage stops.
- No143/follow-up datasets or queue restarts. Existing26 comparisons are development controls, not dataset F1. Historical15/26 predates both native modules, so model gains cannot be attributed to helpers alone.
- No Git repository: preserve before/after snapshots, hashes, diff and logs. User has authorized inline implementation and bounded comparison without further confirmation.

## Review focus

- Helper return must resume the caller; an early successful return must not be counted as transaction abort.
- Arguments, named arguments (already reordered by Slither), overloads, overwritten locals and named/default returns must retain actual semantics.
- Unknown branches must be explored universally, with shared budget and call-stack recursion guard.
- Private/static binding must not silently choose an inherited/virtual/dynamic target or ignore side effects.
- Predicate values must bind exact native guard coordinates and the failure assumption; incomplete/unknown analysis must not remove a decisive gap or establish safety.

## Task1 — Real IR interprocedural execution

Files: scripts/slither_failure_worker.py; tests/test_native_helpers.py; update the obsolete unsupported-helper expectation in tests/test_static_confirmation.py.

- [x] Write compiler-backed tests for identity/negation/constant returns, overwrite, reordered named arguments, nested helpers, guarded/void helpers, branches, named/default return, early return, and caller continuation.
- [x] Observe old worker fail on cases that should now be proved; preserve RED log.
- [x] Implement bounded call frames; accept only concretely resolved same-contract internal/private helpers with boolean scalar parameters and at most one boolean return. Decline unsupported scope/IR conservatively.
- [x] Verify unknown cases: recursion, function-pointer calls, modifiers, inheritance-dependent dispatch, external calls, state writes, loops, budget/depth. Run focused tests GREEN.

## Task2 — Compact predicate facts and gap consistency

Files: contract_evidence/static_confirmation.py; evidence_packet.py; evidence_grounded.py; tests/test_native_helpers.py.

- [x] Add failing tests for native guard values mapping to anonymous IDs without source leakage and for known true helper results not generating missing-call-target requests.
- [x] Export boolean/unknown guard observations from the worker; only source/worker-bound artifacts with exact spans can attach predicate_values to failure_check. Keep full native witnesses in audit.
- [x] Prune only condition call-target gaps resolved under a complete native failure-continuation analysis, retaining unknown or unrelated gaps. Do not force supported from not_proven.
- [x] Test duplicate/mismatched/partial mappings, branches, focus/supplement/replay and parser/schema consistency. Run full suite and native-vocabulary preflight. Final suite: 696 tests; both26 preflights passed. Model controls exposed a remaining proof-citation schema/parser mismatch, recorded below.

## Task3 — Review, freeze and bounded26 comparison

Artifacts: work/smartbugs-helpers-20261101/{before,progress.md,changes.diff,review.txt,controls-native-helpers,...}.

- [x] Fresh independent whole-change review; no material findings. Later entry-point forwarding and model-revealed scope fixes received RED/GREEN and full-suite verification, not a second independent review.
- [x] Compare source-based native outcomes with the previous worker locally; preserve source/labels/expectations unchanged and all unavailable analyses.
- [x] Freeze code (including worker), enriched inputs, service/config/tokenizer identity and all26 native-vocabulary schemas before any request.
- [x] Execute bounded26 comparisons, persist all requests/responses/usage, no automatic dataset follow-up. First14/26 failed acceptance; after the documented protocol scope correction, one final26 verification yielded19/26. Both runs together consumed177761 tokens, within the original250000 cap.
- [x] Report safe/vulnerable/unknown groups, paired regressions/recoveries and all token costs. See work/smartbugs-helpers-20261101/RESULTS.txt and comparison-final.json. Dataset queues stay stopped; no third model batch.

## Acceptance outcome

Helper execution and anonymous projection have local compiler-backed coverage; both target helper controls now match their expected verdicts. Historical15/26 → final19/26 is expected-result matching, not complete semantic acceptance or dataset F1. Final groups: safe2/9, vulnerable15/15, unknown2/2; no matched-result regressions against the historical baseline. Seven safe controls remain unresolved, and some matched records still contain incomplete or contradictory prose.

Next priorities, not implemented in this slice: align proof citation and conditional-risk output schemas with parser requirements; then verify actual modifier/state binding and arithmetic guard applicability. Preserve existing rejection gates rather than counting rejected responses as successful predictions.
