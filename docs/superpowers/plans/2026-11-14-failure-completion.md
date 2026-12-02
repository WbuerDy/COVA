# Failure Context and Predicate Completion Implementation Plan

> **For agentic workers:** Execute the already authorized next step with isolated file ownership, TDD and independent final review. Use executing-plans for root integration. This workspace has no Git metadata; retain immutable snapshots, tests and manifests instead of commits.

**Goal:** Constrain inherited caller/modifier preconditions for c022 and remove the proven nondecisive protection-side predicate query gap for c059/C14.

**Architecture:** Two narrow source/AST producers certify complete invocation structure and predicate-only return usage. Project observations into existing permitted evidence IDs; independently replay the relations before restricting blocking witnesses or protection-side gap options. Neither certificate supplies a vulnerability verdict by itself.

**Tech Stack:** Existing Python evidence protocol, local Solidity compilers, unittest, frozen 14B verifier, offline95 and two-seed fixed21 pilot.

**Spec:** `../specs/2026-11-14-balanced-evidence-training-design.md` §1.1 and the next-step description in `work/failure-continuation-20261114/report.txt`, explicitly continued by the user.

## Global Constraints

- No training or full143 run. Preserve prior source gold, artifacts and original candidate identities.
- Retain unknown for unsupported inheritance, ambiguous dispatch, incomplete AST, repeated execution or missing candidate-owned context.
- No source-order-only pruning, model-reason keyword verdict rewrite, or speculative proof from absence of visible facts.
- Schema and rich-assessment validation enforce the same side-specific relation before accepted requests enter supplementation. The historical supplement adapter carries only kind/evidence_id, so its side-free capability list retains a query still open for risk; it does not independently certify assessment relevance.
- Candidate21/two-seed pilot and actual3/all47 pipeline are separate experiments; offline95 changes are not model corrections.

## Review Focus

- Overridden methods/modifiers, multiple bases, truncated contract/member/header AST or an omitted caller cannot gain a completeness certificate.
- Repeated calls/placeholders, recursion, post-call checks and modifier suffixes retain possible failure handling.
- Dynamic self-dispatch, ABI selector collisions and escaped function references remain conservative.
- A stored/helper return used later, nested/repeated query or stateful helper cannot close a predicate-only gap.
- Missing inventory/permission, deferred second report and mixed operation candidates cannot borrow another operation's certificate.

### Task 1: Inherited invocation context producer

Owner: inherited_failure_producer.
Files: create `contract_evidence/compiler_failure_context.py`, `tests/test_compiler_failure_context.py`.

Interface: `analyze_failure_contexts(source, index) -> list[dict]`. Each raw row binds `operation_ast_id`, `function_ast_id`, `context_shape='single_base_terminal_callers'`, `scope_functions` operation inventories, all `callers` with exact call/function/target/precondition/prefix-effect identities, all modifier invocation/definition/placeholder identities, target preconditions and native argument constituent operations.

- [x] Compile a c022-shaped inherited source and reproduce absent certificate; preserve RED log.
- [x] Certify complete single-base/no-override source, terminal once caller chains, prefix-only single-placeholder modifiers and exact selector dispatch. Leave old private-return producer unchanged.
- [x] Test c022 and negative controls from Review Focus; preserve GREEN and raw actual-source trace.

### Task 2: Predicate-only completion producer and consumer

Owner: predicate_gap_certificate.
Files: create `contract_evidence/compiler_predicate_completion.py`, `contract_evidence/evidence_predicate_completion.py`, focused predicate completion tests.

Producer: `analyze_predicate_completions(source,index)` rows bind entry/query/helper/require/reported operation, helper returns and modifiers. Shapes: `flat_nonrepeating_body`, `direct_predicate_only_return`, `pure_scalar_return`.
Projected operation field: `predicate_completions` list containing backend/scope, entry/query/helper/predicate IDs, complete operation inventories, helper return IDs and modifier application/definition/inventory rows.
Consumer: `validate_completions(operation,facts)` raises for malformed traces; `completed_predicate_relations(packet,candidate)` independently checks relations and returns exact `closed_gaps` with `affects='protection'`.

- [x] Reproduce c059/C14's D19 protection gap; add pure predicate positive and later/stored/repeated/stateful/suffix/unknown-dispatch negatives.
- [x] Implement exact source/AST producer and independent packet replay; risk-side options and all other gaps remain available.
- [x] Verify actual c059 trace, packet tampering, missing inventory and candidate permissions.

### Task 3: Projection and protocol integration

Owner: root.
Files: new `evidence_failure_context.py`, `evidence_completion_projection.py`; modify `evidence_packet.py`, `evidence_groups.py`, `evidence_grounding.py`, `evidence_grounded.py`, `evidence_failure_scope.py` only if necessary; add `tests/test_failure_context_protocol.py`, `tests/test_predicate_completion_protocol.py`.

Interfaces: map raw producers through existing `_Mapping` without allocating IDs or expanding candidate permissions. Failure context validates/replays complete caller and modifier inventories; supplies verified context scope and per-operation exclusions. Predicate completion closes only explicitly returned protection-side options. All references are retained through grouping without becoming citation permissions.

- [x] Reproduce acceptance of the actual c022 false refutation before implementing; require generation schema and parser to reject it after verified context.
- [x] Map typed certificates and independently replay structural relationships; preserve real post-failure checks and unknown contexts.
- [x] Expose the exact relation in prompts and apply protection-only gap filtering before rich assessments are accepted and requests passed to supplementation.
- [x] Test real cases, altered traces, grouping, missing/deferred facts and mixed candidates; update the old c022 conservative test to cover absent new certificate explicitly.

### Task 4: Independent review and verification

Owner: root; completion_validation owns offline/pilot drivers under the new work directory.

- [x] Freeze all prior artifacts, prepare drivers using previous final-v2 as immediate baseline and original gold/identities.
- [x] Independent review; reproduce and fix material findings; run full unittest suite after production code stabilizes.
- [x] Freeze current code, replay95 offline, verify original913 candidates/253 truth-family identities and check unexpected changes.
- [x] Execute same fixed21/two-seed pilot, reusing only byte-identical seeded requests with provenance; report remaining unknowns and regressions.
- [x] Execute original actual3/all47 supplementary pipelines and compare with previous actual results, including unfinished records and raw failures.
- [x] Publish evidence, metrics, remaining limitations and explicit full-run gate. Keep full-run false if quality requirements remain unmet.
