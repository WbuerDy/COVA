# Operation-bound protection: staged generalization plan

> Execute inline using executing-plans and TDD, followed by one fresh final review.

**Goal:** Make protection provenance explicit per reported operation, without expanding candidates or treating citation permission as proof.

**Architecture:** Derive reusable guard/operation relationships from existing compiler-bound function and control paths. Preserve the broad explanatory citation scope; separately exclude protections known to lie on an incompatible branch from a `blocks` claim. After independent review, exclusion authority is limited to101/104/112 properties with invocation-local inputs, no persistent-state reads, no unresolved local aliases, no internal-helper state dependencies and complete metadata. Opposite branches can maintain cross-transaction invariants, so branch separation alone never grants authority. This is the first independently evaluated primitive, not a general path solver.

**Tech stack:** Existing Python, compiler AST, grounded protocol, JSON Schema and XGrammar. No dependencies or new detector service.

**Spec:** User-approved design in the preceding conversation: facts/relationships before candidate expansion, fixed-candidate validation first, then independent discovery and supplement experiments. Keep original two innovations.

## Global constraints

- Model Qwen2.5-14B-Instruct, temperature1, existing server/context/tokenizer; full supported reports and fixed nine-family scorer.
- Preserve immutable caches, all failures, raw histories and all input/output/retry/supplement usage. No full143/ELSA/direct experiment.
- No contract IDs, names, labels or prior verdicts in production decisions. No new pattern-based candidate generation in Stage A.
- User has approved implementation and bounded experiments; no further permission gate. No Git metadata: use before copies and hashes.
- Later candidate expansion and supplement-policy changes are separate stages; do not proceed past a failed semantic gate by weakening it.

## Review focus

- Same spelling is not same guard/call instance; prove exact IDs from compiler-bound facts.
- A guard on an incompatible branch cannot protect this operation, but may still be cited to explain non-protection.
- Guards after an effect may revert the transaction; source order alone must not exclude them.
- Applied modifiers/internal helpers and cross-entry authority/ordering context must retain existing legitimate scope; do not invent interprocedural dominance.
- Loops, recursive calls, unresolved paths and missing metadata cannot gain exclusion/proof authority. Multiple reported operations require explicit per-operation associations; their union is not proof that all are protected.

## Tasks

- [x] Add compiled semantic tests to `tests/test_operation_protection_bindings.py`: same/opposite branches, renamed identifiers, valid after-call rollback, modifiers/helpers, loops and incomplete metadata. Show the false protection claim accepted before repair (RED).
- [x] Modify existing `evidence_grounding.py`, `evidence_grounded.py` and metadata retention in `evidence_authority.py`: source-derived operation/guard relationship table and consistent blocking-citation filtering in render/schema/grammar/parser. No verdict forced by an absent guard. GREEN focused tests; independent review's state-invariant/callback counterexamples now explicitly retain citation permission.
- [x] Run complete test suite and one independent whole-change review. Review found a cross-invocation invariant flaw; four compiled counterexamples failed before the conservative repair. Final focused12 and full996 tests pass. Reviewer did not independently rerun the final patched suite; parent verified it. Preserve conservative limitations.
- [x] Freeze identical sources/candidates/config for before/after. Run predeclared multi-category semantic pairs with repeated temperature1 calls; keep all costs. Initial control gate failed: both arms10/12, treatment has two incorrect arithmetic reports. Failure remains recorded and blocks development expansion.
- [x] Validate the fixed development subset by offline historical transport replay. Before model calls, preflight proved all8 development request plans identical; paying for new random generations would not measure this change. Four sources/seven historical observations replay identically under each arm,35 historical responses consumed per arm, zero new model calls. No new real-data metric improvement is claimed.
- [x] Record outcome and next independent stage in work/operation-protection-binding-20261105/analysis.txt. First study10/12 vs10/12; arithmetic-evidence diagnostic12/12 vs10/12. Both treatment gates failed; no expansion.49 total new calls,141623 tokens. Real historical replay unchanged. Full roadmap remains unaccepted until semantic, independent-source and separate candidate/supplement validations pass.

## Post-error diagnostic ruling

All143 original records contain arithmetic_confirmation artifacts, but these new property-scoped controls omitted them. The existing worker proves the safe subtraction case and leaves the unsafe case not_proven. A separate frozen study adds these exact artifacts to both arms, using the same six sources, candidate sets, code snapshots, expected outcomes and temperature1. It repeats12 observations per arm, retains the first failed study unchanged, and does not open a new development/model run. Changes between these two studies measure evidence availability, not the production code treatment. No fallback semantic failure or overall acceptance requirement is waived.
