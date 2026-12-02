# Bounded neural candidate recall implementation plan

> **For agentic workers:** use subagent-driven-development for disjoint tasks and fresh review; root owns shared interfaces, GPU scheduling, immutable experiments and final verification.

**Goal:** Remove query-capacity and source-representation bottlenecks, improve externally supervised selection, and measure whether fixed-policy SmartBugs complete atomic coverage reaches 199/221.

**Architecture:** Preserve native alignment and original neural queries/signals. Add sealed source-owned target groups, optional source pages, and bounded diverse extra proposals. Improve external-native supervision separately; no static votes or benchmark labels enter training.

**Tech stack:** Python, existing solc/AST/DFG modules, local Qwen2.5-Coder-3B bf16/PEFT, unittest; cached Slither/SmartCheck.

**Spec:** `docs/superpowers/specs/2026-11-17-neural-recall90-design.md`.

## Global constraints

- No Git initialization, commits or worktree deletion; this checkout has no Git metadata. Snapshot and hash the shared source instead.
- Existing 2,460 test IDs, fixtures, native observations and historical artifacts remain intact. The user already authorizes implementation; no additional plan approval pause is needed.
- Original pair wire and default APIs remain compatible. Immutable AST/source bindings, same-sink/k3 evidence, native partitions and zero neural votes remain mandatory.
- Only external train/validation groups select models/budgets. Fixed atomic geometry and denominator; original candidates and primary signals never removed.
- Root alone schedules GPU work. Independent disjoint implementation tasks may run in parallel under explicit developer delegation instructions.

## Review focus

- Sidecar spoofing or byte/character confusion cannot create an AST coordinate or diversity group.
- Nested expressions/alternate SWCs on one statement cannot masquerade as distinct targets.
- Coarse source fanout and source gaps cannot claim native function ownership or tool silence.
- Failure/abstention/caps cannot discard an original proposal or silently omit an outcome.
- Public ambiguous annotations and real style rules cannot become invented native positive/negative labels.

## Task 1 — source groups, pages and pool integration

Files: create `contract_evidence/collection/neural_target_groups.py`, `neural_query_pages.py`; modify only optional hooks in `collection/neural_candidates.py` and `collection/candidates.py`; add focused collection tests.

Interfaces: implement exact source-group/page APIs from the spec. Per-query sidecar maps every allowed AST to `{group_id, eligible, reason, boundary}` and binds query/source/compiler/coordinate identity plus integrity. Page builder includes unchanged original queries and additive `page_audit`. Hook accepts `paging_options=None` default.

- [x] Write RED real-compiler tests for nested-group dedup, UTF-8 byte/char inputs, omitted legal operation paging, source-gap provenance, source-only coarse fanout, no silence/edge invention and unchanged legacy query IDs/default pools.
- [x] Implement source-owned grouping/paging with explicit limits/rejection reasons; parent report union and group representatives are deterministic.
- [x] Run focused regression suite and source/pool invariants; record RED/GREEN and stable interface before task review.

## Task 2 — bounded multi-proposal runtime

Files: create `contract_evidence/runtime/neural_proposal_inference.py`; add runtime tests. Reuse existing pair schema, loader, tokenizer and actual greedy constrained generator; avoid changing the old inference API.

Interfaces: implement exact `infer_candidate_proposals`/inventory validator from spec, consuming Task 1 sidecars. Return original four-field wires plus separate complete round outcomes. Primary reuse must prove complete query/model/artifact identity; external orchestration owns prior seal verification.

- [x] Write RED tests for primary retention, three extra distinct atomic targets, nested/same-SWC duplication, null/exhaustion, stale sidecars, unsupported/context targets, incomplete primary inventory, EOS/padding and OOM/failure accounting.
- [x] Implement lazy masked response tries, bounded token cache, actual same-prompt extra rounds and no silent token truncation.
- [x] Run focused tests and a real model smoke only when root schedules GPU; freeze runtime after review.

## Task 3 — external native data and decision objective

Files: create `contract_evidence/data/neural_native_supervision.py`, `scripts/data/prepare_neural_native_data.py`, `contract_evidence/learning/neural_decision_training.py`, `scripts/training/train_neural_candidate_recall.py`; add additive data/learning tests. Do not modify the original corpus/adapter.

Interfaces: collector builds an explicit immutable 271-source train/validation allowlist from v2 rows/compiler caches without opening old test rows or ELSA collections; native observations retain raw source/tool/compiler hashes. New corpus retains compatible pair queries plus verified positive sets, source groups and quality. Decision encoder/collator provides allowed trie choices and actual branch positions for a custom loss. Trainer uses the existing fresh adapter identity protocol with new manifest/objective metadata, fresh base, external recall checkpoint selection and no benchmark reads.

- [x] Write RED tests for source allowlists, old test/ELSA exclusion, exact dependency binding, stale caches, rule/annotation incompatibility, unknown peers, positive grouping and decision-token loss/gradients.
- [x] Collect actual public Slither/SmartCheck outputs under new directories; report yield before training. Build only defensible supervision; retain audit rejections.
- [x] Run tokenizer/source preflight and focused tests. Root schedules a fresh-base training run only after review and measured usable yield.

## Task 4 — frozen policy selection and candidate-only experiment (root)

Files: new `scripts/experiments/run_neural_recall_ablation.py` and small reusable evaluation helpers only as needed; operational orchestration/audit scripts live under the new work directory.

- [x] Snapshot source/tests/requirements and all previous outputs before edits; confirm baseline source hash and 2,460 cases.
- [x] Review task implementations with source-hash diff packages, fix actual blockers and verify cross-task signatures.
- [x] Select/report extra-proposal budget on external validation only, seal policy before new SmartBugs inference. Retain old original queries/signals unchanged; verify model adapter identities.
- [x] Generate and freeze source-only pages/sidecars and all model/pool/atomic geometry arms; report caps and exact provenance, no annotation reads in generation.
- [x] Score the fixed complete atomic metric and separately legacy overlap, all 143 cases/221 mapped sites plus one unmapped, comparing baseline/extra proposals/pages/new training. Never overwrite an old result or lower the metric standard.
- [x] Run full final suite and immutable input/history/native/static-vote checks. Print achieved counts, loss/selection metrics, remaining gaps and whether 199/221 was reached; do not claim success from candidate count alone.

Final result: 201/221 complete atomic coverage (90.95%); 2,560 tests, zero failures/errors and three unchanged fixture skips. Existing adapter retained. Native-data training gate failed (six validation targets across three groups), so no new optimizer step was run. Source-coverage recovery and its separately frozen external guard are documented in 2026-11-17-source-coverage-recovery.md.
