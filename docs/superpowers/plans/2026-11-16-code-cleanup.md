# Evidence code cleanup

> Use subagent-driven-development for one batched mechanical edit and independent review. No Git metadata exists: archive originals and preserve the workspace.

**Goal:** Delete confirmed unused bindings, dead computations and a stale constant while preserving ELSA detection, evidence verification, public-data import, training and historical replay behavior.

**Architecture:** Keep current module boundaries and public/compatibility entrypoints. Remove only the audited allowlist; retain live reexports and version-specific implementations. Source backup and before/after hashes replace Git rollback/diffs.

**Tech Stack:** Existing Python package, unittest and CLI help checks.

**Spec:** User's explicit request to organize code and delete unrelated redundancy; this plan defines the audited small-change scope.

## Constraints

- Modify only nine listed source files; root owns documentation/manifest changes.
- No data, fixtures, models, ELSA-main, frozen code, historical run or service changes. No GPU/model calls, new dependencies or experiments.
- Keep CLI behavior, protocols, rewards and test assertions. No new tests for mechanical unused-code removal; exercise existing relevant tests and the full suite.
- Preserve `evidence_completion_training.grpo_loss`, legacy `_support_ids`, v3/v4 replay providers, compatibility execution.py and data-preparation entrypoints.
- Before mutation, retain `work/code-cleanup-20261116/original-files.tar.gz` and before.json. Do not delete this evidence or other workspaces.
- No commit, worktree creation, Git initialization or broad cleanup commands.

## Audited removals

1. `contract_evidence/evidence_reasoning.py`: unused `json` import.
2. `contract_evidence/workflow.py`: unused local `RULES` import; retain `page_catalog`.
3. `contract_evidence/small_model_public_sft.py`: unused `local_tokenizer_identity` import and unused `clean=strip_comments(raw)` computation; retain every used strip_comments call.
4. `contract_evidence/small_model_data.py`: unused `DEFAULT_LABELS` import.
5. `contract_evidence/evidence_grounding.py`: unused facts dictionary immediately recomputed by bindings; retain the actual bindings computation.
6. `scripts/train_evidence_completion.py`: unused `validated_reward` import.
7. `scripts/train_small_candidate.py`: unused `os` and `sha256` imports.
8. `scripts/run_three_way_experiment.py`: unused `Counter` import.
9. `scripts/run_smartbugs_evidence.py`: unused `dumps` import and unused `COUNT=143`; retain DATASETS counts and schema operations.

## Review focus

- An apparently unused import may be a consumed reexport or test patch target: only delete the names above after verifying callers.
- Legacy replay modules differ intentionally; no broad unification or file deletion.
- Removed computations must have no mutation, validation, or I/O side effects required by subsequent code.
- Retained validation, current RL entrypoints and public-data ingestion remain runnable.
- Historical code/receipt hashes remain identical; current source diverging from frozen snapshots is expected and explicitly recorded.

## Tasks

- [x] Three independent read-only dependency/AST audits; no safe whole-file deletion found.
- [x] Archive originals and inventory active source/protected receipts.
- [x] One implementer applies only 12 audited removals, verifies focused existing tests and relevant CLI help, creates immutable diff/hash/report artifacts.
- [x] Independent specification and quality review; address material findings.
- [x] Root runs one fresh full CPU suite; verifies edit allowlist, preserved tests/protected hashes and backup recoverability.
- [x] Record cleanup in existing manifest/README; direct final reporting follows factual review.

Completed verification:2011 tests in369.604s,exit0,0failures,3existing skips. Independent source review SPEC/QUALITYPASS. Only9allowlistedsourcefiles changed;305otheractivefiles,16fixtures,313frozencodefiles and10protectedreceipts unchanged. Alloriginalsrecoverable. Existingcleanupmanifest historical fields preserved withoneaddendum;after.json binds actualcounts/testevidence/backup. No wholefile deletion,modelAPI/GPUexperiment/dependency/servicechange.
