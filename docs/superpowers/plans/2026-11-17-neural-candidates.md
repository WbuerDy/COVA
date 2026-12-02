# Neural Candidates Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development or executing-plans. Checklist steps are executable without another approval gate; the user already requested the concrete training/integration/experiment work.

**Goal:** Train a new public-data 3B AST-pointer proposer and integrate its uncertain hypotheses without changing static evidence or losing the candidate pool.

**Architecture:** Shared CPU schema/query construction; separate public corpus and GPU training; constrained local inference; additive witnessed pool overlay. Native partitions remain immutable.

**Tech Stack:** Python/unittest, cached solc, transformers5.19/peft0.21/torch2.13, Qwen2.5-Coder3B LoRA.

**Spec:** `docs/superpowers/specs/2026-11-17-neural-candidates-design.md`

## Global Constraints

No ELSA training sources or evaluation truth in inference. Neural signals have zero static votes. Real AST whitelist IDs only; no invented references or edges. Native pool/archive/coordinate retention. Fresh adapter; GPU training explicitly authorized. Previous datasets/history/fixtures remain immutable. Full suite after stable code; root owns corpus comparison and final checks. No Git metadata exists, so archive/hash diffs replace Git; preserve rollback/audit artifacts.

## Review Focus

- Unknown native reports cannot acquire a static SWC vote through a neural guess (Task1).
- Same-model repetition and neural bridges cannot merge native partitions or fabricate consensus (Task1).
- Dataset family/ancestor/clone overlap, comment/name leakage and weak-label misrepresentation (Task2).
- Dynamic AST integer tokenization, paired nulls, multiple batch padding widths and adapter identity (Task3).
- Timeout/failed/unlocated report boundaries cannot be called strict silence; no-target is outside this experiment (Tasks1/4).

### Task1: AST protocol, source-only queries, witnessed unified pool

Files: create `learning/neural_anchor_schema.py`, `collection/neural_candidates.py`; modify `collection/candidates.py` only for optional `neural_signals` hook, `semantic_alignment.py` only defensive exclusion of neural origins/runs. Add tests in learning/collection.

Interfaces:

- `anchor_messages(query)` returns two source-only chat messages.
- `parse_anchor_prediction(text, query)` returns `{valid, proposal, error}`; proposal is null or `{swc_id, ast_node_id}`.
- `response_options(query)` returns exact allowed canonical JSON strings for every pair and paired nulls.
- `encode_anchor_training_row(row, tokenizer, max_length)` validates messages/target/whitelist and returns assistant-masked input IDs/labels.
- `build_neural_queries(record, aligned, *, max_nodes=24, max_code_chars=6500)` returns `{queries, audit}`. query has `id`, `task` (map_report/propose_blind_spot), `tool`, `rule_id`, `description`, `code`, `allowed_swc_ids`, `allowed_nodes`, and private `file`, `snapshot_id`, `scope_ast_id`, `parent_report_ids`, `bindings` map keyed by actual AST integer as string. Each public allowed node has `ast_node_id`, `kind`, `code`, `sink_kind`, `context_only`. Bindings contain actual file/snapshot/start/end/kind/function_ast_id/graph_node_id. Public messages exclude private provenance/targets.
- `augment_candidate_pool(record, aligned, signals, *, query_options=None)` returns `{entries, signals, rejected, audit}`. Signal wire is exactly query_id/query_sha256/model_identity/raw_response. Rebuild query membership and bindings with validated query_options; parse the raw answer independently. Entries preserve native group IDs and add unmatched neural IDs. Native categories/provenance/partitions never rewritten. Category-qualified native vote vectors are immutable under augmentation. `align_candidates` optional hook accepts neural_signals and neural_query_options; absent hook preserves legacy callers.

- [ ] RED: ID/type/source spoof, mixed null, hidden-target prompt, unknown-SWC vote laundering, bridge/repeated-model, strict silence failure, candidate/archive retention.
- [ ] Implement source-owned node inventory and bounded query builder, no model imports. Source/AST-coordinate validation independent of language output; unsupported cases remain explicit native gaps.
- [ ] Implement additive pool and optional align hook. Reuse actual `find_dependency_path` and existing SWC compatibility; no geometric/lexical distance edges.
- [ ] GREEN: focused protocol/pool/integration regressions; independent task review.

### Task2: Public corpus and actual fresh LoRA fine-tune

Files: new `data/neural_anchor_corpus.py`, `scripts/data/prepare_neural_anchor_data.py`, `scripts/training/train_neural_anchors.py`, and tests. New corpus/output directories only.

Consumes Task1 query/encoder APIs. Input external raw sources/provenance and source-bound public labels, not existing ELSA records or old adapter. Use existing compiler preparation and clone utilities. Historic SWC snapshot already acquired; public SFT/FORGE may add explicitly tagged weak examples after exclusion and full-source AST compilation. When practical collect Slither/SmartCheck native training reports on external sources, retaining native rule/description/source provenance. Annotation-proxy rows are separately labeled. Do not call unannotated code safe or fabricate a native warning.

- [ ] RED: ELSA original/transformed/ancestor rejection; train/val source clone grouping; impossible AST target rejection; weak/strong provenance retained; prompt annotation leakage; unlabelled-not-safe controls.
- [ ] Build source-only query windows before assigning external annotation targets. Choose unique source-corroborated AST targets; ambiguous ungrounded labels are skipped/audited. Record exclusions, compiler failures and actual tokenizer lengths, quality counts and external validation grouping.
- [ ] Implement fresh bf16 LoRA trainer using generic masking/padding/model provenance utilities and current Trainer signatures. Training opens train/validation only, logs actual steps/loss/grad norm and saves adapter/tokenizer identity/checkpoints.
- [ ] GREEN: CPU preprocessing tests and real tokenizer preflight, then run GPU SFT from untuned base. Never substitute simulated optimizer steps. Select using external validation only. Independent task review.

### Task3: Whitelist-constrained inference and candidate experiment driver

Files: new `runtime/neural_anchor_inference.py`, `scripts/experiments/run_neural_candidate_ablation.py`, optional `evaluations/neural_candidate_validation.py`; additive tests.

Consumes Task1 APIs and Task2 adapter identity. Local transformers inference creates the exact JSON token trie via tokenizer.encode of response_options and EOS. Left-pad batches, explicit generation offset and deterministic decoding; no remote server. Batch OOM may retry smaller with logged counts, no silent omission.

- [ ] RED: invalid AST cannot decode; EOS/empty prefix/batched left padding; null/extra fields; source/input hash mismatch and incomplete prediction inventories; no annotation access before sealed outputs.
- [ ] Implement base/adapted inference with manifest/prompt/output hashes, query/model identity, decoding errors/abstentions. Tiny real base smoke is root-owned or coordinated so only one GPU job runs.
- [ ] Implement candidate-only three-arm runner. Cache static generation once before truth, freeze source-only queries and model predictions, then unified pools. Evaluate final annotated coverage separately from source-only validation. Reuse raw 3-tool baseline as reference, not optimization data.
- [ ] GREEN: focused tests; independent task review. Root runs actual untuned/fine-tuned inference after training.

### Task4: Full verification and honest result reporting

- [ ] Freeze current source and finish full unittest suite, retaining all2399 original IDs/fixtures. Report intentional narrow migrations explicitly.
- [ ] Run identical143 cached cases through native-only, native+base3B, native+SFT3B pools. All native IDs/archives/coordinates retained, native votes invariant, every merge has a real graph witness, all model targets whitelist/source valid.
- [ ] Seal all outputs before loading annotation sidecar. Report pool counts, unique new sink/hypothesis counts, core/atomic/slice/function-scope coverage where defined, external heldout pointer/category accuracy, losses and abstentions/rejections. Count all test cases including tool timeouts.
- [ ] Independent whole-change review and input/history/hash preservation checks. Print results in chat, not a full vulnerability experiment or a claim that more candidates means more true vulnerabilities.
