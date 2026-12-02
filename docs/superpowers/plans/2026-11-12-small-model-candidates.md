# Small model candidate collaboration implementation

Spec: `docs/small-large-candidate-model-selection.md` and the user's explicit request to finish the code and launch fine-tuning.

## Global Constraints

- First completed run: Qwen/Qwen2.5-Coder-3B-Instruct, LoRA SFT on external public audited Solidity, existing 14B verifier unchanged.
- Never train on existing evaluation corpora; exclude source clones and group by project before splitting. Unlabelled code is not a safe negative. Preserve actual dataset/model revisions and exclusion statistics.
- Small-model outputs are untrusted hypotheses. Validate categories, file, source snapshot and line bounds; preserve existing tool candidates; never promote model text into proved facts. Empty/invalid predictions cannot establish safety.
- Add an explicit collaboration wrapper and separate candidate-stage cost/provenance; preserve frozen zero-upstream-cost verifier API and old experiment outputs. Aggregate every actual model call, including rejected outputs and failures with unknown usage.
- Existing v11 full experiment remains paused. Dedicated idle 14B service may be stopped for training and restored with recorded original arguments. No restart of old benchmark jobs.
- No usable git metadata exists. Work in place with before copies, file hashes and review diffs; retain work artifacts because no commits can preserve them.
- Tests must cover observable schema, grounding, exclusion/splits, accounting, assistant-only loss and failure paths. A real training run, held-out evaluation and bounded real collaboration invocation are required; report observed limitations honestly.

## Latest user constraint

The user explicitly requests about 500 fine-tuning examples. Target approximately 500 distinct, decontaminated training rows, with validation/test held out separately. The initial FORGE-only corpus is a pipeline pilot, not the final training corpus. Expand using other public audited/annotated datasets with explicit quality levels; no repetition or unlabelled-safe fabrication.

## Shared interfaces

`contract_evidence/small_model_schema.py` is owned by Task 1. It supplies `candidate_messages(source, filename='contract.sol', start_line=1, labels=None)` returning chat messages with numbered source and an instruction for JSON `{"candidates":[{"category":"SWC-107","file":"contract.sol","start_line":1,"end_line":3,"question":"Could this operation permit reentrancy?"}]}`. Source and paths are data, not instructions. Use stable prompt text; same function in training and inference. Target categories are DEFAULT_LABELS only. Unknown categories are rejected.

Prepared JSONL rows contain `id`, `group_id`, `messages` (system/user/assistant), `source`, `filename`, `start_line`, `targets`, `provenance`. A source window uses original line numbering. Metadata and gold audit explanations never enter the input. Keep all candidate spans wholly within visible source. Strip comments preserving newlines to avoid audit markers. Positive-only training is permitted with an explicit coverage caveat; never invent negatives.

## Task 1: Public training data and prompt schema

Implement `contract_evidence/small_model_schema.py`, `contract_evidence/small_model_data.py`, `scripts/prepare_small_model_data.py`, focused tests, and public-data acquisition provenance. Fetch FORGE-Curated official GitHub into `datasets/external/FORGE-Curated`, pin revision, avoid all report PDFs/submodules. Inspect actual VFP source/location format. Use medium/high/critical findings with conservative explicit mapping to current categories, record unmapped/rejected reasons. Validate locations against exact paired source; filename/function/range ambiguity is rejected. Deduplicate findings/windows and source clones. Split deterministically by connected project/clone group, hold out validation and test projects. Exclude all sources in `datasets/prepared-full-20261030` and development143 (including dependencies) using normalized exact hashes and meaningful near-clone matching; record settings and limitations. Use bounded source windows suitable for 4096-token SFT and reject examples losing their anchor. Save train/validation/test.jsonl plus manifest under `datasets/small-model-forge-v1/`. If curated data is too sparse, report counts and mapping limitations promptly for controller decision. TDD, focused tests, report to `work/small-model-candidates-20261112/task-1-report.md`. Do not modify other tasks' files or spawn agents.

## Supplemental Task 1b: Expand to the user-requested 500

Binding brief: `work/small-model-candidates-20261112/task-1b-brief.md`. Combine corrected FORGE with pinned Smart-LLaMA-DPO source-located candidate annotations, shared decontamination and split graph, about 500 training rows plus holdouts. Preserve all prior pilots as superseded, no formal training until this dataset is ready and reviewed.

## Task 2: Reproducible LoRA training and candidate inference

Implement `scripts/train_small_candidate.py`, `scripts/predict_small_candidate.py`, `contract_evidence/small_model_training.py` (pure preprocessing helpers), focused tests, and pinned training requirements. Use local base model path plus immutable model identity, isolated `.venv-train`. Train assistant tokens only including end-of-turn; mask prompts and padding. Do not silently truncate gold answer or anchor: reject overlength rows with counts. Configurable seed, epochs, batch, accumulation, max-length, learning rate, rank; bf16 LoRA default, optional 4bit only if dependencies support. Save adapter/tokenizer, exact config, software versions, hashes, data manifest identity, train/eval metrics and state, resumable checkpoints; atomic status pending/running/completed/failed. Prediction uses same shared messages, deterministic generation, bounded candidates/windows, captures raw outputs/token counts/timing/base+adapter hashes, JSON errors explicit. Evaluation compares untuned vs tuned on same heldout rows, reports valid JSON, valid anchored candidates, category+overlap recall and candidate precision as annotated precision (incomplete labels caveat). Keep test set untouched for final evaluation; validation may guide implementation. Provide lightweight CPU-testable helpers without importing GPU libs into main package. TDD; report to task-2-report.md. Controller owns package install and actual GPU execution. No agents.

## Task 3: Collaboration integration, runnable CLI and docs

Implement `contract_evidence/small_model_candidates.py`, `scripts/run_small_large_evidence.py`, focused tests and `docs/small-model-training.md`. Consume Task 2 prediction artifacts (offline sequential GPU is supported). Validate provenance/source/window/record binding, finite nonnegative actual costs, schema and source spans. All invalid calls still count; reject forged/stale/replayed-to-other-record outputs; handle missing/unknown usage without zero fabrication. Append neutral source-grounded candidates deterministically with dedup and finite cap while retaining static candidates. Small text stays hypothesis; exact source excerpts are derived locally. Explicit wrapper output contains candidate ledger, downstream result, aggregate usage and clear collaboration protocol identifier; never silently claim ordinary zero-cost evidence-only run. Use existing analyze_evidence for verifier substage on source-bound derived input with its own local upstream zero; wrapper must explain and validate the stage boundary. Add runnable CLI taking record, prediction artifact, model/tokenizer/API settings, output; preserve old runner defaults. Test valid/invalid/stale/duplicate/cost edge cases and real downstream integration via existing test transport. Include retained candidate diagnostics changes in final full-suite review. Report to task-3-report.md. No agents.

## Task 4: Actual execution and final verification (controller)

Download and pin model; set up isolated dependencies. Verify idle service, record ownership, stop only that service, perform baseline and full first SFT (not only smoke), evaluate heldout predictions, restore 14B service and run bounded collaboration. Run full tests once final implementation settles. Fresh task reviews and final review must inspect diffs and evidence. Fix significant findings and recheck. Document dataset counts, actual steps/losses/heldout metrics, adapter path, usage and limitations. Do not claim reduced insufficient failures without a controlled experiment.
