# GPU-resident experiment handoff implementation plan

**Goal:** Continue the existing 143-contract experiment with all model weights on the GPU, preserving every completed result and accounted request.

**Architecture:** Start the preconfigured GPU-resident vLLM on port 8107 while the old server finishes. Reserve the next untouched sample's pending-file path so the old CLI stops before issuing that sample's first request. Start the disjoint suffix on the GPU immediately, preserve the original segment's partial report and lifecycle when it drains, track combined progress, and generate a full-denominator report from both segments.

**Constraints:** Keep the model, tokenizer, seed, context, budget, frozen code and inputs unchanged. Do not retry or overwrite any started sample. Require no pending calls at handoff, unique matching IDs, and validated inference coverage. Record the two server configurations separately. No usable Git checkout exists here.

## Work

- [x] Test and implement exclusive handoff reservation; never alter an already-started sample.
- [x] Test and implement selection of untouched records and combined progress; reject duplicates, mismatched IDs, pending calls and unknown usage at the boundary.
- [x] Verify the resident service and start a supervised handoff and continuation using the frozen CLI and a separate prediction directory.
- [x] Verify an actual GPU-resident response, speed, progress and preservation of the offloaded segment.
- [x] Produce merged outputs automatically when all samples finish; recheck all 143 IDs, validated response coverage, token usage and evaluation metrics.
