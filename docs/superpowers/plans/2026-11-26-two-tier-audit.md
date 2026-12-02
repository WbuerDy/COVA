# Two-tier contract audit implementation plan

Use test-driven development for the audit and its experiment entry point.

**Goal** Improve SE-Audit recall using source-bound reviews and measure the result on all four frozen datasets with the existing ELSA contract-level scorer.

**Architecture** Load and authenticate the existing Tier 1 publications, repair concrete invalid anchor or verdict evidence, and route from the resulting finding set and source line count. Review new hypotheses in Tier 2 using the same source snapshot and record model replies and decisions per contract.

**Constraints** Use the current `bound-review` and `proposals-revised` archives. For Tier 2 use the empty report and at least 150 lines with only time findings predicate. Keep inference independent of corpus labels and scoring. Verify the three F1 floors against the unrounded reference scores. Use the existing local Qwen model and frozen 3B evidence.

- [ ] Authenticate the 693 baseline reports and their source records. Recompute the four reference scores and confirm the routing counts before applying any new decisions.
- [ ] Add a strict, source-bound per-slot verification protocol. Test rejection of declaration headers, off-slot cites, reused withdrawn locations, and contradictory affirmative replies. Replay a focused set of audit cases and score the Tier 1 changes on complete SE-Case.
- [ ] Add Tier 2 routing and bounded per-mechanism review queues. Use distinct loop and business-progress groups, preserve their local counterevidence, and accept source-bound 3B business-operation proposals in Tier 2. Attach available SlithIR guard and state write facts. Require an explicit clock boundary effect for Tier 2 time findings.
- [ ] Run the full test suite and the four-dataset experiment with saved model replies and complete outputs. Compare Tier 1 and final P, R, F1 and strict positions against their reference scores, and report the number of actual model requests and any failures.

**Review focus** Same-line operations, scope ownership across overloads, source-offset consistency, historical receipts without the new verdict fields, and recovery after an interrupted model run.
