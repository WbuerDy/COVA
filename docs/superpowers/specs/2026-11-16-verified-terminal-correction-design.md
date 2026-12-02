# Verified terminal correction

The objective remains organizing and supplementing insufficient source evidence, with truthful gaps when a source cannot be obtained. Query count, tokens, money and latency are not reward objectives. The user has authorized continued diagnosis, code changes and experiments; implementation choices below are engineering decisions, not additional user requirements.

R9 is immutable. Its group 29 contains four identical, schema-valid, verified failures, each rewarded -0.75. The model reports an initially visible nonessential ID as unavailable, despite zero failed retrievals, and omits the required organization edge. Both the actual terminal state and tokenized prompt exactly match an existing verified training-teacher terminal. Group normalization gives zero advantages and performs no update. The source and correct target already exist; a new source label is unnecessary.

## Change

Add a default-off, explicitly hybrid training mode: GRPO plus conditional terminal supervised correction. Preserve current GRPO rewards, advantages, skips, reference adapter, prompts, source inventories and data11. Only a fully verified, schema-valid, negative-reward, all-incorrect, zero-variance TRAIN group is eligible. Pending groups and successful groups never receive this correction.

The prepared training teacher must have an exact, verified completion. Its last encoded decision must be terminal. Match its complete state AND prompt token IDs against an actually sampled final decision. Select at most one prepared terminal decision per group, deterministically, deduplicating identical sampled failures. If no exact match exists, leave the group skipped. Do not synthesize observations, repair statuses automatically, supervise query prefixes, invent advantages, or treat the teacher action as an on-policy sample.

Apply the existing genuine action-only supervised update once, using the current actor optimizer and RL learning rate. Record this as a teacher-correction update, never an RL update. Keep the GRPO zero-variance skip and zero advantages in the record. Physical optimizer counts and current-run actor lineage include the correction; restored SFT-control updates do not enter actor lineage. The inherited R9 SFT252 lineage is recorded separately. Reference weights remain frozen.

## Evidence and experiment

First exercise the selector against actual immutable R9 group29 and its matched prepared teacher. A small GPU diagnostic may replay this verified supervised example and measure target NLL, generated action, weights and reference before/after one update. It is a supervised replay diagnostic, not a new on-policy RL rollout or proof of generalization; do not tune steps until it wins.

Then run two new matched experiments from the exact same R9 pre-RL adapter-sft bytes: ordinary GRPO and conditional correction. Each has zero new warmup, 72 SFT-control updates, 72 groups of four, seed42, cover teacher, fixed128, terminal safety gate, LR2e-5, KL0.02, clipping0.2, rank16/alpha32, temperature0.8, context4096 and action256. Use unchanged data11 and final group72. No checkpoint selection. Record initial CPU/CUDA RNG hashes and verify common views, parent/reference tensors and sampled prefixes before the first correction. If no correction triggers, report that fact rather than claiming hybrid benefit. All results, including pending bounds, are compared under the same frozen source_packet_v4 scorer.

## Boundaries

Availability summaries are an unverified salience hypothesis, not evidence that observations were lost. A separate reproduced scorer issue lets unreviewed semantic edges hide independently known mechanical errors; it did not occur in R9's actual pending records. Neither change is mixed into this single-variable experiment. Pending continues to block all optimization. The cost of this scope is that those independent protocol/prompt limitations remain visible and are not claimed fixed.

Only two repeatedly inspected development cases yield six tasks. Preserve all denominators and pending bounds; a pending zero is not an observed reward or a successful repair. Test predictions stay sealed. Do not resume SmartBugs20/143 or expand experiments automatically. Local Git metadata is unavailable: preserve the workspace and use immutable snapshots/diffs instead of commits, worktree creation or cleanup.
