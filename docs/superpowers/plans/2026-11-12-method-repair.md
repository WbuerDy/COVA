# Evidence mechanism repair implementation plan

> **For agentic workers:** Use executing-plans inline. The user explicitly authorized implementation followed by our experiment, without additional approval.

**Goal:** Repair demonstrated false confirmations and missed state-mediated randomness, then run only our complete 143-contract experiment.

**Architecture:** Preserve the typed evidence pipeline and full family-set evaluator. Add narrowly checked counterevidence for ordinary native operations, expose state-mediated random outcomes with source-bound paths, improve feasible-trigger instructions and useful context supplementation. Use the existing full-report execution path without principal selection.

**Tech Stack:** Existing Python, Solidity AST, jsonschema/xgrammar, local Qwen3.6-27B-FP8 service.

**Spec:** User authorization and `work/method-diagnosis-20261112/audit.json` (observed frozen errors, not a list of expected benchmark answers).

## Global Constraints

- No sample IDs, labels or expected benchmark results in inference code.
- Preserve ELSA-main, prior experiments, raw inputs, labels and scoring definitions.
- Do not start any ELSA inference; reuse the existing 27B service.
- Unknown remains distinct from safe. A possible dependency is not an exploit proof.
- No automatic infinite retry; isolate sample failures, keep costs and terminal records.
- No Git repository exists: retain before-code plus hashes and diffs instead of commits/worktrees.

## Review Focus

- An array with attacker-written length or unresolved alias must not receive an ordinary-append safety certificate.
- tx.origin used for authority without an exact intermediary-excluding guard must remain eligible for detection.
- Overwritten random seeds, disjoint branches, opaque helper returns and different state identities must not create a false dependency.
- Arithmetic conditional wrap is not a reachable vulnerability; safe bounds and actual input origin must remain explicit.
- Full-report scoring must match the previous all-supported-family projection and incur zero selection calls.

## Task 1: Mechanism-bound counterevidence

- [x] Add failing compiler-derived positive/negative tests for ordinary append and origin equality.
- [x] Implement category-specific certificates in a focused module; integrate into schema, parser and model-visible reasoning cards.
- [x] Reject contradictory supported responses when a checked counterexample establishes the candidate mechanism is absent. Preserve unknown outside certificate scope.
- [x] Replace assumed arithmetic overflow wording with actual trigger feasibility and effect requirements; verify model-visible contract.
- [x] Run targeted protocol and mutation tests.

## Task 2: Persistent randomness and supplement context

- [x] Add failing tests for a constructor seed controlling later payout and for overwrite/identity/branch counterexamples.
- [x] Extend possible dependency cases across an exact scalar state relation and a consuming guard, with explicit scope and cited trace.
- [x] Allow risk-relation requests to reveal already-extracted deferred facts; never synthesize missing program facts or loop on unchanged packets.
- [x] Verify source alignment/discovery for long contracts and known dropped blockhash candidate; repair only a general reproducible cause.
- [x] Run targeted replay and boundary tests, retain unsupported cases as unknown.

## Task 3: Full-report experiment and verification

- [x] Add failing runner test allowing ELSA family evaluation with full reports and no principal selection.
- [x] Integrate full-report policy through config, protocol, freeze and report metadata without changing counts.
- [x] Run full suite, independent code review and live positive/negative controls; resolve substantive findings.
- [x] Freeze fresh code/config, original 143 inputs and tokenizer/grammar preflight.
- [x] Launch only our 143-contract full run, verify supervisor/worker identity and first real progress; report location and limitations.

Launch verified in v10: first startup control completed successfully, second running; formal rows 0/143 at handoff. Background worker proceeds automatically after its six startup controls. Negative development controls remain insufficient, not safety certificates.
