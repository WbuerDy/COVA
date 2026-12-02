# Bound Randomness Outcome Implementation Plan

> **For agentic workers:** Use subagent-driven-development for implementation and independent review. The user authorized continued fixes and experiment launch without confirmation. Preserve immutable evidence instead of Git commits because this workspace has no Git repository.

**Goal:** Reject mere environmental presence as a complete randomness mechanism while retaining returned generators and ELSA full-report evaluation.

**Architecture:** A versioned helper owns candidate-scoped possible dependencies and structured claims. Grounded runtime and replay share explicit policy dispatch, with legacy defaults preserved. Work-only drivers qualify the frozen implementation before a durable full run.

**Tech Stack:** Python, unittest, existing compiler evidence, XGrammar, existing27B service. Use `.venv-vllm/bin/python -B`.

**Spec:** `docs/superpowers/specs/2026-11-10-randomness-outcome-design.md`.

## Global Constraints

- Original143, taxonomy, ELSA all-supported-family metric and all three protected sets remain unchanged.
- No sample/label/truth prioritization, posterior filtering, forced safety or unchanged retries.
- Legacy receipts remain replayable; new policy cannot downgrade.
- Preserve v7/v7r failures, source snapshots and costs. Do not mutate old launch drivers or results.
- No service restart or model-setting changes.

## Review Focus

1. A source and outcome must share an actual possible dependency, not merely valid IDs.
2. Return-only generators remain eligible without public reachability or payout requirements.
3. Overwrites, disjoint branches, helper argument/return confusion and opaque contexts do not invent dependencies.
4. Unknown mechanism bindings remain representable without refutation or forced support.
5. Policy, history, source snapshots and capacity remain consistent across runtime and offline audit.

### Task1: Versioned randomness binding

**Files:** Create focused randomness claim/flow helper and `tests/test_randomness_outcome.py`; integrate `evidence_grounded.py`, `evidence_inference.py`, `evidence_supplement.py`, `scripts/run_smartbugs_evidence.py` and necessary directly affected fixtures. Reuse existing relation code only where semantics remain identical for legacy paths.

During all-eight positive coverage inspection, c104 exposed a separate compiler-schema defect: actual Solc0.4.9 omits `referencedDeclaration` on native magic-block members. The coordinator owns a bounded compatibility fix in `compiler_builtins.py`, the MemberAccess index argument in `evidence_packet.py`, and `tests/test_old_compiler_blockhash.py`. Exact magic-object type/signature and known compiler schema remain required; explicit user references and user-contract receivers remain excluded. This is an extraction correction based on the actual compiler output, not a sample-specific rule.

- [x] Write meaningful failing regressions for the actual failed negative and the five review cases. Retain red logs.
- [x] Implement bounded possible-dependency extraction and structured source/outcome claim with explicit policy. Add model-visible shape/meaning and reserve its output cost.
- [x] Apply identical policy dispatch to runtime, accepted-response history, exact model-boundary validation and cache keys. Reject unknown policies/downgrades.
- [x] Run focused tests and real packet/grammar checks. Submit exact changed-file hashes and red/green evidence for independent review.

### Task2: Frozen qualification and launch

**Files:** New `work/elsa-rare-20261110/v8-randomness/` artifacts and versioned v8 source, probes, drivers and formal output.

- [x] Review and resolve important findings; freeze source; run complete suite with before/after hashes.
- [x] Audit all143 preparation/request/grammar budgets; inspect actual c112/c120 bindings and unchanged evaluation semantics.
- [x] Run five fresh prospectively declared controls, then the original seven real probes. Preserve all outcomes/costs and require all protected sets plus improvement.
- [x] Start one durable full143 experiment and observer; verify live process/request evidence. Keep full143 acceptance pending until paired results finish.

2026-11-10T14:11:26Z: 1448 complete-suite tests passed in307.073s (runner312.692s), all213source hashes unchanged. Independent review approved219pins (source+drivers+control declaration). Four important dependency/history issues and printable-observation edge were fixed before this freeze.92covering tests and14actual27B candidate grammars also passed.

2026-11-10T14:12Z: Fresh control worker1780421 and reviewed advancement controller1780422 launched. Five-control and original-seven preflights are complete. Full143 CPU preparation runs independently; formal launch still requires its completed frozen verification and every empirical gate. No formal143 model calls yet.

2026-11-10T15:13:16Z: All empirical launch gates passed. Five controls5/5,6calls36693tokens. Seven real probes24calls261885tokens, allterminalok/knownusage. Protected exact2/2, detection4/4 and principal4/4 retained; new exactc110 and new detection/principal c110,c112,c113. Candidate totals exact3/7, detection7/7, principal7/7. Development ELSA family metrics TP3/FP4/FN0,P42.86%,R100%,F160%; reference TP2/FP2/FN3,P50%,R40%,F144.44%. Precision remains limited by additional reported families; these targeted probes are not full143 accuracy.

Durable full task launched at experiment_results/ours-elsa-rare143-27b-20261110-v8. Supervisor1797694, worker1797703 and observer1797695 verified live; startup control request unchecked_positive is active and the model service reports one running request. Formal143 completed0 at live verification; startup controls run first. Full143 acceptance and finalmetrics remain pending. The observer will generate paired regression results after the task ends.
