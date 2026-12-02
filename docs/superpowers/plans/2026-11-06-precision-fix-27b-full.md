# Precision repairs and 27B full experiment implementation plan

> **For agentic workers:** Use test-driven implementation, independent parallel domains, and a final fresh code review. The user explicitly authorized autonomous execution through full launch; no approval checkpoint is required.

**Goal:** Repair evidenced protection/entitlement mistakes, then launch all143 cases with Qwen3.6-27B-FP8.

**Architecture:** Add bounded typed-evidence analyses to the existing grounding pipeline. Certificates must bind exact operations and complete paths; incomplete analyses remain unknown. Preserve candidates, full supported reports, labels, scoring and historical outputs.

**Tech Stack:** Existing Python3.12 environment, compiler/typed evidence, Z3 where already used, XGrammar, local vLLM.

**Spec:** User request plus `work/precision-diagnostic-20261106/report.txt` and its immutable raw-case references.

## Global constraints

- 143 original cases; no labels in prompts, no sample filtering or retrospective principal-label selection.
- 27B at8127; context98304, maxoutput8192, temperature1, totalbudget1048576, serverseed42.
- Preserve unknown and independently effective guards. No safety from mere guard presence or arbitrary attacker values.
- No Git repository exists; preserve before-code and SHA manifests instead of commits/worktrees.
- Freeze control policy before calling models; retain semantic mismatches and their costs for the authorized diagnostic full experiment. Transport/identity/unknown-cost failures remain stop conditions.

## Review focus

- Reassigned/wrong Boolean flags and optional guards must not produce unconditional return-handling proofs.
- Incorrect/conditional/overwritten arithmetic postconditions, callbacks and missing compiler structure must remain unproven.
- Legitimate payouts are not unsafe just because public; malicious withdrawals must remain representable.
- Source-level facts and model claims stay distinct; no unsupported generic certifying rule.
- Prompt/schema generation must remain deterministic, compatible with the exact27B tokenizer, and hash-stable in the frozen worker.

## Tasks

- [x] T1: Reproduce return-value mistakes. Implement `contract_evidence/evidence_result_guards.py: result_guard_constraints(packet,candidate)` with bounded `blocking_proofs`, `protection_obligations`, and unresolved guard metadata. Own helper and focused tests only. RED→GREEN; exact false-result binding, overwritten/wrong/optional controls, and real c122/c123 coverage.
- [x] T2: Reproduce SafeMath postcondition mistakes. Implement `contract_evidence/evidence_postconditions.py: arithmetic_postconditions(packet,candidate)` returning exact-operation blocking proofs only when conservative complete typed paths establish rollback. Own helper and focused tests only. RED→GREEN; correct and mutated postconditions, overwrites, optional checks, foreign calls, and real c004 coverage.
- [x] T3: Root integrates helper constraints into grounding/schema/parser/instructions. Extend source-bound entitlement assessment for SWC105, binding actual payout, caller/beneficiary/amount and applicable access guards. Add positive/negative tests proving ordinary payouts cannot be supported merely from public visibility or absent owner check.
- [x] T4: Run targeted and full tests, rebuild real diagnostic cases, quantify changed constraints without treating new coverage as accuracy. Fresh review; fix important findings and verify final suite.
- [x] T5: Freeze a new143-case27B run using original inputs and current code; exact tokenizer/grammar preflight, reverse-order request reconstruction. Register bounded real integration checks and control record-and-continue policy before any calls.
- [x] T6: Start durable full supervisor and completion observer directly. Verify live PID, model identity, first settled request and its usage, and current stage. Six frozen protocol controls automatically precede formal inference; report that stage explicitly if formal cases have not started. Save launch/analysis instructions and report running state.

Final implementation qualification: 1146 tests passed; independent review found no unresolved Critical/Important items. CPU before/after replay retains143 records and1071 candidate/source bindings. Added1 arithmetic rollback proof,5 result guard obligations,2 decisive unresolved result guards,61 payout authority obligations; coverage is not an accuracy measurement.

Launched at 2026-11-06T16:11:15.239954+00:00; supervisor 1338213 and offline observer are alive. First27B control settled1 call/5407tokens, exactmodel/validprotocol/expectedmatch, no unknown settled usage. At verification formal0/143 and secondcontrol checked_negative running; formal phase follows automatically.
