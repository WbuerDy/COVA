# Apply established loss criteria during candidate verification

> **For agentic workers:** Use executing-plans for implementation and requesting-code-review for final review.

**Goal:** Reduce unsupported authorization/ordering findings in complete reports without losing established real findings.

**Architecture:** Keep evidence extraction, candidate identities and schemas fixed. Apply the existing SWC-105/SWC-114 loss criteria in group-scoped candidate instructions, where supported verdicts are established; retain existing selection behavior. Use frozen before/after runs and report-set evaluation, not principal-label correctness.

**Tech Stack:** Existing Python grounded-evidence runtime, Qwen2.5-14B, 96K context, unchanged sample budgets and deterministic request settings.

**Spec:** User authorized continuation of error diagnosis/code adjustment, with complete-report ELSA-style contract evaluation. See docs/elsa-paper-evaluation.md.

## Global constraints

- No label-based finding suppression, no changes to benchmark truth, no single-category output requirement.
- Existing native evidence remains unchanged. Do not reactivate the previously rejected mandatory ordering schema.
- Entitled sender-credit withdrawals and paid game payouts do not require owner authorization merely because they transfer Ether.
- An ordering claim needs independent transactions, common initial state and a security-relevant difference between A;B and B;A. A callback or fixed initialization sequence alone is insufficient.
- Hypotheses are not factual evidence. Real coexisting vulnerabilities must remain reportable.
- All costs, failed samples, supplemental requests and selection calls remain counted. Small development results are not full143 evidence or a matched ELSA comparison.

## Review focus

- Prompt criteria must apply only to categories in the current group, including supplements.
- No claim_schema, packet, category priority or truth-dependent filtering changes.
- Preserve positive ordering and unrestricted-withdrawal controls.
- Preserve genuine coexisting unchecked-call/reentry or randomness findings.
- Acceptance uses all supported findings and explicitly reports residual false positives and abstentions.

## Tasks

- [x] Read historical outputs and rejected prior ordering approach; independently audit extra107 and114 mechanisms.
- [x] Freeze current code and source-identical before/after jobs, including positive/negative semantic controls.
- [x] Establish current baseline under exact-boundary reuse or fresh inference.
- [x] Apply existing105/114 criteria at verification; run unit/protocol checks and bounded paired model validation.
- [x] Assess complete reports and controls. Retain only if improvement survives review without positive-control regression; preserve rejected trials otherwise.
- [x] Verify final code, input preservation and costs; publish a concrete result with remaining limitations.

## Rulings

- User's continuation authorizes the next bounded iteration; no additional design approval is needed.
- Existing rejected SWC114 mandatory witness-schema work is not retried. This iteration isolates the location of already-established semantic criteria.
- The before/after model settings and all input evidence are frozen. The measured variable is the two category-specific instruction additions.

## Recorded experimental decisions

- Work artifacts: `work/report-precision-20261103/`. The actual cohort is ten selected development contracts and seven semantic controls; `paired-jobs.json` preserves all seventeen. The seventh control independently checks a genuinely unrestricted value withdrawal, because `missing_authorization` is an unresolved-modifier test rather than a positive detection test.
- Before candidate inference, the fresh baseline revealed a preexisting c104 regression. `baseline-discovery-ruling.json` retains that FN, records the failed historical invariant, and limits the no-new-regression gate to findings actually established by the current baseline. It does not relabel or discard c104.
- Trial one (`candidate-code`, `after/`) adds the criteria to group instructions. Rejected: TP/FP/FN changes from 0/9/1 to 1/4/5 on ten development contracts, losing established true categories in c038/c079/c082/c118. Two negative ordering controls fail. Fewer extra categories alone cannot establish improvement.
- Trial two (`card-code`) places the same criteria on the corresponding candidate cards and states the independence of category-specific mechanisms. `card-review.json` verifies identical evidence and schemas across 143 historical plus 17 control/baseline packets. No output filtering is introduced.
- Before trial two inference, `card-execution-policy.json` freezes a five-case gate. All three earlier regression examples and both positive controls pass; the remaining twelve jobs may therefore run. Probe results alone are not a seventeen-case result.
- Do not silently exclude rejected trial costs. The initial missing-upstream-cost preflight failed before any model call and is retained separately.
- Trial two completed all seventeen tasks after the five-case gate. Its ten development contracts are TP/FP/FN=2/6/2, with eight extra categories; c079 loses its true114, and the commutative-counter/entitled-withdrawal negative controls still fail. Reject this variant as well. c049's real104/107 coexistence is preserved; c104 remains the recorded baseline FN.
- Both rejected variants remain frozen in work artifacts. Live product code is restored to `before-manifest.json` (144 files verified); full regression passes 864 tests in148.281seconds. Total fresh inference across baseline, sidecar and both variants:103calls,431785tokens. The ten-case paired CSV, complete JSON metrics, raw ledgers and verification script are retained.
- Outcome: this bounded prompt-only adjustment did not meet acceptance. No full143 inference or new detection improvement is claimed. A future change must address concrete two-transaction state/payment/revert evidence rather than promote either rejected prompt.
