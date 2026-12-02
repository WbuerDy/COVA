# ELSA report evaluation implementation plan

> **For agentic workers:** Use executing-plans to implement this plan task-by-task.

**Goal:** Evaluate complete supported reports using ELSA's contract buckets, with ordinary category metrics separately; preserve the original experiment and error audit.

**Architecture:** A pure report evaluator and a strict adapter from stored candidate checks. A separate offline command reads frozen experiment inputs and outputs, writes a new report, and never calls a model. Existing principal-label metrics remain historical diagnostics.

**Tech Stack:** Python standard library, unittest, existing cost accounting.

**Spec:** User's 2026-11-03 correction; research_assets/Appendix.pdf §.10, Tables 12/15; author's ISSTA slides p14/p20 archived in work/elsa-paper-evaluation-20261103.

## Global constraints

- Retain every input sample, including missing outputs, insufficient evidence, timeouts and budget stops.
- Report all accepted supported findings; do not select with truth or principal prediction.
- Keep raw candidate findings and category deduplication explicit. Category-based scoring is provisional until the paper's matching/deduplication unit is established.
- Contract TP: all truth recovered without extras. FP: all truth recovered with extras. FN: any truth missing/mislabelled, even when extras exist.
- Contract F1 = 2 TP_count / (N + TP_count), as stated in the author slides. Contract precision/recall derived from appendix table values must be identified as numerical reconstruction.
- Standard per-category/micro/macro scores are separate; they are not interchangeable with paper buckets.
- No mutation of old labels, records, rows, code snapshots, or summaries. Dataset identity uncertainty prevents a claim of matched ELSA reproduction.
- Keep full input/output token costs, selection calls and failed attempts. Unknown usage is not zero.

## Review focus

- True findings plus extras must enter FP; partial recovery plus extras must enter FN.
- Multiple supported categories survive a different/null principal prediction.
- Duplicate candidates do not silently inflate category counts; retained raw counts expose the difference.
- Malformed or contradictory check references fail closed instead of becoming positive detections.
- Incomplete runs retain accepted findings and costs; absent checks cannot imply safety.

## Tasks

- [x] Add failing tests for report projection, contract buckets, multi-truth partial detection, extra categories, duplicates, incomplete/missing outputs, cost uncertainty, and invalid data.
- [x] Implement contract_evidence/report_evaluation.py without changing inference or old evaluators.
- [x] Add scripts/evaluate_supported_reports.py with explicit output directory, source hashes, per-sample breakdown, supplemental metrics, and comparison-readiness limitations.
- [x] Recompute all 143 old rows and explain which of the historical 62 single-label mismatches have complete supported truth; do not relabel them as fixed.
- [x] Archive data identity audit against pinned SmartBugs and ELSA sources. Document paper definitions and unresolved matching details.
- [x] Run focused tests, independent review and necessary full-suite validation; record exact results.

## Rulings

- 2026-11-03: Old candidate-repair validation (849 tests; 19 model/reused cases) is sealed separately as software regression. It is not the main ELSA experiment.
- 2026-11-03: The user explicitly identifies local Appendix.pdf as the intended source. Use its statistics and author slides for missing formal definitions; do not delay useful offline evaluation waiting on ACM's blocked main PDF.
- 2026-11-03: Author artifact also contains the two unchecked-call copies. Preserve53/30 for that comparison; official SmartBugs52/31 is a separate supplement, not an automatic label correction.
- 2026-11-03: Review found pre-packet preparation failures were rejected. Narrowly accept explicit terminal failed rows with zero calls, empty ledger, zero usage, null prediction and no accepted checks as empty FN reports. Added actual execute_once integration reproduction; independent re-review passed.
- 2026-11-03: Final full suite864 tests passed in148.455s;15 focused tests pass. Final snapshot and old143 re-evaluation are preserved separately. Exact paper matching/deduplication and a matched ELSA run remain explicitly unresolved research comparisons, not claimed accomplishments.
