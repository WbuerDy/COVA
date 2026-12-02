# SmartBugs 62 misses: individual audit and precision fixes

User scope: inspect every one of the 62 missed cases, then fix reproducible defects along tool report → normalization → candidate → verification → principal selection. Continue autonomously under existing authorization.

## Constraints and acceptance

- Preserve the completed 143-case inputs, labels and outputs; never put truth, sample IDs or source text into model decisions.
- Native subtype and benchmark family are different. Recover typed provenance, but do not relabel SWC-106/112/124 as SWC-105 to manufacture hits.
- A coverage gap, a model judgment error and a code defect have separate dispositions. Every missed case gets evidence references, a diagnosis, an action and validation status.
- Original 14B / 98304 context / 4096 output / temperature 0 / seed 42. Bounded verification before another bulk run; keep stopped datasets stopped.
- No Git is available. Preserve a before snapshot, hashes, tests, diff and ledger instead of worktree/commits. Keep audit artifacts.

## Tasks (inline execution, TDD)

1. Audit all 62. Produce a reproducible per-case report from immutable raw reports, normalized reports, candidate facts and final checks. Assert exact 62-case coverage and five-group reconciliation. Inspect each entry and record a specific diagnosis; do not substitute aggregate counts for examination.
2. Repair native category normalization where verified tool provenance supports it. RED tests for native SWC metadata recovery, conflicts, invalid metadata, detector mappings, out-of-scope reporting and immutable inputs; GREEN implementation. Use installed tool rules or primary source references for new mappings.
3. Repair verified clock early-exit dependence and protection/gap scope leaks. RED real compiler and safe counterexamples (preceding operation, unrelated function, nested branch, nonterminating branch). GREEN minimal flow/scope fixes; do not convert possible flow into exploit proof.
4. Inspect all remaining principal-selection/refutation/capacity cases. Implement only reproduced defects with RED/GREEN; ledger unresolved semantic/coverage cases individually. Capacity must fail or batch explicitly, never silently discard candidates.
5. Verify full suite, protocol/schema/parser parity and bounded model positives/safe counterexamples. Record actual costs and selected-sample limits. One fresh whole-change review required by executing-plans; fix material findings once with RED/GREEN. Publish per-case dispositions, diff and final manifest.

## Interfaces

Task 1 consumes immutable records/rows and normalization; Task 2 changes only copied normalized records and local audit. Task 3 consumes compiler facts and binds candidate-specific schema/gap choices. Task 4 must preserve those source and provenance boundaries. Task 5 freezes exact changed boundaries.

## Review focus

Native metadata must be tied to a unique valid tool run; disagreements cannot silently change categories. No broad-family or truth-derived candidate inflation. Clock early exit must remain function/path scoped and not infer safety/exploitability. Unknown protection and gaps must not cite unrelated functions while retaining reachable helper/modifier evidence. All 62 entries must be traceable, including unresolved cases. No claims of improved 143-case F1 from bounded tests.

## Delivery and concurrency ruling

All62 individual audits are complete in work/smartbugs62-audit-20261103/AUDIT62.md and audit62.json. Normalization and scope changes are implemented, frozen, regression-tested and independently reviewed. The isolated suite ran827 tests (826pass,1 skipped class); after supplying the tokenizer path, that class's2 tests passed;6 additional actual-vocabulary protocol parity checks passed.

An independent active Codex session modified common code during this task. Preserve its work; this task's own4production/2test changes remain identical to the isolated reviewed snapshot. Clock-flow/compiler-expression work from that session is excluded from this task's implementation claim. Capacity changes and model semantic acceptance remain outstanding; no model calls or new precision/F1 claim. This is delivery of the requested complete62-case audit plus verified normalization/scope fixes, not completion of all62 defect repairs. See ledger for provenance and scope decisions.
