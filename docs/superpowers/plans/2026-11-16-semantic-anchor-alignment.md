# Semantic-Anchor Candidate Alignment Implementation Plan

> For agentic workers: use subagent-driven-development with fresh task implementers, independent task reviews and final whole-change review. The user supplied the strategy and requested implementation/verification; execute continuously. No Git initialization/commits/worktree or model training.

**Goal:** Normalize tool findings to compiler/source anchors, group canonical aligned candidates by sensitive sink or witnessed bounded dependencies, and retain disagreement/opacity without losing original verifier categories.
**Architecture:** Independent source/PC adapters and bounded graph/opaque extractors feed one collection grouping module. Existing scalar-category verification questions link to canonical semantic groups; strict packets project controlled metadata only.
**Tech Stack:** Existing Python, unittest, standard-json local solc0.4.26/0.8.x, existing dependency environments; no installation.
**Spec:** docs/superpowers/specs/2026-11-16-semantic-anchor-alignment-design.md

## Global constraints

- Preserve modular ownership, existing tool observations/proof obligations/IDs/polarities and all original labels;107and105never become equivalent SWCs.
- semantic_alignment.groups are canonical merged aligned candidates; existing candidates are linked category-specific verifier questions.
- alignment_k_hop=3 is the user-refined default, bool/noninteger/negative invalid; zero permits same-sink only. Source/CFG order alone is not a dependency witness; a storage-backed effect edge requires exact storage access and execution witnesses.
- Strict source/bytecode/AST provenance, UTF8 character boundaries, partial-analysis limitations, source-free packet allowlists and no-alert Opaque preservation apply everywhere.
- No product changes before semantic RED tests; no tests depend on dated work archives. Keep2040baseline test IDs/assertions unless a specifically documented contract migration requires a new expectation.
- Protected datasets/models/upstream author code/old work/results/fixtures/PDF and10receipts remain unchanged. Only current source/tests/docs and this task's work records are writable.
- Baseline514files are sealed in work/semantic-anchor-20261116/original-code.tar.gz with before.json hashes; retain backup for rollback because no Git exists.

## Review focus

- Nested calls/call-option setters, two operations on one line, broad spans and mixed AST/lexical indexes must not produce arbitrary unique anchors.
- Incorrect PC units/PUSH immediates/phase/source IDs/UTF8/generated tails or stale compiler payloads must not fabricate report grounding.
- Variable overwrite/shadowing/opposite branches/unsupported call contexts and A-B-C proximity bridges must not produce causal equivalence.
- Multiple labels, copied ancestry, same-tool reruns, silent/failed tools and source-pattern hypotheses must preserve original interpretation and independent-vote meaning.
- Public grouping metadata must survive SolidiFI/supplements/capacity paths without raw source leaks, changing report categories or dropping no-alert blind spots.

## Task1 — source/PC report locations and compiler payload

**Own/create:** compiler/bytecode_locations.py, collection/report_locations.py, tests/compiler/test_bytecode_locations.py, tests/collection/test_report_locations.py.
**Own/modify:** compiler/compiler_ast.py, scripts/analysis/prepare_compiler_ast.py, collection/analyzers.py. Do not edit candidates.py or packet.py; Task3 wires those.
**Interfaces:** map_pc_location,normalize_report_coordinates,bind_report_locations and exact result keys from the spec. Consumers receive raw/copied reports, source file dictionaries and later built validated indexes.

- [x] Add semantic tests for exact source bytes/UTF8/line ambiguity, modern+legacy AST ownership, native Slither byte spans and preserved Mythril PC semantics. Test valid PC, PUSH instruction/immediate, compressed source-map inheritance, creation/runtime mismatch, bytecode/hash/source mismatch, generated/negative source IDs, truncated/nonhex code, unknown/unmapped tail, and existing source-coordinate contradiction.
- [x] Run new tests RED with the established .venv-train CPU environment; missing-function guards must lead to intended assertion failures rather than typos/import errors. Record the output.
- [x] Extend new compiler preparation outputSelection/storage/sealing with creation/runtime bytecode/sourceMaps and explicit payload validation, preserving existing AST-only and legacy artifact behavior. Retain all source/settings/compiler provenance. Optional unlinked/unmapped code stays unavailable for PC and does not invent bytes.
- [x] Implement byte/line/column normalization and tightest statement/operation binding. Refine coarse function/modifier warnings into all SWC-compatible sinks with plural expanded provenance. Preserve raw evidence, exact PC binding and explicit refusals; inspect pinned native serializer/column conventions rather than guessing.
- [x] Run new tests GREEN and existing compiler-preparation/native-adapter/source-identity regressions; include actual offline local compilation PC round-trip. Seal archive-based task diff/hash/report. Announce stable exports to Task2/root; no full suite (root owns final full run).

## Task2 — bounded AST dependency graph and opaque regions

**Own/create:** source/semantic_dependencies.py, source/opaque_regions.py, tests/source/test_semantic_dependencies.py, tests/source/test_opaque_regions.py. Existing source index/program helpers are read-only; ask root for a specific interface defect rather than edit another task's tree.
**Interfaces:** build_semantic_graph,find_dependency_path,detect_opaque_regions and exact result keys from the spec. Inputs are the existing validated source indexes, independent of Task1 product implementation.

- [x] Add semantic graph/region tests RED: actual declaration-linked data/control edges and witnesses, k0/inside/outside bound, overwrite/shadowing, opposite branches, unrelated sequential sinks, separate functions/helper call sites/files, missing/partial AST and unsupported syntax. Add no-alert assembly/unchecked, real precompile boundaries, and comment/string/verifyProof-name lookalikes.
- [x] Implement bounded data/control/approved storage-backed effect edges, stable qualified nodes and actual sink identities. Preserve overwrite/unknown-return/branch barriers and explicit limitations; no generic transitive/lexical/CFG adjacency shortcut. Expose resolved-call-chain blind features without interprocedural dataflow invention.
- [x] Implement whole-source opacity inventory from real AST structures plus separately labeled masked fallback. Empty reports still yield regions; no fake tool warning or inferred SWC. Yul internals use the enclosing Solidity assembly boundary.
- [x] Run new tests GREEN plus relevant source-index/call-configuration/branch/symbol tests. Seal task diff/hash/report and stable interface examples. Do not run full suite or modify compiler/analyzers/candidates/packet files.

Tasks1and2 may execute concurrently because their product/test files are disjoint and consume existing source-index APIs. Do not claim cross-task integration tests until both exports are stable and reviewed.

## Task3 — semantic grouping and pipeline projection

Starts after Task1/2 reviews PASS. **Own/create:** collection/semantic_alignment.py,tests/collection/test_semantic_alignment.py,tests/evidence/model/test_semantic_alignment_packet.py.
**Own/modify:** collection/candidates.py orchestrator/allowlist, evidence/model/evidence_packet.py strict projection, narrow discovery/supplement configuration callers, runtime/joint_cli.py inspect output, evidence/runtime/evidence_inference.py only for no-alert opaque stop reason/config propagation.
The general runtime/workflow.py no_target finalization may also be changed narrowly to preserve an unassessed structural gap; this is part of the same alignment contract.
**Consumes:** Task1 normalized evidence/locations, Task2 graph/path/region interfaces. **Produces:** result semantic_alignment with schema/k/groups/report locations/graph limits; each verifier question links controlled alignment_metadata to its canonical group(s).

- [x] Add end-to-end semantic RED tests: same sink/different lines; compatible report sites on one actual source→sink path within/outside k; separate unrelated sinks, cross-function/file and A-B-C bridge refusal;107/105oneConflictgroup retaining both question/report categories; distinct-tool consensus versus duplicates/copied parents/source patterns; flags remain independent of run failures/labels/prose; no-alert Opaque groups. Include canonical output permutations/hash seeds.
- [x] Normalize before source integration, bind after index creation, and preserve original evidence in audit while using validated normalized coordinates for actual packet operation binding. Existing native question identity and proof obligations stay intact; no raw scalar category replacement.
- [x] Implement pairwise-supported grouping with same_sink unique convergence or directed dependency distance≤3, explicit related-SWC pairs107/124,105/112,107/105, independent-origin votes and honest capable/covered/successful-silence Conflict. Preserve expanded-anchor provenance, unknown tool states and unlocated reports. BLIND_SPOT requires a high-risk sink plus actual blind features; unattached regions remain coverage gaps.
- [x] Emit uppercase user metadata, source/sink/core union, all SWC hypotheses, actual tool provenance and deterministic actionable guard/deep-review/conditionalK3/ZKP/fallback-slice routing plans. Existing runtime model dispatch/history stays unchanged; this iteration validates routing decisions without model execution.
- [x] Add the controlled source-free group/candidate metadata projection and validate links/types/classifications. Opaque groups without a target SWC remain visible coverage gaps; no-candidate inference stays incomplete with an opaque-specific reason. Extend inspect to expose groups and k; ensure configured k is preserved through rebuilding/supplementation. Preserve SolidiFI's existing explicit taxonomy mapping without erasing native group/category lineage.
- [x] Test zero-vote generated-only groups stay opaque without analyzer consensus, and structural opaque gaps block completed no_target after all ordinary questions are refuted across evidence/supplement/general workflow. Keep supported findings and prior checks; generated-only vote status by itself is not a perpetual structural gap.
- [x] Run new tests GREEN plus packet/normalization/identity/discovery/CLI/SolidiFI/supplement regressions. Add repeated-supplement/k and public-boundary canary tests. Seal task diff/hash/report and perform independent task review.

## Task4 — SmartBugs alignment validation module

**Own/create:** evaluations/alignment_validation.py,scripts/audits/validate_candidate_alignment.py,tests/evaluations/test_alignment_validation.py. No Task3 product edits. May prepare in parallel; actual143case run waits stable integration.
**Interfaces:** `validate_alignment_records(records, *, raw_manifest=None, alignment_k_hop=3, aligner=None)->dict`, where aligner defaults to current align_candidates at execution time; separate generation input whitelist from withheld evaluation truth. CLI accepts --records,--raw-manifest,--alignment-k-hop and prints the report by default, with only an explicitly requested new output path allowed.

- [x] Add semantic RED tests for source/truth separation, exact annotated-line mapping with source agreement, incorrect source/missing annotation cases, all-case denominators, strict anchor-union rather than broad envelope matching, hypotheses-vs-site coverage and actual structured alignment checks. New tests must not depend on task work archives/datasets; temporary source fixtures are allowed.
- [x] Implement source-only input extraction and post-alignment evaluation. Check group/report/AST/function/sink/source-range/witness consistency without inventing final vulnerability labels. If independent raw headers include @vulnerable_at_lines, map only after verifying the corresponding source code line or an unambiguous exact source mapping. Coarse contract truth is evaluated separately as category-only coverage. Do not count whole-function or convex-envelope overlap as exact candidate-site coverage.
- [x] Add an offline CLI with outside-cwd bootstrap, preserve input/source/manifest hashes, print alignment counts/channels/grounded-site coverage/miss reasons, and make no model/analyzer/service calls. Use all143prepared SmartBugs cases plus cached4000native findings/429runs from datasets/prepared-full-20261030/smartbugs_curated/records.json; no truth/labels enter generation. Native coordinates absent from old caches remain absent, with dedicated PC/column tests separate from cached-corpus results.
- [x] Run evaluator unit tests GREEN, then after Task3stable execute the143case module-only validation and same-input development-checkpoint comparison where fields are comparable. Keep exact denominators and unresolved/missing annotation counts, and inspect representative successes/misses with source spans. Report candidate localization/coverage, never final detector precision/recall/F1.

## Task5 — documentation and complete code verification

- [x] Update current candidate-alignment docs and README with paper/user distinction, precise matching rules, defaultk, PC input requirements, channels and bounded-graph limitations. Preserve historical plans/experiments and old run provenance.
- [x] Summarize actual SmartBugs module results and a small CPU/local-solc acceptance demonstration for consensus/conflict/path/PC/blind-spot controls. No overall vulnerability experiment, model calls or new dataset. Do not equate candidate coverage to vulnerability correctness or RL improvement.
- [x] Run the complete canonical unittest suite in .venv-train with CUDA disabled, offline, bytecode caching disabled. Verify all2040original test IDs remain; new tests pass; retain existing skip reasons. Fix material failures without weakening assertions.
- [x] Independent whole-change review; verify final source hashes,514archived originals,16fixtures,10protected receipts,313frozen source files and PDF hash. Keep current task records for recovery; no Git init or training.
