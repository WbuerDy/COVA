# Modular code refactor plan

> Use subagent-driven-development with independent review. User authorization already covers implementation. No Git/worktree/init/commit; preserve archived originals and receipts.

**Goal:** Replace flat implementation/test folders with functional packages and remove verified duplicate implementations.
**Architecture:** Canonical grouped modules plus one lazy identity-preserving compatibility mechanism; shared protocol/transport primitives with version policies retained.
**Tech Stack:** Existing Python/importlib, unittest, local environments; no new dependencies or GPU.
**Spec:** docs/superpowers/specs/2026-11-16-modular-code-design.md

## Global constraints

- Follow the frozen layout.json mapping; each old implementation moves once and disappears from its old physical path.
- Preserve runtime semantics,exception contracts,protocol versions,CLI argument behavior,rewards,source verification and monkeypatch identity.
- Preserve all2011baseline test IDs after canonical module-name translation; add genuine behavior tests rather than source-string assertions.
- Keep datasets,models,ELSA-main,research_assets,tests/fixtures,existing work/results/frozen snapshots and historical metadata untouched.
- No training/network installs/service operations. New CPU tests/CLI help/preparation smoke are permitted; no model endpoints or GPU workloads.
- No flat forwarding stubs or eager import-all. Aliases are exact registered names and share one canonical module instance.
- Sealed original-layout.tar.gz and before.json remain recoverable after completion; no broad cleanup commands.

## Review focus

- Canonical module metadata must survive old-first import and importlib.find_spec; patching either path changes the same module.
- Preserve deferred imports through evidence/runtime cycles and lazy optional backends.
- Source/worker/frozen-driver paths and recursive hash inventories must describe actual code in both workspace and snapshots.
- Test discovery and shared helpers must not silently drop or duplicate original cases; fixtures stay at the old physical location.
- v4/v5 array/duplicate policies and native worker errors/timeouts must retain their distinct behavior despite shared code.

## Task1 — core package relocation and identity compatibility

Own contract_evidence only plus new tests/common/test_module_aliases.py. Consume package_moves and script_moves from layout.json.

- [x] Write fresh-process alias/laziness/metadata/patch tests and record semantic RED before moving product code.
- [x] Move100modules to17leaf packages, add empty initializers, rewrite resolved internal imports to canonical absolute paths while keeping function-local placement.
- [x] Implement root _compat.py exact lazy alias registry and package __getattr__; root VERSION/main entrypoint unchanged. Expose register_aliases(mapping) for Task2.
- [x] Add common/paths.py with PROJECT_ROOT,script_path(name,root=PROJECT_ROOT),package_sources(root=PROJECT_ROOT). Correct moved confirmation paths to workers; include layout fallback only for existing old snapshots.
- [x] Verify new tests and representative existing core semantic tests; produce immutable archive-based diff/hash/report. Coordinate test execution after Task2 migration is stable.

## Task2 — script/test relocation and all path consumers

Own scripts and existing178test modules (not Task1's new test),new tests/common/test_script_layout.py,tests/__init__.py andsupportpath helpers. Consume register_aliases and common.paths from Task1; do not modify Task1's package files.

- [x] Add meaningful canonical CLI/worker/source-inventory and historical-layout path tests; record RED before product changes.
- [x] Move32Python scripts+launcher to7groups; add lazy scripts import aliases sharing canonical identities; no old root shim files.
- [x] Fix bootstrap roots,WORKER/sibling coupling,self subprocess paths,new snapshot paths/guards and recursive inventories. Preserve worker bytes by keeping worker scripts siblings; tests may verify their physical paths without importing optional backends.
- [x] Bind actual canonical source files and new shared/bootstrap dependencies in provenance. Resolve sys.modules lookups from actual imported canonical modules,not alias load-order assumptions.
- [x] Move178test/support modules per test_moves,create packages,rewrite helper imports/patch targets/direct file paths/root andfixture lookups. Preserve test logic and assertions; use canonical discovery -s tests -t . .
- [x] Verify original2011test-ID multiset under mapping plus focused CLI/path tests; give root immutable diff/hash/report. Do not launch fullsuite until integration stable; root owns one final complete run.

Task1 andTask2 may build concurrently because they own disjoint trees and consume explicit interfaces. They must announce stable hashes before shared regression; no tests are claimed complete against changing code.

## Task3 — remove duplicate implementations

Starts after Task1/2stable/review. Own relocated protocol,confirmation,compiler,mechanism/common helper files and narrowly selected script hashing consumers; no layout changes.

- [x] Use original archive as reference; consolidate execution-step constants/shared assembly with explicit version array/parser policies. Keep exact outputs and consumed names.
- [x] Consolidate native worker transport/seal and dict/list walkers; retain actual patchtargets,exception/timeout semantics and original reference identities.
- [x] Consolidate exact hashing/schema-object primitives where contracts match; retain different atomic JSON writers and validationerror policies. Remove uncalled _support_ids only,with source lookup evidence.
- [x] Run focused semantic regressions/new helper tests,record actual source line/byte reductions and remaining intentional differences; independent diff review.

## Task4 — documentation,complete verification and cleanup record

- [x] Update README and active guides to the grouped entrypoints and architecture; retain historical work/snapshot paths. Add concise docs/code-structure.md.
- [x] Run fresh fullCPU suite with canonical discovery; preserve all2011mapped baseline cases and new cases. Verify representative new CLIs and old import configuration paths.
- [x] Check all original active files map correctly,fixtures/receipts and all313existing frozen code files unchanged,archive restorability. Record moves/removals/shared helpers in the cleanupmanifest without rewriting historical entries.
- [x] Independent whole-change review,resolve material issues,then report actual directory layout,removed duplication and test results. No new GPU experiment or follow-up feature scope.
