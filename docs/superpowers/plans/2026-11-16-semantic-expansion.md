# Semantic expansion implementation plan

Spec: ../specs/2026-11-16-semantic-expansion-design.md
Workspace: work/semantic-expansion-20261116/

The user has authorized inline implementation and module-only validation.
There is no Git metadata, so use baseline.tar.gz, hashes and review diffs. Retain
the workspace as the rollback/audit record. No Git initialization, installs,
network, model/GPU/analyzer runs, dataset/fixtures/frozen-history edits.

1. Location precision and verified scopes: shared source/alignment_scopes.py,
   bounded expansion and neutral-line snapping in collection/report_locations.py,
   focused additive tests. Keep precise and uncertain association fields distinct.
2. Blind-spot structure rules: modular source/blind_spots package, narrow hooks in
   source/opaque_regions.py and semantic_dependencies.py if needed, BS1..BS4 with
   complete-scope refusal semantics and positive/negative focused tests.
3. Truth-free slices and evaluator: source/evidence_slices.py, independent slice
   validation and evaluation-only registry, evaluator/CLI additions and tests.
   The extractor API accepts files, graphs, seed nodes and fixed policy only;
   it does not inspect gold/report labels. Integrate with grouping in Task4.
4. Grouping and routing integration: scope/rule/reason dedup, OPAQUE three-tier
   metadata and boundary attachment, uncertain consensus handling, BS suppression
   and same-rule k-hop merge, actual slices, public projection/config propagation.
   Add end-to-end behavior and tampering tests. Consume Tasks1..3 APIs without
   duplicating their logic.
5. Narrow runtime integration (split from Task4 for disjoint parallel ownership):
   prepare/grounded/discovery/workflow/CLI max-ambiguity config, supplement cache
   and history preservation, unresolved-gap no_target guard and archive exclusion.
   Task4 owns candidates/projection; Task5 owns evidence_packet.py and runtime.
6. Independent cross-module review, scoped fixes, full CPU suite, fixed143-case
   validation, input/history/test inventory checks and concise results in chat.

Empirical verification follow-ups (new failures, unchanged thresholds/registry):

7. Repair legacy SourceUnit container compatibility: actual cached/native solc0.4.9
   omits root src/id, while genuine children retain byte ranges. Bind the validated
   single-source wrapper and consistent child namespace (cached0/native-1), never
   synthesize a root coordinate/ID. Typed-root and adversarial checks remain.
8. Fix malformed call-option metadata crashes and migrate FullMethod test setup
   to the requested timeout coverage policy. Healthy runs still complete; timeout
   examples retain their provenance and cannot automatically produce no_target.
   Re-run the complete suite and identical143records after these reviewed fixes.

Tasks1..3 have disjoint code ownership and can run concurrently. Task4 starts once
their interfaces are stable; reviewers receive archived diff + focused test logs.
No controller product fixes skip review. Reviews cover spec and quality, with a
fresh broad final review after integration.

| Interface | Producer -> consumer | Preflight resolution |
|---|---|---|
| verified scopes/precision | Task1 -> Task4 | AST IDs, original coordinate audit, no scope span core credit |
| blind feature registry | Task2 -> Task4 | concrete node IDs, rule IDs, SWCs, positive witnesses and unknown refusals |
| graph nodes/edges | existing graph/Task2 -> Task3/4 | no fake control adjacency; new fields additive, deterministic |
| evidence slice | Task3 -> Task4 | API agreed before integration; archive noise excluded |
| public metadata | Task4 -> packet validator | local rich data separate from source-free allowlist |
| metrics | Task3 -> final audit | old strict semantics preserved; new precision exclusions explicit |

Each task adds meaningful failing tests first and records RED/GREEN evidence.
The baseline source archive contains526files; baseline2173testIDs,145input files
and545historical/frozen files are hashed in workspace/before.json. Existing test
assertions must not be weakened to make routing/coverage changes pass.
