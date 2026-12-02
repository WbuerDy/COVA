# Precision-preserving structural evidence for candidate alignment

## Intent and authority

The user explicitly requests autonomous code changes, maximum useful coverage,
and preservation of existing precision. Do not wait for approval or questions.
The previous candidate-only run is complete: fixed atomic-statement-v1 covers
201/221 mapped annotations; one further annotation is unmapped. Its 7,250 pool
entries, 5,553 distinct neural SWC hypotheses, all native observations, and model
parameters are frozen. No end-to-end detector experiment is requested.

The remaining twenty locations contain sixteen function headers, two global
initializers, one bare closing brace and one closing brace on an otherwise
covered if/throw line. Existing executable bodies are already geometrically
covered. One annotated global blockNumber is never read and cannot support an
entropy-to-randomness witness. Do not force its inclusion. These observations
motivate generic source rules, never per-record or annotation-driven selectors.

## Non-negotiable metric and precision rules

- Preserve the complete old hypothesis set, primary anchors, model wires, native
  group partitions, static votes, and routing decisions byte/content identically.
  New material is an immutable overlay keyed to existing entries/anchors. It may
  supply structural context, never a new vulnerability hypothesis or vote.
- Do not label a structurally verified context as a confirmed vulnerability.
  AST parentage is a scope proof, not a data/control dependence edge or consensus.
- Keep atomic-statement-v1 and its 201/221 result unchanged. Report separately
  (a) exact typed structural evidence coverage: old atomic spans plus validated
  signature/modifier/initializer evidence, and (b) diagnostic evidence-envelope
  coverage additionally including tightly justified closing delimiters. Never
  silently rename either as the old candidate recall or as detection accuracy.
- Existing precision has not been measured on fully adjudicated TP/FP labels.
  Prove preservation of the exact candidate/hypothesis set, so there are no new
  false-positive candidate claims. If numerical precision is requested, report
  unavailable without complete independent labels; unannotated is not negative.
- No benchmark truth enters source selection, query construction or training.
  Freeze all source-derived overlays before opening annotations to score them.
- No new model training, no ELSA data, no new dependency installation, no fake
  offsets, no function-body blanket coverage, no modifying old experiments.

## Exact source projections

Source identity uses complete compiler-validated sources, snapshots and actual
AST IDs, with byte/character normalization matching existing source helpers.
Every projection retains the raw AST node binding and a separately named source
subregion with a reproducible derivation. Never shrink a FunctionDefinition and
pretend that is its original src range.

Selected origins follow the existing build_pool_geometry eligibility exactly:
exclude invalid native groups, native NOISE/BOUNDARY and non-operations; normalize
neural ast_id from ast_node_id and origin id as neural:<signal_id>. Unsupported
atomic boundaries are distinct from invalid AST bindings. Every origin retains
its actual (entry_id, anchor_id) pair, with no cross-product inference.

1. **function_signature**: for a real selected operation within a concrete
   FunctionDefinition, project only definition start through the actual opening
   brace of its compiler-bound body. Include complete modifier references in the
   signature. Bind membership by the AST ancestor chain; record scope-only basis.
   No signature is produced solely because a function exists.
2. **modifier_invocation**: project an actual ordered ModifierInvocation used by
   such a function. Resolve its declaration ID and retain ordinal and placeholder
   information. Any unresolved/ambiguous modifier remains diagnostic, not an
   invented callee or causal path. Do not credit the whole modifier body.
3. **global_initializer**: project a real state-variable declaration and its
   initializer (plus only a source-verified semicolon) when a selected operation
   has a positively established reference/data path to that same declaration.
   Match referencedDeclaration IDs; reads and writes differ. A variable only
   assigned, shadowed, or used in events is not evidence of a selected operation's
   dependency. Preserve initialization/write epoch limitations explicitly.
   This is declaration/initializer context: always mark a mutable state's runtime
   initialization epoch as unproven; reference identity alone is not proof that
   the initial value survives arbitrary transactions or unknown assembly writes.
   Derive the backward chain from actual selected operations, not benchmark
   category names, variable spelling, or nearby declarations.
4. **closing_delimiter_context**: project the actual final brace of a compiler-
   bound Block only when all its executable contents are already covered in the
   unchanged core atomic union (including nested executable leaves). Link exact
   block/parent IDs and existing covered origins. Always diagnostic/context-only;
   exclude it from typed structural-anchor coverage, votes and hypotheses.

Each overlay item carries file, snapshot, original AST binding, exact projection,
owning declaration, role, proof IDs, linked existing entry/anchor IDs, context_only
true, static_vote false, and hypothesis_added false. Canonicalize/deduplicate
equal source role projections while preserving every associated parent.

Shared identity uses canonical UTF-8 JSON with sort_keys=true, ensure_ascii=false,
separators=(',',':'), allow_nan=false. Hash role/file/snapshot/ast_binding/
projection/scope only; aggregated proofs and parent associations are excluded
from identity. Store associations explicitly as sorted pairs of entry_id and
anchor_id in addition to compatibility parent lists. Proofs must remain scoped
to their actual association(s), not distributed across all parents.

## Architecture and interfaces

- New `source/structural_context.py`: trusted context extraction, exact signature,
  modifier, and closing-delimiter projections and independent reconstruction.
  `build_scope_contexts(record, native, pool, atomic) -> {items, unavailable}`.
- New `source/initializer_context.py`: independent initializer/declaration read
  dependencies. `build_initializer_contexts(record, native, pool, atomic) ->
  {items, unavailable}`. Must not import structural_context to keep tasks disjoint.
- Both item schemas: `role`, `file`, `snapshot_id`, `ast_binding` (ast_node_id/kind/
  start/end/compilation_id), `projection` (start/end/quote_sha256), `scope`
  (kind/ast_id), `proofs` (association-scoped list),
  `parent_entry_ids`, `parent_anchor_ids`, `context_only:true`, `static_vote:false`,
  `hypothesis_added:false`. Identifier is `context:` + canonical content hash.
  `associations:[{entry_id,anchor_id}]` preserves the exact pair relationship.
  Use half-open Python character projections; raw binding preserves actual
  normalized index coordinates. A helper may add equivalent byte evidence.
- Shared source helpers are owned by Task 1 in structural_context.py:
  `source_catalog(record,native) -> {files,refs}` (refs keyed internally by
  compilation identity and actual AST id across validated source units),
  `selected_origins(record,native,pool,atomic,catalog=None) -> list[origin]`, and
  `context_item(*,role,file,snapshot_id,ast_binding,projection,scope,associations,proofs)`
  / `merge_context_items(items)` implementing the fixed schema
  and association-safe identity. Task 2 imports these helpers after interface
  freeze, without editing their file. Helpers verify source/AST/pool authority;
  native baseline for validate_pool is reconstructed from original native groups
  and actual static votes, not the candidate pool itself.
  `files[path]` holds source/snapshot_id/index/context/compilation_id; refs maps
  (compilation_id,ast_node_id) to (file,normalized_node,raw_node). Compilation
  identity binds the complete validated compiler input/dependencies, not pragma.
  Selected origin records contain entry_id/anchor_id/file/snapshot_id/ast_id/kind/
  start/end/function_ast_id. The canonical neural anchor_id is neural:<signal_id>.
  Proof objects each carry their own associations and preserve ref/write barriers.
- New `evaluations/candidate_precision.py`: frozen inventory equivalence audit,
  optional independently adjudicated scoped TP/FP/U metrics, precision admission
  gate that refuses missing judgment, and source-only overlay integration checks.
  `audit_preserved_candidate_set(before_pool, after_pool) -> {valid,issues,...}`;
  `scoped_precision(candidates, judgments) -> {TP,FP,U,available,precision,bounds}`.
  Absence of a judgment is U. Conflicting labels or unknown IDs are errors.
- Root integrates overlays in a new immutable experiment controller. Parent v3
  code is archived/executably verified before edits. Parents remain by sealed
  reference; no rewritten parent pools. Independently rebuild expected overlays
  to reject tampered source, spans, roles, associations, coverage and proofs.
- Typed-coverage and delimiter-envelope policies have distinct IDs and explicit
  allowed roles. All five baseline arms get the same overlay procedure before
  a label read. Score all 221+1 sites under all three named metrics.
  Four parent arms reside in sealed experiment-v2/pools and sft_recovery resides
  in sealed experiment-v3/pools; use an explicit arm-to-parent inventory.

## Verification and boundaries

Real-solc RED/GREEN tests must cover Solidity 0.4.x and modern ASTs, UTF-8, braces
inside literals/comments, abstract/interface functions, modifier resolution and
order, global read versus write LHS, compound updates, local shadowing, constants,
unused seeds, reassignment before use, event-only uses, missing reads, cross-file
identity, wrong AST IDs, broadened projections, incomplete block bodies, forged
parents and exact preserved hypotheses/votes. Source validation failures are
explicit unavailable results or errors, never guessed evidence.

Freeze a source-only external-control input set, then source policies/code before
the benchmark overlays. Use complete external records/compiler artifacts already
available; no new analyzer/model calls are necessary for unchanged candidates.
Report test fixture evidence separately from semantic precision certification.
Final report must clearly distinguish more complete evidence/location support
from discovery of a new vulnerability or improvement in classifier weights.
