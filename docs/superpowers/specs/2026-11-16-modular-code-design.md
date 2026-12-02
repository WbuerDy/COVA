# Modular evidence code layout

The user explicitly requests substantive redundant-code removal and functional module classification. The previous twelve unused-binding cleanup left102production modules and32scripts flat, so it did not address this structural requirement. This change physically relocates implementations, groups tests, and consolidates verified duplicate implementations. Existing model/reward/protocol behavior remains the baseline.

## Ownership

The complete frozen old→new mapping is work/modular-code-20261116/layout.json (SHA-25665880d972e040128aa29b4e60ce0407eb0d02a99521730a4209e8e2148417315). It maps100implementation modules,32Python scripts,one shell launcher and178test/support modules exactly once. Existing basenames remain; there will be no parallel old implementation copies.

Production groups: common; source; compiler; confirmations; collection; evidence/model,protocol,runtime; verification/core,arithmetic,execution,effects; runtime; learning; data; evaluations; baselines. These avoid collisions with former root module names. Package initializers remain empty except the root compatibility registration. Root keeps VERSION, __main__, and one small compatibility implementation.

Scripts group by data,analysis,workers,training,experiments,audits,runtime. Slither workers stay siblings and retain their actual worker-source bytes where possible. Tests mirror functional groups plus experiments/support; fixtures remain physically at tests/fixtures. Canonical discovery is `python -m unittest discover -s tests -t .`.

## Compatibility and paths

Active imports and patch targets use canonical paths. Preserve old contract_evidence.X and scripts.X imports through exact-name lazy aliases returning the same canonical module object, not copies or stub implementations. Maintain canonical __name__,__package__,__spec__,__loader__,__file__, and shared monkeypatch/state identity in both import orders. Preserve importlib.import_module,find_spec,and from-package imports. Do not redirect unknown names, eagerly import optional backends, or provide hundreds of forwarding files. Historical physical `python scripts/X.py` paths move to the documented grouped paths; historical snapshots remain unchanged.

Keep contract-evidence,python -m contract_evidence,and execution.py. Root discovery/source identity helpers live in common/paths.py: PROJECT_ROOT points to the parent of contract_evidence in both a workspace and a frozen code snapshot; script_path(name,root=PROJECT_ROOT) resolves the mapped new script location, with an explicit old-layout fallback only for an existing historical snapshot; package_sources(root=PROJECT_ROOT) recursively returns package Python files. It must not select work,datasets or caches. Script bootstrap roots use their actual new depth. Frozen-driver readers accept known old/new layouts, while newly frozen commands and inventories use canonical paths.

Update hardcoded provenance/source paths,recursive inventories,confirmation worker paths,subprocess commands,CLI defaults and test fixture/root paths. Current limited inventories also bind newly required shared/bootstrap code. Preserve existing observations,source ranges,validation errors and frozen receipts. Never rewrite historical data or source-snapshot manifests to make a new layout appear old.

## Verified redundancy removal

1. Share v4/v5 execution-step instruction constants and common schema/observation/reserve assembly. Retain version-specific array policy (v5prefixItems) and parsing (v4duplicate rejection,v5normalization), exact instruction/schema output and consumed entrypoints. Observation builders must receive the correct version policy; do not alias v4 to v5.
2. Share native worker transport and artifact sealing. Retain adapter-specific input validation/messages,schemas,request fields,findings/calls collections,venv interpreter .absolute(),timeout process-group kill,raw JSON behavior,stderr clipping,and worker hashes. Existing patch targets remain operational.
3. Share the identical dictionary/list preorder walker; retain order,original-object identity,and tuple/scalar exclusion. Existing consumed names remain aliases.
4. Consolidate proven identical byte/file hash and JSON-object primitives where actual contracts match; retain materially different JSON acceptance,formatting,atomic-write/durability policies and wrappers. Do not merge merely similar helpers.
5. Remove the uncalled private _support_ids first-proof shim. A complete repository and non-frozen work lookup found no callers; _support_sets and OR-proof semantics remain. This explicit new request supersedes the previous cleanup's conservative preservation note, which remains historical.

No legitimate protocol implementation is deleted merely because it has a historical filename. No model training,new datasets,network installation,service changes or stopped benchmark resumption belongs to this refactor.

## Verification

New import-alias behavior requires meaningful RED→GREEN tests using fresh processes, module identity, canonical metadata,patch propagation,lazy optional dependencies,unknown names and both import orders. New path/worker helpers exercise real existing files and fresh temporary snapshot layouts. Shared code uses existing semantic regressions plus focused tests for walker identity/order and worker failure paths. Do not replace assertions with weaker layout-only checks.

Before edits,449source/test/doc/config files were archived; baseline discovery collected2011distinct tests without executing them. Preserve every original test method and verify their IDs after applying the module mapping, not merely a similar total. Keep the16fixture files and all datasets/models/ELSA-main/previous work/results/frozen code unchanged. Run the complete CPU suite after integration and check documented CLIs. No Git metadata exists: use sealed archive/hash inventories/diffs and retain them for rollback.
