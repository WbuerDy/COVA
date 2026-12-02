# State read versions and arithmetic guard proofs

> Execute inline with systematic debugging and TDD, then one fresh review of the complete change.

**Goal:** Bind a local unsigned arithmetic operation to a necessary guard evaluated over the same state/input versions, so checked arithmetic is not treated as an unresolved unprotected operation.

**Spec:** User-approved next step: generic state-version/operand/path relationships, representative validation only; own method, temperature1, unchanged full-report scorer and candidate generation.

**Architecture:** Reuse compiler-certified complete acyclic function metadata and source operation identities. A bounded relation between one operation and one necessary guard shares symbolic scalar/storage-slot values only when no intervening writes or calls can change them. Bit-vector arithmetic models unsigned wrapping. UNSAT of guard continuation plus wrap becomes a local blocking proof. SAT/unknown never becomes a vulnerability verdict. Before/overlapping guards are supported first; later rollback evidence remains available to the existing model, without a new proof claim.

**Stack:** Existing Python/AST/Z3/grounded schema. Modify existing evidence semantics, certificate retention and constraint composition; no new production module/dependency.

## Safety and scope

- Known pre0.8 compiler, exact direct report/operation binding, public/external function, no modifiers, loops or transfers, complete branch/operation inventory and AST operations.
- Support typed unsigned +/-, compound +=/-=; parameters, message value/sender, scalar state and simple indexed state reads. Storage keys must be pure typed inputs. Unsupported aliases/types/calls remain unknown.
- Guard must be a necessary predecessor on the operation's path, an enclosing if condition with its correct polarity, or require/assert containing the reported arithmetic. Guard call and condition must agree. Source order alone is insufficient.
- Any write that may change a read base/key/parameter invalidates version equality; identical address text is insufficient. Review established that source offsets cannot order sibling effects: until statement ordering is certified, reject every non-require/assert call in the entry and every relevant write after the guard, except the exact reported compound write. A pure overlapping guard expression still proves its own rollback independently of subsequent writes. All reported operations must be proved before a candidate is constrained.
- A checked wrapped expression can execute before require/assert rejects it: name the result a blocking/rollback proof, never an in-range execution proof. Do not turn SAT into an exploit or force vulnerabilities.
- Keep deferred context/refutation gates and independent guards. Do not change discovery, labels, model settings, or shared model service.
- Preserve raw failures/costs and frozen inputs; no full143/ELSA/direct model run. Full143 offline applicability scan is permitted.

## Work

- [x] RED paired tests for guarded/unguarded scalar and mapping arithmetic; guard expression itself; stale same-slot/key/input versions; wrong branch/function; unknown calls/aliases; mixed reports and malformed inventories; schema/compact grammar/parser consistency.
- [x] Implement minimal version relation and unsigned guard query in existing modules; GREEN focused tests. Confirm real c141/c143 arithmetic candidates receive an actual derived constraint, not just metadata.
- [x] Fresh whole-change review; reproduce and repair substantive findings, then full suite. Save before/final hashes (no Git). Final1048 tests pass; reviewer source-order counterexample repaired.
- [x] Freeze fixed representative sources before edit. Reused prior12,32 plans and215 frozen files. Paired controls4/8 to7/8; gate failed, so predeclared c141/c143 real expansion correctly blocked before any model call. No full run.
- [x] Analyze repairs/regressions, unresolved counts and all costs. Four protected errors repaired, one unchanged-request unprotected outcome became insufficient;16 calls/38,803 tokens. No new real efficacy metrics. Historical149 raw and prior215 frozen files verified unchanged. See work/state-guard-versions-20261105/analysis.txt.
