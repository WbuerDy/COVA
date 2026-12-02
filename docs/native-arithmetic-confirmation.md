# Native arithmetic confirmation

The local Slither/Z3 adapter establishes narrowly scoped unsigned range facts for SWC-101 candidates. It does not classify a contract as safe. A satisfiable overflow query means `not_proven`, not a vulnerability verdict; unsupported analysis remains `unknown`.

## Preparation and inference boundary

Run the preparation command with the compiler selected for that source:

```bash
.venv-vllm/bin/python scripts/analysis/prepare_arithmetic_confirmation.py input.json enriched.json \
  --solc .local-runtime/solcx/solc-v0.4.26
```

The command preserves the input record and adds `arithmetic_confirmation`. It refuses to overwrite an output and makes no model calls. The optional `static` dependency extra pins Slither 0.11.5 and z3-solver 4.15.4.0; the worker runs in `.venv-elsa` independently of the inference environment.

The local artifact retains source/compiler/worker hashes, byte coordinates, query counts and unsupported reasons. Only an anonymous `arithmetic_check` with backend/version, status `all_values_in_range` and scope `entry_arithmetic_range` enters the evidence packet. Source, identifiers, expressions, solver state and ground truth do not enter the model request.

An exact source-bound report must identify the proved operation. The lexical `return` wrapper may be stripped when the remaining expression exactly matches the native span. Nearby or broadly enclosing snippets cannot inherit a proof. Every contained arithmetic/call finding must be proved, so a safe outer operation cannot conceal an unsafe inner expression. For previously unlocated library reports, only a unique exact native call can supply a binding; this identity repair applies equally to proved and unproved calls.

The candidate receives `reported_arithmetic_in_range` only if every reported operation is directly bound and proved. Existing citation, deferred-context, category and verdict validation remain active. The model must cite the applicable proof when claiming blocking protection.

## Modeled semantics and limits

- Actual unsigned widths from 8 to 256 bits; addition and subtraction use unsigned bit-vector overflow conditions. Zero subtraction is included.
- Bounded acyclic function paths, require/assert, explicit reverts, conditions, assignments and flat state mappings. Mapping Select/Store preserves possible key aliasing. Incoming state remains arbitrary even when a constructor initializer exists.
- Universally proved implemented internal/private helper and library targets, without state reads/writes, modifiers or storage parameters. Actual call arguments must be atomic; the callee summary cannot cover arithmetic performed while evaluating its arguments. Successful return values are unconstrained values of their declared type.
- Binary operand syntax must be explicitly read-only. SlithIR can linearize short-circuit effects, so assignment/call/increment expressions inside Boolean or arithmetic operands are rejected before path traversal. Ordinary effect-free conjunctions remain supported. Mixed assignment-expression evaluation order is conservatively outside scope.
- Signed arithmetic, unmodeled casts/types/operators, loops, assembly, modifiers, inheritance-dependent dispatch, dynamic/external calls and unknown effects do not produce proofs. Affected functions fail closed to unknown. Unreached operations do not receive vacuous safety proofs.
- Defaults: 256 node/IR steps per function, 100 ms per solver query, 8 helper levels, 30 seconds per worker. Timeout or solver unknown provides no proof.

Artifact sealing protects against stale/damaged local data, not a malicious producer with write access who can reseal forged artifacts. The existing SWC-104 worker is unchanged.

## Validation record

The implementation plan, before snapshots, RED/GREEN logs, independent review ruling and frozen control comparison are retained in `work/smartbugs-arithmetic-20261101/`. This comparison uses the same 26 development controls as the previous protocol stage, the existing 14B/96K service and unchanged expectations/configuration. Development-control agreement is not full-dataset precision or F1. The 143-contract run and follow-up queues remain stopped.

Semantic references: [Z3 bit vectors](https://microsoft.github.io/z3guide/docs/theories/Bitvectors/) and [SlithIR](https://github.com/crytic/slither/wiki/SlithIR).
