# Failure Continuation Implementation Plan

> **For agentic workers:** Execute the agreed next step with isolated file ownership, TDD and fresh final review. This workspace has no Git metadata; preserve immutable snapshots and provenance instead of making commits.

**Goal:** Bind a failed native call through a private helper's returned Boolean to every caller's guarded effects, and prevent pre-entry authorization from being misrepresented as failure handling.

**Architecture:** A bounded compiler/source checker inventories the complete helper, all its references, caller bodies and applied modifiers. Project its structural observations into opaque evidence IDs and independently replay Boolean/guard/continuation relations against the packet before granting a protection proof. Unsupported relations stay unknown; separately exclude verified pre-execution facts from blocking witnesses under the explicit call-executed-and-failed premise.

**Tech Stack:** Existing Python evidence projection, local Solidity compilers, unittest, fixed14B verifier and existing two-seed candidate pilot.

**Spec:** `../specs/2026-11-14-balanced-evidence-training-design.md` §1.1; the accepted next-step description in `work/error95-evidence-20261114/report.txt` and `residual-c059-audit.txt`; user's instruction to continue completing it.

## Global Constraints

- No new training or full143 experiment. Preserve all previous failures, source labels and candidate denominators.
- Existing7input/21candidate source gold was frozen before model calls; preserve it and account for duplicates/seeds explicitly.
- Do not rewrite verdicts from reasoning keywords. Generation grammar, parser and program-relation evaluator must agree.
- No safety claim from mere result usage, event emission, call spelling, source order or visible caller count.
- Native compiler completeness is trusted only after source/AST identity and complete supported syntax coverage checks; missing/unsupported input is no proof.

## Review Focus

- Missing fourth caller, escaping function reference, inheritance/import ambiguity or truncated AST must invalidate completeness.
- Overwritten/negated result, reversed caller guard, unconditional debit and modifier suffix effects must not produce a safe proof.
- User functions named like events/builtins remain ordinary effects; argument helpers and casts must not disappear.
- Real post-call checks and modifier suffixes stay legal blocking witnesses when earlier authorization is excluded.
- Unrelated candidates and historical protocol replays keep their semantics; actual pipeline validation cannot be replaced by schema availability.

### Task1: Legacy positional binding

Files: `contract_evidence/context.py`, `tests/test_legacy_argument_names.py`.

- [x] Reproduce exact `names=[null]` argument loss and malformed/valid named controls.
- [x] Normalize only compiler-backed no-name sentinel; retain valid positional/named binding and conservative lexical behavior.
- [x] Verify all3c059caller bindings and show this fact alone does not certify protection.

### Task2: Complete compiler trace producer

Files: new `contract_evidence/compiler_failure_paths.py`, `tests/test_compiler_failure_paths.py`.

Interface: `analyze_private_failure_paths(source, index) -> list[dict]`. Trace binds native operation/helper/local Boolean/terminal return AST IDs, compiler event call IDs, complete caller reference count, each exact call/guard/success-effect AST ID and modifier invocation/definition/placeholder IDs. Initial grammar: assigned Boolean native call, event-only branch bodies, terminal unchanged return; pure-check prefixes and terminal success-only caller if; pure-check single-placeholder modifiers.

- [x] RED source-backed positive and missing-caller/overwritten-result/post-effect/shadowed-event negatives.
- [x] Check complete source/AST coverage and every declaration reference; unsupported cases return no trace.
- [x] Validate frozen c059 trace and focused compatibility tests.

### Task3: Projection and packet replay

Files: new `contract_evidence/evidence_failure_paths.py`; modify `evidence_packet.py`, `evidence_grounding.py`, `evidence_grounded.py`; focused protocol tests.

- [x] Map only exact AST operation/function/guard/call-relation IDs; incomplete candidate context cannot obtain a proof.
- [x] Add a narrowly typed trace field and validate its shape/reference ownership.
- [x] Independently check assigned Boolean, same returned symbol, complete caller bindings, false guard selection, success-effect paths and modifier continuation order.
- [x] Emit a blocking proof only for all reported operations and all certified callers; require actual relation witnesses in responses.
- [x] Test packet tampering, missing facts, deferred context and source replay, not just happy-path metadata.

### Task4: Pre-entry failure scope

Files: new `contract_evidence/evidence_failure_scope.py`, focused tests; root integration into grounding scope/schema/parser.

Interface: `failure_scope(packet, candidate, bound) -> dict` with per-operation exclusions and checked relationships, no recursive call to grounding.

- [x] RED c027 invalid blocking claims, conservative c022 caller-context retention, and real post-call/suffix controls.
- [x] Exclude only facts independently shown to precede the executed failed call; preserve uncertain and post-call contexts.
- [x] Reject c027 old invalid answers consistently before generation and during parsing; c022 remains unresolved because its actual upper caller is outside this bounded certificate.

### Task5: Validation and report

- [x] Freeze implementation; fresh independent review, material findings RED→GREEN, full unittest suite.
- [x] Replay immutable95 inputs offline with original identity reconciliation; no unrun candidate is counted improved.
- [x] Same21candidate/two-seed model comparison with exact payload reuse only; preserve remaining errors and old-correct regressions.
- [x] Verify targeted full supplementary pipeline behavior on real affected inputs; distinguish local pilot from end-to-end evidence.
- [x] Publish scope, residual limits, metrics and full-run gate; keep no-training/no-full-run constraint until quality validation passes.

Validation completed for this bounded implementation, not for the full-run quality gate. Final snapshot: `6d18b0a3e420b72096384a3a99b3494fe5955dc014044cbb0763f8944143f78a`; 1791 tests passed. Fixed pilot improved, but insufficient stayed 9/42 and actual c022/C9 was incorrectly refuted with the record incomplete. Full-run gate remains false. See `work/failure-continuation-20261114/report.txt` and `verification.json` for scopes, outcomes and remaining work.

## Review amendments before validation

The complete-caller claim includes source references, function-value escapes, dynamic self-dispatch and ABI selector collisions. Ordinary public/external visibility alone is not a closed entry. Unknown dispatch or incomplete source/AST coverage withholds the certificate. Exact ABI comparison uses optional `pycryptodome==4.4.0` (`pip install .[evidence]`); missing hashing support cannot grant a typed-dispatch certificate. This is a local failure-handling relation, not a reentrancy or whole-contract safety claim.

The same source-bound entry certificate gates exclusion of already-completed prefixes. Frozen historical packets without that certificate remain conservative. Fresh c027 can satisfy it; c022 has inheritance and an actual upper caller, so its preconditions stay unresolved in this bounded implementation. This is an explicit residual, not an inferred correction.

Deferred evidence forbids the new private-return proof; a second deferred report cannot borrow another site's certificate. Packet grouping retains structural references without granting citation permission.
