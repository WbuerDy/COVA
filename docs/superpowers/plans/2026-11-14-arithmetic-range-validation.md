# Arithmetic Range Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans inline; one fresh final code reviewer.

**Goal:** Correct nested arithmetic operation binding and close only compiler-certified in-range arithmetic questions on real development inputs.

**Architecture:** Existing source/snapshot validation precedes exact AST interval selection for SWC-101 reports. A small interval checker supplies local blocking proofs for unsigned binary addition, subtraction and multiplication, accounting for supported nested expressions; modulo is bounded only conditional on successful evaluation and never receives a standalone no-division-by-zero certificate. Integrate through existing candidate proof, citation, grammar and gap rules.

**Tech Stack:** Python, local solc 0.4.26, unittest, existing local 14B service.

**Spec:** `docs/superpowers/specs/2026-11-14-balanced-evidence-training-design.md`, sections 1.1 and 4. This is the authorized next real-coverage step, not balanced corpus construction or full-run qualification.

## Global Constraints

- Preserve true unknowns, raw results, source identities and candidate coverage. No candidate filtering by desired predictions.
- Exact matching requires validated source offsets and compiler arithmetic anchors; repeated quote text is disambiguated only by explicit offsets. Multi-site and broad fragments retain their existing conservative handling.
- Proof is local arithmetic range, not successful entry, storage reachability, whole function safety or exploitability. Do not promote modulo/division-zero or other operations to safe.
- Typed state/index/input values are arbitrary within compiler ranges, independently at each read. No alias equality, immutable storage or external-call value relationship is assumed.
- Reject unsafe/unsupported arithmetic inside the proved expression. A bounded outer modulo must not erase an overflowing inner addition. Unknown compiler/type, lexical-only facts, incomplete report binding and deferred candidate evidence produce no proof.
- No usable Git metadata; use before-code snapshots, hashes and diff. Keep evidence artifacts. No new training or full experiments.

## Review Focus

- Exact nested source intervals must not silently drop additional quote sites or resolve mismatched offsets.
- Widths and type conversions must not erase narrowing/truncation or nested arithmetic issues.
- Zero-divisor uncertainty stays distinct from an outer operation's range; a standalone modulo report stays unresolved.
- All reported sites require coverage before a candidate-wide blocking proof; unsafe siblings cannot inherit safety.
- Bounds must hold across state changes and calls without inventing equal-value or reachability assumptions.

### Task 1: Exact arithmetic site binding

Files: `integration.py`, `hypotheses.py`, `evidence_packet.py`; new `tests/test_arithmetic_ranges.py`.

- [x] Add compiled nested-expression regressions: exact `%` and exact outer `+` bind separate operations, repeated same-line quotes bind by valid offsets; bad offsets/repeated unqualified quotes/multi-site fragments remain unresolved.
- [x] Run RED, then prefer exact arithmetic AST span after existing coordinate validation; expose direct arithmetic binding independently of whole-function shape. Preserve non-arithmetic behavior and candidate identities.
- [x] Run relevant alignment/projection and prior arithmetic tests.

### Task 2: Local arithmetic range certificates

Interface: `arithmetic_range_proofs(packet, candidate) -> list[dict]` in `contract_evidence/evidence_arithmetic_ranges.py`. Each proof supplies rule, operation_id, evidence_ids, result_bounds, bits, premises and scope. Return a full site set or an empty list; integrate only when no prior blocking proof exists.

- [x] Add RED tests for `(x % d) + 1`, bounded literal moduli, mixed integer widths and safe subtraction/multiplication, with manual expected endpoints.
- [x] Add rejection regressions for `+2` boundary overflow, nested overflow, zero-divisor report, signed input, narrowing conversions, unsupported/unknown nodes, incomplete binding and mixed-site candidates.
- [x] Implement a bounded recursive interval checker. Enforce each supported nested arithmetic result stays inside its own width; distinguish successful evaluation preconditions from established guards. Integer conversion accepted only with explicit unsigned target and safe supported operand, or typed opaque value without hidden arithmetic; never assert a call is safe.
- [x] Verify real prompt/schema/parser/citation/gap closure, including forced contradictory support and wrong-site evidence; run focused suite.

### Task 3: Review and bounded before/after validation

- [x] Freeze before/after code, source records, control labels and model request payloads before calls. Re-audit the same eight real inputs and all fourteen candidates; report all binding, certificate and gap changes.
- [x] Review the full implementation independently; fix material findings with RED→GREEN tests. Run complete project unittest suite.
- [x] Run fixed compiled safe/unsafe/unknown controls and the changed real c002 candidate pair with temperature 1 and seeds 42/73. Use identical source/AST records across arms and retain every response/failure/cost. Evaluate developer controls separately from real-candidate protocol observations; no independent P/R/F1 claim.
- [x] Preserve prior ten control requests/responses where identical; if changed, disclose and validate before claiming preservation. Record actual results, limitations, hashes and cleanup in README/ledger/verification report.

Completion: final1662 tests pass. Same8 real contracts/14 arithmetic candidates: proof coverage1→2, gap options164→131; actual c002 addition closes in both seeds, modulo remains unknown. Effective development controls4/16→12/16, two overflow positives remain insufficient in both seeds. One invalid pilot positive target is explicitly retained/separated; four separately frozen corrected-control calls bring total40 calls/189074tokens. No independent P/R/F1 improvement, training or full-run qualification. Original report/source identity, not anonymized packet IDs, defines pairing.
