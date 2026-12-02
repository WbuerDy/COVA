# Native reentry protection facts

The local verifier supplies scoped protection facts for repeated Ether withdrawal at an exactly reported call. It does not decide generic SWC-107 reports automatically. An exact call location does not identify whether a report alleges repeated withdrawal, a read-only oracle problem or another cross-contract interaction.

## Verified properties

`mutex` checks one compiler-resolved, zero-argument, straight-line modifier: test the actual boolean false, set it true, execute one placeholder, then clear it. Every externally callable entry that reads/writes state or calls outward must use the same verified mutex. Body writes to the mutex, alternate modifiers/reset entries, unlocked public state getters and unmodeled internal dispatch disqualify the certificate. No modifier name is trusted.

`prepaid_balance` checks a single address-to-unsigned mapping across all its writers and all Ether payouts. For each bounded acyclic path, at a callback and on successful exit, committed sender credit plus outgoing Ether must not exceed entry credit plus received Ether. Actual unsigned widths and modular arithmetic are modeled with integer constraints. Mapping accesses must refer to the actual sender. Credit writes after any callback and value payouts after an earlier callback are excluded. A single no-argument wrapper may reuse one target's checked execution; repeated/nested internal dispatch is excluded so received value cannot be credited twice.

Incoming credit and state are arbitrary. This establishes a repeated-withdrawal accounting property, not initial solvency, full contract safety or a guarantee about a foreign contract's oracle. Satisfiable/unknown solver outcomes never establish protection.

## Fail-closed limits

Inheritance/virtual dispatch, assembly, arbitrary local storage aliases, delegatecall/callcode, dynamic/library dispatch, destructive calls and contract creation are excluded. Unmodeled aggregate storage writes are excluded even in setup functions otherwise unrelated to credit: an old Solidity array-length underflow can enable arbitrary storage writes. Only modeled scalar/flat-mapping/contract-address state write shapes are admitted. Accounting paths also exclude unsupported IR/types and loops.

Default bounds are 256 CFG/IR steps per function, 100 ms per solver query and 30 seconds per worker process. Failure, unknown or timeout supplies no certificate and stays in the local audit.

## Preparation and boundary

```bash
.venv-vllm/bin/python scripts/analysis/prepare_reentry_confirmation.py input.json enriched.json \
  --solc .local-runtime/solcx/solc-v0.4.26
```

The command makes no model calls and refuses to overwrite output. It adds `reentry_confirmation` without changing other record fields. The worker uses the existing Slither0.11.5/Z3 4.15.4.0 environment and explicitly selected compiler. It reuses only syntax/type/span utilities from the unchanged arithmetic worker, recording and validating that dependency hash as well as source/compiler/worker identity.

Native coordinates, witnesses, source, names, hashes and entry inventories stay local. The packet carries only anonymous `reentry_check` metadata with scope `ether_repeat_withdrawal`. All reported operations must be directly bound and checked before a candidate receives `reentry_check_evaluations`. These evaluations do **not** enter `blocking_proofs`; supported/refuted/insufficient remain subject to normal model semantics, citation and deferred-context checks. Detector names and free-text descriptions cannot broaden proof authority.

The two prior native workers and their artifacts remain unchanged. Artifact sealing detects stale/damaged trusted data; it does not authenticate a malicious local producer.

## Validation

Compiler-backed positive and negative tests include lock bypass, modifier-only reset, wrong mapping key, conditional/late debit, refund after callback, second payout, duplicate received-value credit, storage aliasing, contract creation callbacks and array-based arbitrary writes. Projection tests check exact source/category/operation binding, stale dependency rejection, anonymous inference entry and the absence of forced generic SWC-107 refutation.

Review and one frozen26 comparison are recorded in `work/smartbugs-reentry-20261101/`. No attacker transactions were deployed as part of this stage. Control agreement does not establish full-dataset precision/F1. The 143-contract and follow-up queues stay stopped.

References: [Solidity security considerations](https://docs.soliditylang.org/en/v0.8.15/security-considerations.html?highlight=checks+effects) and [Slither detector documentation](https://github.com/crytic/slither/wiki/Detector-Documentation). The implementation uses installed APIs; no upstream detector implementation is copied.
