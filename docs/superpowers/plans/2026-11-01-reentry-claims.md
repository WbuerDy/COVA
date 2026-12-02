# Reentry mechanism consistency implementation plan

> **For agentic workers:** Execute inline with executing-plans and TDD; one fresh whole-change review.

**Goal:** Reject the two observed contradictory assessments through an explicit, evidence-bound mechanism assessment, while leaving out-of-scope reentry hypotheses unresolved rather than falsely safe.

**Architecture:** Only candidates with complete directly bound native reentry checks receive the new typed claim protocol. A model-declared repeat-withdrawal claim must cite its checked operations and agree with the verified protection; an unestablished or different claim has a dedicated mechanism gap. Unmodeled report-specific text restricts the repeat-withdrawal branch; text never becomes proof. JSON schema, grammar and semantic validation enforce the same rules. Existing workers and native certificates remain unchanged.

**Tech Stack:** Existing Python/jsonschema/xgrammar protocol, existing14B/96K service; no new dependency.

**Spec:** User-approved next step after work/smartbugs-reentry-20261101/RESULTS.txt: explicitly bind loss mechanism, evidence and protection; offline replay before another comparison. Source-free inputs, candidate-only scope, stopped143/follow-up queues persist.

## Global constraints

- A callback is an event, not proof of a loss. Require typed mechanism, loss condition, checked call references and protection relation, all preserved in assessment.
- Activate only for fully directly bound native checked SWC107 candidates; other inputs and schemas stay unchanged. Unknown or partial checks grant no new authority.
- Repeat-withdrawal branch: model explicitly selects the claim; native blocks relation and mandatory operation citation; no refutation before deferred context is resolved.
- Different/unresolved mechanism branch: insufficient with a report-bound reentry_mechanism gap, never supported/refuted merely from a callback or from absence of another certificate. Unmodeled report-specific semantic detail forbids narrowing to repeat withdrawal.
- Report scope hints only restrict possible claims; no names/descriptions/raw text enter model messages, and no text grants native protection.
- Add dedicated local gap handling that reveals retained deferred context when appropriate and otherwise returns unavailable/no_new_facts; no fabricated facts or hidden extra calls.
- Preserve source-free request validation, supplement identity, group selection and budget reserve. Old responses remain immutable artifacts, replayed under the new validator with explicit test claims.
- One final frozen26 comparison only after offline schema/parser/real-vocabulary grammar checks, full suite and independent review. Same records/expectations/config/14B96K,150000tokens batch,50000/record. No143/queue restart. Record failures honestly.
- NoGit: snapshots/manifests/diff instead of commits/worktree; no approval pause under existing authorization.

## Review focus

- A model-selected subtype must not erase an explicit incompatible report, or turn one scoped certificate into generic SWC107 safety.
- Mixed candidates/multiple reports/partial native checks, hidden deferred context and wrong operation IDs must not inherit authority.
- Schema and grammar must exclude contradictory typed combinations before generation; direct parser calls must reject the same contradictions.
- New gaps must work through real runtime/reconstruction without source leakage, infinite supplement retries or invented provider facts.
- Selection and output token reservation must account for the new fields and preserve valid claims without label inference.

## Task1 — Replay and typed mechanism contract

Files: contract_evidence/evidence_reentry_claims.py; tests/test_reentry_claims.py; tests/fixtures/reentry_claim_replay.json.

- [x] RED both saved false positives with explicit repeat-withdrawal claims, plus valid blocked/unknown alternatives and wrong bindings.
- [x] Implement shared claim policy/schema/validator helpers using existing native checks; no model invocation or free-text truth inference.
- [x] GREEN JSON schema, parser and compact grammar parity; typed alternatives handle complete/mixed/deferred evidence.

## Task2 — Integrate report scope, gaps and runtime

Files: reentry_confirmation.py; evidence_packet.py; evidence_grounded.py; evidence_supplement.py; tests/test_reentry_projection.py; tests/test_reentry_claims.py.

- [x] RED incompatible report description, immutable supplement/selection, real inference entry and bounded reserve cases.
- [x] Add restrictive anonymous report scope hint; route scoped claim/gaps through prompt, schema, parser, selection and supplement.
- [x] GREEN runtime/replay/negative controls; unrelated inputs unchanged; preserve native worker hashes.

## Task3 — Review and bounded validation

Artifacts: work/smartbugs-reentry-claims-20261101/.

- [x] Full suite; one fresh independent review; fix material findings with RED/GREEN and required suite.
- [x] Freeze code/input, verify real tokenizer grammar and offline accepted/rejected examples; run one26 comparison.
- [x] Verify requests/costs/queue state; report semantic acceptance separately from tests/control metrics.
