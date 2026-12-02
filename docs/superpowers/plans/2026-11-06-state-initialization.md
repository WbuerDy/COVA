# State initialization evidence implementation plan

> Execute inline with executing-plans and test-driven-development; one fresh whole-change reviewer. No Git exists: preserve hash-identified before copies and study artifacts.

**Goal:** Distinguish contracts whose arithmetic differs only through state initialization, while never confusing deployment values with arbitrary entry values.

**Architecture:** Enrich existing state_relation facts with compiler-bound declaration initialization and construction/runtime write observations. Only a deliberately narrow, complete scalar lifecycle can certify a persistent value. Reuse the bounded arithmetic solver to establish in-range arithmetic for those immutable operands; unsupported lifecycles remain unknown.

**Tech Stack:** Existing Python/compiler AST/Z3/protocol; no production modules or dependencies added.

**Spec:** User-approved next step in chat and work/state-guard-counterexamples-20261105/analysis.txt, section 下一项应修复的通用事实缺口.

## Global constraints

- Own method, Qwen2.5-14B-Instruct, temperature1, full reports, existing candidate generation and fixed family scorer.
- Initialization is a construction-stage fact. Runtime writes, inheritance, constructor branches/arguments/calls, aliases, assembly or incomplete compilation must prevent an invariant certificate unless modeled explicitly. No general reachability or exploit claim.
- No contract-ID, variable-name or label-driven production rules. Preserve strict no-source packets, opaque identities, candidate citation permissions and unknown handling.
- Preserve the12-source cohort including zero-candidate c140. Before calls freeze code, exact jobs, initial plans, expected control results and real expansion policy. No retry-to-pass or hidden failures.
- Reuse8 prior control observations (4 sources twice) plus8 initialization controls (4 sources twice) per arm. All16 treatment controls must match before real expansion. Real scope is c045/c141/c143 twice per arm, only if current requests change; otherwise record no new real calls. Batch token ceiling1048576. No full143/ELSA/direct jobs or service restart.

## Review focus

1. Declaration defaults versus explicit zero/one and constructors overwriting them; safe and unsafe sources must differ at the actual wire boundary.
2. Runtime writes, sibling writes, inherited state, aliases, calls and inline assembly must not manufacture persistent values.
3. Compact and legacy AST shapes, missing or conflicting declaration identity, unsupported initializers and compiler versions remain conservative.
4. Metadata expansion must preserve candidate identities and existing symbol bindings; no unrestricted source/name strings or off-scope function citations.
5. Cached solver results and four transports must agree; removing lifecycle data must remove new proofs, and conditional witnesses must remain distinct from reachable exploits.

## Tasks

- [x] Task1: Add failing compiled tests in tests/test_state_initialization.py for initializer distinguishability, constructor overrides, runtime writes, inheritance/calls/aliases/assembly, malformed/missing metadata and retained strict packets. Implement lifecycle extraction/validation in evidence_packet.py. Use existing expression projection, opaque identifiers and bounded inventory.
- [x] Task2: Test and implement narrow immutable-scalar arithmetic proofs in evidence_semantics.py, integrate through evidence_grounding.py and evidence_grounded.py; preserve current unknown/risk channels. Exercise schema, compact grammar, validator and parser for safe versus unsafe initialization pairs.
- [x] Task3: Fresh whole-change review, reproduce/fix important findings, run complete test suite. Freeze and run paired16-control arms at temperature1. Validate actual expansion gate; run eligible representative requests only when it passes.
- [x] Task4: Audit143 offline candidate identities/coverage, report all calls/tokens and initialization pair results, real outcomes or explicit gate blocking, and unchanged historical hashes. Update README with current outcome.

**Verification commands:** .venv-vllm/bin/python -B -m unittest discover -s tests -p test_state_initialization.py -v; final .venv-vllm/bin/python -B -m unittest discover -s tests -q. Expected zero failures. Study commands and exact frozen manifests recorded under work/state-initialization-20261106.

**Interfaces:** state_relation.state_lifecycle is optional compiler evidence, not a verdict. state_initialization_proofs(packet,candidate) returns existing blocking_proofs-shaped records only when every bound reported arithmetic operation is in range under certified invariant scalar reads. The experiment consumes these through unchanged call_evidence/execute_evidence entrypoints.

## Outcome

1077 tests passed. Controls8/16→11/16, initialization1/8→4/8 (protected0/4→4/4, underflow1/4→0/4). All40 calls108770 tokens; treatment cost+12.28%. Real expansion blocked and verified, no full run. Immutable value0 now reaches the model but remains in risk-gap options; document this remaining integration gap rather than rerunning the frozen study. See work/state-initialization-20261106/analysis.txt.
