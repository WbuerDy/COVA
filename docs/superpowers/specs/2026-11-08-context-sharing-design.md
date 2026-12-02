# Lossless context sharing for large evidence requests

The user asks us to solve the c023/c133 context failures, drawing on ELSA but improving the method. Prior authorization permits implementation and experiments without another confirmation. The existing 27B run continues from its immutable snapshot.

## Evidence and choice

The existing candidate-group planner already partitions complete candidates. c023/C2 alone takes 104774 input tokens and c133/C5 takes 106880, exceeding the 98304 context window when reserving 8192 output tokens. Repeated expression subtrees, conditions, and state relationships dominate these requests. See work/context-capacity-20261108/profile.json.

The downloaded ELSA swaps source longer than 12000 characters for prepacked compressed Solidity; some files omit decisive execution logic. We reuse staged, compact evidence presentation but retain exact typed facts. See reference/elsa-source-findings.json in the same work directory for source citations.

Implement an explicitly opt-in shared_structures_v1 input encoding. It interns identical JSON dict/list subtrees into a deterministic acyclic shared table. It must expand to the exact original envelope, including all scalar types, array ordering, unknowns, function/modifier bindings, evidence IDs and citation permissions. Object-member order is canonical and nonsemantic. It performs no summarization, semantic pruning, candidate dropping or truth-informed selection. It does not change output schemas or vulnerability reasoning rules.

## Wire contract

- New module contract_evidence/evidence_encoding.py exposes POLICY='shared_structures_v1', encode_shared(data: dict) -> dict, expand_shared(data: dict) -> dict.
- Unencoded input contains none of the reserved keys $ref, shared_structures, shared_layouts, structure_encoding anywhere. Reject collisions. The pipeline's typed evidence is expected not to contain these keys.
- Ordinary envelopes shorter than 65536 UTF-8 bytes remain unchanged. An encoded envelope keeps its top-level keys in place, adds shared_structures (a mapping from lowercase s-prefixed integer IDs to JSON dict/list values), and structure_encoding (an object containing version=1 and explicit interpretation instructions).
- In nested data, exactly {"$ref":"s1"} means the exact value in the shared table, recursively expanded. References are representation aliases, never evidence IDs or new permissions. Global F/G/O/etc. IDs remain unchanged after expansion.
- Count repeated dict/list subtrees by canonical JSON; consider subtrees of at least 64 UTF-8 bytes appearing at least twice. Assign IDs deterministically while visiting sorted object keys and preserving array order. Store children before parents so definitions can reference only earlier IDs. Inline entries used fewer than twice after compaction until stable; eliminate unused entries. Definitions must be reachable and acyclic.
- Use encoded form only when its complete serialized size, including interpretation text and table, is smaller. On already encoded envelopes, validate and preserve the representation (idempotence), including when protocol_feedback is added at the top level.
- expand_shared validates version/shape, unknown references, cycles, unused definitions and reserved-key collisions. It rejects malformed encodings rather than silently changing semantics. Set a 64 MiB expanded-output limit and detect size during expansion to avoid reference amplification. Ordinary inputs are returned by value unchanged.

The final codec also interns repeated object field layouts. shared_layouts maps lowercase l IDs to sorted keys; ["@l1", value1, ...] represents one exact object with those keys in order. Dictionary keys must be unique, nonreserved strings; row arity is exact. Original arrays beginning with a reserved @lN marker are rejected. Layouts and reference tables must be reachable, metadata is fixed, and the expanded size limit includes restored key bytes. Ordinary evidence IDs S1/S2 remain valid scalar citations; lowercase aliases never become evidence IDs.

For the opt-in encoding, batch candidates with shared complete dependency closures together (dependency_overlap_v1). Seed a group with the largest remaining closure, then try candidates by weighted Jaccard overlap, marginal added fact bytes and natural ID order. Count each proposed rendered request exactly. All candidates and facts remain; group order may differ from natural candidate order. Reserve at most one complete context window for the final selection (context_bound_v1), an upper bound on any selection call that could pass the unchanged runtime context gate. Legacy packing and reservation remain unchanged.

## Integration

- Add optional input_encoding=None to analyze_evidence, grounded.render, and encode_envelope. Only grounded_evidence_v2 supports this encoding. Legacy configurations keep their exact existing wire format.
- Grounded review encoding occurs after reasoning cards have been constructed. Apply the same encoding to selection envelopes and corrections. Keep original evidence packets, checks, raw receipts and schemas intact.
- Freeze --shared-context as input_encoding=shared_structures_v1; include it in protocol, preflight proof, row/request plan and boundary reconstruction. Runtime/frozen policy drift is fatal. Packet/message/payload hashes retain their current meaning.
- Count exact model tokenizer tokens after encoding, including interpretation text. Existing complete-candidate partitioning, output reserve, total budget, correction limits, sample continuation and ledger accounting remain enforced.

## Validation and rollout

Tests establish literal round-trip semantics, no input mutation, determinism, idempotence, collision/cycle/dangling-reference rejection, and realistic nested repeated expressions. Integration tests exercise actual dry-run planning, fake-transport group/correction/selection requests and model-boundary rejection of tampered shared definitions. Preserve legacy tests.

Re-run all 143 records with the fixed tokenizer in CPU-only preflight, checking every initial candidate group. For c023/c133 measure original groups after deferred-context revelation, concrete local-body supplement cases, and explicitly described selection/correction stress envelopes. These are exact measured cases, not upper bounds over all reachable dynamic requests; runtime tokenizer and budget gates remain authoritative. Investigate any overflow in the actual repair analyses before claiming those analyses complete. No claim that fitting inputs proves better accuracy.

The current full experiment must not be killed or patched in place. Create separate frozen repair artifacts for c023/c133, using the same model, context/output/total budgets, candidate discovery and principal scoring. Run their two additional analyses with complete separate cost ledgers; keep those results explicitly separate from the running experiment's official aggregate. If resource isolation requires waiting, persist a durable continuation for this repair experiment. The choice of launching immediate serialized requests or waiting is left to the implementer after inspecting the active server queue.
