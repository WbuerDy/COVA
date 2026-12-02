# SmartBugs evidence-only correction

User direction (2026-10-31): give the LLM extracted evidence, not source; fix the observed code problems and rerun only SmartBugs. This execution is explicitly authorized. Default is strict: no full source, code snippets, raw expressions, arbitrary analyzer prose, or benchmark metadata on the model boundary. The optional question about allowing short snippets has not changed this default.

The previous source-plus-evidence implementation is paused at 752/777, with zk0201 at zero calls and no pending usage. Its results remain a separately labeled implementation comparison. The existing direct-source 14B SmartBugs baseline is already complete and will be referenced, not called again; new model calls are only for the 143 evidence-method samples and independent synthetic controls.

## Evidence boundary

Source/AST/tool artifacts stay local. Use existing conservative candidate alignment and safety context extraction to produce a fresh allowlisted semantic packet. Include all original candidates with configured target categories, including unlocated/ambiguous/rejected evidence with explicit limitations. Unknown-category reports remain in local audit and per-tool coverage counts; no fabricated category mapping, safety conclusion, or universal source-review questions. Preserve risk provenance, unknown tool capabilities, scoped guards, state/call ordering, conditional library effects and decisive missing facts.

Only candidate-related context is selected; shared facts and relations occur once. Represent expressions with typed operators, builtin roles, numeric constants and opaque variable IDs. No raw names/paths/comments/messages or source substrings. Local audit maps opaque IDs back to original source coordinates and reports. A packet validator and wire canaries guard this boundary.

Interface: `prepare_evidence(record, labels) -> {'packet': dict, 'audit': dict}`. Packet contains `candidates` with short `id`, `category`, `evidence_ids`; `evidence` is a list of unique typed facts. Other top-level fields document tools, coverage, semantics and strict source policy. `validate_packet(packet)` rejects unexpected shapes/text. Audit is never placed in model messages.

## Joint decision

One joint request normally returns all candidate checks and the principal prediction. No separate classification stage whose grammar is locked by earlier verdicts. Checks contain scoped evidence references, a brief bounded ASCII reason and supported/refuted/insufficient. Prediction label must agree with a selected supported candidate; no_target requires nonempty, fully refuted candidates; unresolved evidence without support yields null. Absence of candidates is explicit insufficient coverage, never safety.

The initial and correction grammars both admit all configured candidate labels, no_target and null; a single bounded correction may revise checks and prediction together after a known-usage protocol failure. No retry after uncertain model/usage metadata. No repeated inference to search for better benchmark labels. Reason capacity and finish_reason are enforced; output reservation is a planning bound, not a guarantee against model verbosity/truncation.

## Experiment

SmartBugs143 only, existing Qwen2.5-14B-Instruct BF16 service8114, 98304 context, 4096 output, temperature0, serverseed42, cumulative cap1048576. Keep raw requests/responses and actual token accounting. Preflight all143 with the deployed tokenizer and independently verify no-source packets and source/truth isolation before freezing. Run source-free synthetic controls first. Preserve the complete143 denominator, including extraction failures, abstentions and non-inference samples; report inference coverage separately.

Save immutable code/input/config hashes, independent output directory, per-sample ledgers, status heartbeat, comparisons against the already-frozen direct baseline and old source-plus-evidence implementation. These are development reruns after inspecting errors, not independent held-out proof. No old full predictions are reused as new results. Source-derived material hashes establish local input identity; equality of model-visible inputs is intentionally no longer required.

## Known failure targets

- Global library presence must not protect unrelated unchecked arithmetic.
- Guard source order and branch/modifier scope must remain explicit and conservative.
- Unknown tool capability or missing modifier must not become safety.
- A first-stage wrong verdict must not restrict a later classifier to no_target; use joint output.
- All model-bound text must be allowlisted semantics, never source or arbitrary tool prose.

