# Evidence-bound reentry claims

The model first states a loss mechanism, its checked operation IDs and entry IDs. Only candidates whose reported operations are all directly bound to positive native reentry checks use this protocol. Partial, unknown or stale checks cannot activate it. The underlying native verifier and its limits are described in [native-reentry-confirmation.md](native-reentry-confirmation.md).

`ether_repeat_withdrawal` means payouts exceeding committed credit. A bound native protection for that mechanism requires a consistent `blocks/refuted` assessment and a checked operation citation. Deferred context must be requested before refutation. A possible callback alone does not establish this loss.

`unresolved_reentry` retains `unknown/insufficient` with a report-bound `reentry_mechanism` request. The local provider may reveal deferred facts but cannot invent a report's intended exploit. Once local context is exhausted, an unresolved mechanism remains incomplete. There is no automatic promotion to supported or refuted.

An exact call location or the generic SWC-107 category does not independently identify the loss mechanism. Selection of the repeat-withdrawal branch for a position-only report remains a model interpretation. A certificate for that property is not proof against read-only oracle attacks or all cross-contract effects; `no_target` concerns the retained, interpreted hypotheses only.

To prevent discarding a distinct reported claim, nonempty report metadata beyond the structural whitelist restricts the protocol to the unresolved branch. Ambiguous original-report identity also restricts it. Only the enum `reentry_scope_hint` enters the packet; raw descriptions, detector names and source remain local. This conservative restriction may reduce coverage until report mechanisms can be represented and bound independently.

One shared variant definition governs the JSON schema, generation grammar and semantic validator. The claim appears first during constrained generation. Exact operation and entry lists survive group selection. Candidate-context requests use one canonical report anchor; mechanism requests can refer to any retained report. The dedicated output reserve includes the new structured fields.

Validation artifacts live in `work/smartbugs-reentry-claims-20261101/`: immutable replay of the two prior false positives, compiler-backed runtime tests, real-vocabulary offline acceptance/rejection, and one frozen26 comparison. These are development controls, not dataset precision/F1 or attacker transaction validation. The 143-contract and follow-up queues remain stopped.
