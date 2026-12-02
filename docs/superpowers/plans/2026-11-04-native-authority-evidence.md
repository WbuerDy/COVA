# Native authority evidence repairs

Goal: improve our candidate-level joint verification and security-context reconstruction, addressing observed c132 visibility loss and c119 category confusion. ELSA is an evaluation reference, not the implementation being run.

Architecture: extend existing typed evidence projection and candidate constraints. Derive conditional relationships from exact compiler-bound operations, never labels, analyzer prose, or tool votes. Keep guard applicability and final verdict separately assessed.

Tech stack: Python unittest, Solidity compiler AST, existing grounded_evidence_v2 runtime and structured generation.

Spec: docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md. Later user instructions override its single-label output: retain all supported reports, temperature 1, no ELSA/direct baseline run.

1. Add failing compiler-backed tests for implicit public visibility and function-typed parameter ambiguity, including legacy AST and stale-artifact fallback. Preserve verified AST visibility in evidence_packet.py.
2. Add failing positive/negative tests for native delegatecall authority and selfdestruct hypotheses. Bind conditional risk to exact operations and caller parameters; preserve guards, reject return-check-only authority refutations, leave missing or ambiguous bindings unresolved. Add category-specific questions in the current grounded protocol.
3. Run focused checks then the full unittest suite. Prepare a small frozen own-method temperature-1 experiment with positive/negative controls and c119/c132. Record every failure and all tokens; no full dataset or baseline experiments.
4. Review final changes and summarize observed effects and remaining uncertainty. Do not infer full-dataset improvement from selected cases.

Ruling: this workspace has no Git repository; preserve before copies and a work ledger in work/ours-native-authority-20261104 instead of making a worktree or commits. Existing approved design and explicit user instructions authorize inline execution without another approval round. Keep frozen historical runs immutable.

Completion: all tasks completed. Final source checks cover 967 passing tests; final frozen run is experiment_results/ours-native-authority-temp1-20261104-v6. Four control gates passed before running c132/c119, both recovered without extra categories. Earlier failed controls remain in the analysis and cost ledger; v5 was preflight-only and superseded after review. No baseline/full dataset run. Full evidence: work/ours-native-authority-20261104/analysis.txt and verification.json.
