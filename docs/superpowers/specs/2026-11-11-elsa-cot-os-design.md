# ELSA CoT with fixed expert selection

The user requests the paper's best overall CoT + tools configuration and explicitly authorizes designing the missing target-to-tool map. Use Mythril, Slither and SmartCheck, Qwen3.6-27B-FP8 and the same 143 frozen sources and family evaluator as ours. Preserve ELSA-main and all earlier runs.

The author slides (local `work/elsa-paper-evaluation-20261103/author-slides.pdf`, pages 12, 14, 16) describe expert OS and overall CoT+OS F1 .68, versus CoT+WI .65. Appendix Table 9 shows CoT+OS is not the SmartBugs-specific best. The source does not provide the expert map. This experiment is an investigator-designed transfer of the overall configuration, not a matched reproduction of .68.

## Fixed map and rationale

| Family | Expert | Rationale / limitation |
|---|---|---|
| arithmetic | mythril | Symbolic constraints and integer arithmetic detector |
| access_control | mythril | Symbolic reachability of unprotected transfers/destruction |
| front_running | mythril | Multi-transaction reasoning; heuristic assignment, not a claim of native SWC-114 completeness |
| reentrancy | slither | Reentrancy detectors and interprocedural data flow; also the slides' OS example |
| bad_randomness | slither | Weak PRNG detector |
| historical_other | slither | Uninitialized storage analysis; heterogeneous legacy union, not complete subtype coverage |
| unchecked_low_level_calls | smartcheck | Unchecked-call source rules |
| time_manipulation | smartcheck | Timestamp source rules |
| denial_of_service | smartcheck | Loop/gas/transfer pattern rules; not complete semantic DoS coverage |

Sources: author slides; installed, frozen tool implementations; official repositories https://github.com/ConsenSysDiligence/mythril, https://github.com/crytic/slither, https://github.com/smartdec/smartcheck. These motivate design choices, not measured optimality. Do not tune this map against the 143 results.

## Selection and integrity

Run all three unchanged SmartBugs author CoT pipelines on every contract. Each uses inspiration, analysis and technique-specific simulation, K=3, maximum five rounds. Each author's consensus returns at most one SWC. Project that SWC through the common frozen family policy first, then accept it only if this tool owns the family. Union accepted reports. This is post-consensus expert selection, not nine independent targeted detections; competing families assigned to one expert may suppress each other. Never read truth in inference or selection.

SWC-999 becomes benchmark_other then historical_other. Any valid but unmapped SWC remains a reported extra (and is scored), with explicit unsupported status. Malformed winners mark the tool invalid/incomplete; never a safe negative. Empty successful consensus is a negative. Missing/failed/empty native experts leave their assigned families unassessed; no fallback. Retain other completed experts' findings and score all 143 samples, including incomplete ones.

Run the author's eight feature extractors and combine script on an isolated neutral source tree. Freeze features, original code, sources, compression aliases, expert mapping and native runtime before model requests. Use basename cNNN with CoT's cNNN.sol compression and cNNN.sol.txt feature paths. No ZKP learned model on SmartBugs. Keep exact transport accounting and full-context guards.

Derive WI3 and each tool's consensus reports from the same calls, using the unmodified three-weight function in `ZKP_contract/LLM-assisted/CoT/GPT-3_5_turbo/Weighted_Integration.py` (.3/.2/.1, author float behavior). Explicitly distinguish this from SmartBugs' supplied WI7 module. Derived reports share inference cost; they are not independent repetitions.

Handle an already-completed predecessor by freezing validated terminal results before queue launch. Collect 429 native jobs only. Keep the model service and completed ours run unchanged. Stop the obsolete WI7 queue permanently; its frozen record remains available.
