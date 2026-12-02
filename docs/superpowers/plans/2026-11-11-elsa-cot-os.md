# CoT + fixed OS implementation plan

Spec: `docs/superpowers/specs/2026-11-11-elsa-cot-os-design.md`.
Execute inline under the user's standing instruction to modify and run without confirmation. No Git repository: use file manifests and retain work evidence.

1. Add failing tests in `tests/test_elsa_cot_os.py` for family-first selection, partial/unmapped results, unchanged CoT stages (28 requests for one AST chunk), feature integrity and basename, three-weight WI. Implement in `contract_evidence/elsa_original.py` with a separate explicit profile; preserve default WI7 behavior.
2. Add failing tests for isolated original feature generation, three-tool native collection, completed predecessor gates and derived scoring. Extend `scripts/run_elsa_after.py`; no original author edits. Prepare feature manifests and mapping before any requests.
3. Run focused tests, a fresh code review and full `unittest discover`. Prepare offline all143, verify frozen inputs and source author hashes, then launch the frozen detached driver. Verify live progress and retained model identity.

Review focus: malformed/unmapped SWCs, failed experts vs safe negatives, partial transport failures, long-source feature/compression aliases, completed predecessor process identities. Assertions must inspect reported findings, real author prompt chaining, zero-call integrity failures and all143 evaluation denominators.

Verification: `.venv-vllm/bin/python -B -m unittest tests.test_elsa_cot_os tests.test_elsa_original tests.test_elsa_after -v`; full `.venv-vllm/bin/python -B -m unittest discover -s tests`. Record RED/GREEN, review and launch evidence under `work/elsa-paper-cot-20261111/`.
