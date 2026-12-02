"""Resolve active source paths in a workspace or a frozen code snapshot."""
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

SCRIPT_PATHS = {
    'build_public_corpus.py': 'scripts/data/build_public_corpus.py',
    'collect_elsa143.py': 'scripts/data/collect_elsa143.py',
    'prepare_full_datasets.py': 'scripts/data/prepare_full_datasets.py',
    'prepare_small_model_data.py': 'scripts/data/prepare_small_model_data.py',
    'prepare_small_model_corpus.py': 'scripts/data/prepare_small_model_corpus.py',
    'prepare_compiler_ast.py': 'scripts/analysis/prepare_compiler_ast.py',
    'prepare_evidence_controls.py': 'scripts/analysis/prepare_evidence_controls.py',
    'prepare_arithmetic_confirmation.py': 'scripts/analysis/prepare_arithmetic_confirmation.py',
    'prepare_static_confirmation.py': 'scripts/analysis/prepare_static_confirmation.py',
    'prepare_reentry_confirmation.py': 'scripts/analysis/prepare_reentry_confirmation.py',
    'validate_evidence_controls.py': 'scripts/analysis/validate_evidence_controls.py',
    'tool_capabilities.py': 'scripts/analysis/tool_capabilities.py',
    'slither_arithmetic_worker.py': 'scripts/workers/slither_arithmetic_worker.py',
    'slither_failure_worker.py': 'scripts/workers/slither_failure_worker.py',
    'slither_reentry_worker.py': 'scripts/workers/slither_reentry_worker.py',
    'train_small_candidate.py': 'scripts/training/train_small_candidate.py',
    'predict_small_candidate.py': 'scripts/training/predict_small_candidate.py',
    'prepare_evidence_rl.py': 'scripts/training/prepare_evidence_rl.py',
    'train_evidence_rl.py': 'scripts/training/train_evidence_rl.py',
    'train_evidence_completion.py': 'scripts/training/train_evidence_completion.py',
    'probe_verified_terminal_correction.py': 'scripts/training/probe_verified_terminal_correction.py',
    'compare_evidence_correction_runs.py': 'scripts/training/compare_evidence_correction_runs.py',
    'run_elsa_after.py': 'scripts/experiments/run_elsa_after.py',
    'run_paired_experiment.py': 'scripts/experiments/run_paired_experiment.py',
    'run_small_large_evidence.py': 'scripts/experiments/run_small_large_evidence.py',
    'run_small_model_ablation.py': 'scripts/experiments/run_small_model_ablation.py',
    'run_smartbugs_evidence.py': 'scripts/experiments/run_smartbugs_evidence.py',
    'run_three_way_experiment.py': 'scripts/experiments/run_three_way_experiment.py',
    'evaluate_supported_reports.py': 'scripts/audits/evaluate_supported_reports.py',
    'audit_evidence_reference.py': 'scripts/audits/audit_evidence_reference.py',
    'audit_evidence_training_readiness.py': 'scripts/audits/audit_evidence_training_readiness.py',
    'owned_processes.py': 'scripts/runtime/owned_processes.py',
}


_SCRIPT_PATHS = SCRIPT_PATHS


def script_path(name, root=PROJECT_ROOT):
    """Return a grouped script path, accepting an existing historical flat file."""
    root = Path(root)
    name = Path(name).name
    relative = SCRIPT_PATHS[name]
    canonical = root / relative
    if canonical.is_file():
        return canonical
    historical = root / 'scripts' / name
    if historical.is_file():
        return historical
    return canonical


def package_sources(root=PROJECT_ROOT):
    """List package Python sources recursively, excluding bytecode caches."""
    package = Path(root) / 'contract_evidence'
    return sorted(path for path in package.rglob('*.py')
                  if path.is_file() and '__pycache__' not in path.relative_to(package).parts)
