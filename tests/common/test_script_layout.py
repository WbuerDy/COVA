"""Behavior checks for grouped command entrypoints and sealed source paths."""
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


class ScriptLayoutTests(unittest.TestCase):
    def test_canonical_cli_help_runs_outside_the_workspace(self):
        script = ROOT / 'scripts/analysis/prepare_compiler_ast.py'
        self.assertTrue(script.is_file(), 'canonical grouped CLI must exist')
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(script), '--help'], cwd=directory,
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--output', result.stdout)

    def test_canonical_training_help_does_not_load_optional_backends(self):
        script = ROOT / 'scripts/training/train_evidence_rl.py'
        self.assertTrue(script.is_file(), 'canonical training CLI must exist')
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(script), '--help'], cwd=directory,
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--output', result.stdout)

    def test_workers_remain_siblings_and_keep_sealed_original_bytes(self):
        original_hashes = {
            'slither_arithmetic_worker.py': 'da42599d237a4dda1b0750e22ac899dd731db83692ddb6f5fd462eef29f66f0c',
            'slither_failure_worker.py': 'f846cb32b091c1369734e4ccf7b6ebf20a88d3885cb5cba2840756d6f7013bae',
            'slither_reentry_worker.py': '3cc93c75c3db589f233f6e42c5abd286d47926686156efd78e52b0d6e8303ef8',
        }
        for name, expected in original_hashes.items():
            moved = ROOT / "scripts/workers" / name
            self.assertTrue(moved.is_file(), "canonical worker must exist")
            self.assertEqual(hashlib.sha256(moved.read_bytes()).hexdigest(), expected)

    def test_script_aliases_share_canonical_metadata_and_patch_identity(self):
        self.assertTrue((ROOT/'scripts/runtime/owned_processes.py').is_file())
        old = importlib.import_module('scripts.owned_processes')
        canonical = importlib.import_module('scripts.runtime.owned_processes')
        self.assertIs(old, canonical)
        self.assertEqual(old.__spec__.name, 'scripts.runtime.owned_processes')
        self.assertEqual(Path(old.__file__), ROOT/'scripts/runtime/owned_processes.py')
        with mock.patch.object(old, '_layout_test_marker', 3, create=True):
            self.assertEqual(canonical._layout_test_marker, 3)

    def test_source_inventory_hashes_nested_runtime_and_bootstrap_dependencies(self):
        self.assertTrue((ROOT/'scripts/experiments/run_smartbugs_evidence.py').is_file())
        runner = importlib.import_module('scripts.experiments.run_smartbugs_evidence')
        hashes = runner.code_hashes()
        for relative in ('contract_evidence/common/schema.py', 'contract_evidence/_compat.py',
                         'contract_evidence/common/paths.py', 'scripts/__init__.py',
                         'scripts/experiments/__init__.py',
                         'scripts/experiments/run_smartbugs_evidence.py',
                         'scripts/workers/slither_failure_worker.py'):
            self.assertEqual(hashes[relative], hashlib.sha256((ROOT/relative).read_bytes()).hexdigest())

    def test_paired_inventory_hashes_imported_runtime_and_package_bootstraps(self):
        runner = importlib.import_module('scripts.experiments.run_paired_experiment')
        hashes = runner.preflight_code_hashes()
        for relative in ('scripts/__init__.py', 'scripts/runtime/__init__.py',
                         'scripts/runtime/owned_processes.py'):
            self.assertEqual(hashes.get(relative), hashlib.sha256((ROOT/relative).read_bytes()).hexdigest())

    def test_episode_manifest_binds_compatibility_and_bootstrap_sources(self):
        from tests.learning.test_prepare_evidence_rl import PrepareEvidenceRLTests
        runner = importlib.import_module('scripts.training.prepare_evidence_rl')
        with tempfile.TemporaryDirectory() as directory:
            args, _, _ = PrepareEvidenceRLTests().fixture(Path(directory))
            manifest = runner.prepare_dataset(**args)
        hashes = {Path(row['path']): row['sha256'] for row in manifest['implementation_files']}
        for relative in ('contract_evidence/__init__.py', 'contract_evidence/_compat.py',
                         'contract_evidence/common/paths.py', 'scripts/__init__.py',
                         'scripts/training/__init__.py'):
            self.assertEqual(hashes.get(ROOT/relative), hashlib.sha256((ROOT/relative).read_bytes()).hexdigest())

    def test_prepared_control_snapshot_contains_importable_grouped_dependencies(self):
        runner = importlib.import_module('scripts.analysis.prepare_evidence_controls')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'records.json'
            source.write_text(json.dumps([dict(id='missing-import', source=
                'pragma solidity ^0.8.20; import "./Missing.sol"; contract C {}', evidence=[])]))
            output = root/'prepared'
            proof = runner.prepare_controls(source, output)
            for relative in ('contract_evidence/__init__.py', 'contract_evidence/_compat.py',
                             'contract_evidence/common/paths.py', 'scripts/__init__.py',
                             'scripts/analysis/__init__.py',
                             'scripts/analysis/prepare_compiler_ast.py',
                             'scripts/workers/slither_arithmetic_worker.py'):
                copied = output/'code_snapshot'/relative
                self.assertTrue(copied.is_file(), relative)
                self.assertEqual(copied.read_bytes(), (ROOT/relative).read_bytes())
                self.assertEqual(proof['files']['code_snapshot/'+relative],
                                 hashlib.sha256(copied.read_bytes()).hexdigest())
            result = subprocess.run([sys.executable,
                str(output/'code_snapshot/scripts/analysis/prepare_compiler_ast.py'), '--help'],
                cwd=directory, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_script_path_resolves_existing_historical_snapshots(self):
        self.assertTrue((ROOT/'contract_evidence/common/paths.py').is_file())
        from contract_evidence.common.paths import script_path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root/'scripts/run_smartbugs_evidence.py'
            old.parent.mkdir()
            old.write_text('historical')
            self.assertEqual(script_path('run_smartbugs_evidence.py', root), old)
            canonical = root/'scripts/experiments/run_smartbugs_evidence.py'
            canonical.parent.mkdir()
            canonical.write_text('canonical')
            self.assertEqual(script_path('run_smartbugs_evidence.py', root), canonical)

    def test_frozen_driver_loader_executes_grouped_and_historical_sources(self):
        self.assertTrue((ROOT/'scripts/experiments/run_three_way_experiment.py').is_file())
        runner = importlib.import_module('scripts.experiments.run_three_way_experiment')
        for relative in ('scripts/experiments/run_smartbugs_evidence.py',
                         'scripts/run_smartbugs_evidence.py'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root/'config.json').write_text(json.dumps({'fresh_inputs_only': True}))
                driver = root/'code_snapshot'/relative
                driver.parent.mkdir(parents=True)
                driver.write_text('marker = "frozen source"\n')
                loaded = runner.evidence_driver(root)
                self.assertEqual(loaded.marker, 'frozen source')
                self.assertEqual(Path(loaded.__file__), driver)
