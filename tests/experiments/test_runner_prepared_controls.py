from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

from scripts.experiments import run_smartbugs_evidence as runner
from scripts.analysis.prepare_compiler_ast import prepare_record
from scripts.analysis.prepare_evidence_controls import verify_prepared_controls

ROOT = PROJECT_ROOT


class RunnerPreparedControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.originals = [dict(id='c', source='pragma solidity ^0.8.20; contract C {}', evidence=[])]
        self.records = [prepare_record(self.originals[0], ROOT/'.local-runtime/solcx', self.path/'ast')]
        for name, value in [('original-records.json', self.originals), ('records.json', self.records)]:
            (self.path/name).write_text(json.dumps(value))
        self.proof = verify_prepared_controls(self.originals, self.records)
        self.proof['files'] = {str(p.relative_to(self.path)): runner.sha256(p)
                              for p in self.path.rglob('*') if p.is_file()}
        self.write_proof()

    def write_proof(self):
        (self.path/'provenance.json').write_text(json.dumps(self.proof))

    def load(self):
        self.assertTrue(hasattr(runner, 'load_prepared_controls'))
        return runner.load_prepared_controls(self.path, self.originals)

    def test_verified_preparation_preserves_source_and_returns_exact_records(self):
        self.assertEqual(self.load(), self.records)

    def test_tampered_artifact_or_material_is_rejected_before_freeze(self):
        for name in ('records.json', 'original-records.json', 'ast/stdout.json'):
            with self.subTest(name=name):
                target = self.path/name
                before = target.read_bytes()
                target.write_bytes(before+b' ')
                with self.assertRaises(ValueError): self.load()
                target.write_bytes(before)

    def test_unpinned_material_escaped_paths_and_false_provenance_are_rejected(self):
        original = copy.deepcopy(self.proof)
        for change in ('unpinned', 'escape', 'summary'):
            self.proof = copy.deepcopy(original)
            if change == 'unpinned': self.proof['files'].pop('records.json')
            elif change == 'escape': self.proof['files']['../records.json'] = 'x'
            else: self.proof['prepared_records_sha256'] = 'wrong'
            self.write_proof()
            with self.subTest(change=change), self.assertRaises(ValueError): self.load()


if __name__ == '__main__': unittest.main()
