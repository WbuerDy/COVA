"""Legacy imports must preserve one lazy module with canonical metadata."""
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class ModuleAliasTests(unittest.TestCase):
    def run_fresh(self, source):
        result = subprocess.run(
            [sys.executable, '-c', textwrap.dedent(source)], cwd=ROOT,
            text=True, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def check_order(self, old_first):
        self.run_fresh(f'''
            import importlib
            import importlib.util
            import sys
            from unittest.mock import patch
            old = 'contract_evidence.schema'
            new = 'contract_evidence.common.schema'
            try:
                spec = importlib.util.find_spec(new)
            except ModuleNotFoundError:
                spec = None
            assert spec is not None, 'canonical module must be discoverable'
            old_spec = importlib.util.find_spec(old)
            assert old_spec.name == new, old_spec.name
            names = (old, new) if {old_first!r} else (new, old)
            first = importlib.import_module(names[0])
            metadata = (first.__name__, first.__package__, first.__spec__, first.__loader__, first.__file__)
            second = importlib.import_module(names[1])
            assert first is second
            assert first is sys.modules[old] is sys.modules[new]
            assert metadata == (first.__name__, first.__package__, first.__spec__, first.__loader__, first.__file__)
            assert first.__name__ == new
            assert first.__package__ == 'contract_evidence.common'
            assert first.__spec__.name == new
            assert first.__loader__ is first.__spec__.loader
            assert first.__file__.endswith('/contract_evidence/common/schema.py')
            assert importlib.util.find_spec(old) is first.__spec__
            assert importlib.util.find_spec(new) is first.__spec__
            from contract_evidence import schema
            from contract_evidence.common import schema as canonical
            assert schema is canonical is first
            with patch(old + '.digest', return_value='old patched'):
                assert canonical.digest({{'a': 1}}) == 'old patched'
            with patch(new + '.digest', return_value='new patched'):
                assert schema.digest({{'a': 1}}) == 'new patched'
        ''')

    def test_old_first_preserves_canonical_metadata_and_patch_identity(self):
        self.check_order(True)

    def test_new_first_preserves_canonical_metadata_and_patch_identity(self):
        self.check_order(False)

    def test_registration_and_lightweight_imports_leave_optional_backends_lazy(self):
        self.run_fresh('''
            import importlib.abc
            import sys
            blocked = {'torch', 'transformers', 'peft', 'trl', 'datasets', 'slither', 'z3'}
            class BlockOptional(importlib.abc.MetaPathFinder):
                def find_spec(self, fullname, path=None, target=None):
                    assert fullname.split('.')[0] not in blocked, 'eager optional import: ' + fullname
            sys.meta_path.insert(0, BlockOptional())
            import contract_evidence
            assert not [name for name in sys.modules if name.startswith('contract_evidence.') and name != 'contract_evidence._compat']
            from contract_evidence import schema, small_model_training, evidence_completion_training
            assert small_model_training.__name__ == 'contract_evidence.learning.small_model_training', 'legacy imports must resolve canonically'
            from contract_evidence.learning import small_model_training as canonical
            assert small_model_training is canonical
            assert not blocked.intersection(sys.modules)
        ''')

    def test_unknown_legacy_names_are_not_redirected(self):
        self.run_fresh('''
            import importlib
            import importlib.util
            import contract_evidence
            assert importlib.util.find_spec('contract_evidence.not_a_registered_module') is None
            try:
                importlib.import_module('contract_evidence.not_a_registered_module')
            except ModuleNotFoundError as error:
                assert error.name == 'contract_evidence.not_a_registered_module'
            else:
                raise AssertionError('unknown module was redirected')
            try:
                getattr(contract_evidence, 'not_a_registered_module')
            except AttributeError:
                pass
            else:
                raise AssertionError('unknown attribute was redirected')
        ''')

    def test_aliases_across_deferred_evidence_import_cycles_share_identity(self):
        self.run_fresh('''
            import importlib
            old = importlib.import_module('contract_evidence.evidence_steps')
            try:
                spec = importlib.util.find_spec('contract_evidence.evidence.protocol.evidence_steps')
            except ModuleNotFoundError:
                spec = None
            assert spec is not None, 'canonical evidence protocol module must be discoverable'
            new = importlib.import_module('contract_evidence.evidence.protocol.evidence_steps')
            assert old is new
            from contract_evidence import evidence_packet
            from contract_evidence.evidence.model import evidence_packet as canonical
            assert evidence_packet is canonical
            assert callable(new.parse_checks)
        ''')


if __name__ == '__main__':
    unittest.main()
