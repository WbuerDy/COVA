import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from contract_evidence.collection.capabilities import resolve_profile


class InstalledCapabilityTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.analysis.tool_capabilities'),
                             'Installed rule inventory must be connected to profiles')
        from scripts.analysis.tool_capabilities import local_profile
        self.local_profile = local_profile
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def slither(self):
        prefix = '.venv-elsa/lib/python3.10/site-packages/'
        self.write(prefix + 'slither_analyzer-1.0.dist-info/METADATA', 'Name: slither-analyzer\nVersion: 1.0\n')
        self.write(prefix + 'slither/detectors/all_detectors.py',
                   'from slither.detectors.example import Check\n')
        self.write(prefix + 'slither/detectors/example.py',
                   'class Check:\n    ARGUMENT = "unchecked-lowlevel"\n')
        return dict(tool='slither', version={'stdout': '1.0\n', 'stderr': ''},
                    argv=['slither', '{source}', '--json', '-'])

    def test_registered_native_rule_supports_only_its_audited_category(self):
        spec = self.slither()
        profile = self.local_profile(self.root, spec)
        resolved = resolve_profile(dict(spec, capability_profile=profile))
        self.assertEqual(resolved['categories'], {'SWC-104': 'supported'})
        self.assertNotIn('SWC-107', resolved['categories'])

    def test_unregistered_file_or_mapping_alone_cannot_create_capability(self):
        spec = self.slither()
        spec['category_map'] = {'invented': 'SWC-107'}
        self.write('.venv-elsa/lib/python3.10/site-packages/slither/detectors/all_detectors.py', '')
        self.assertEqual(self.local_profile(self.root, spec)['categories'], {})

    def test_relative_registry_imports_used_by_real_slither_resolve(self):
        spec = self.slither()
        self.write('.venv-elsa/lib/python3.10/site-packages/slither/detectors/all_detectors.py',
                   'from .example import Check\n')
        self.assertEqual(set(self.local_profile(self.root, spec)['categories']), {'SWC-104'})

    def test_different_package_version_or_selection_stays_unknown(self):
        spec = self.slither()
        spec['version']['stdout'] = '2.0\n'
        self.assertEqual(self.local_profile(self.root, spec)['categories'], {})
        spec = self.slither()
        spec['argv'].extend(['--exclude', 'unchecked-lowlevel'])
        self.assertEqual(self.local_profile(self.root, spec)['categories'], {})

    def test_smartcheck_installed_rule_has_hashed_source_but_no_unlisted_negative(self):
        import hashlib
        package = self.root / '.local-runtime/npm/lib/node_modules/@smartdec/smartcheck'
        jar = package / 'jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'
        jar.parent.mkdir(parents=True)
        (package / 'package.json').write_text(json.dumps({'version': '2.0.1'}))
        with ZipFile(jar, 'w') as z:
            z.writestr('solidity-rules.xml', '<Rules><Rule><RuleId>SOLIDITY_UNCHECKED_CALL</RuleId>'
                       '<Patterns><Pattern><XPath>//expression</XPath></Pattern></Patterns></Rule></Rules>')
        spec = dict(tool='smartcheck', version={'npm_version': '2.0.1',
                    'jar_sha256': hashlib.sha256(jar.read_bytes()).hexdigest()},
                    argv=['java', '-jar', str(jar), '-p', '{source}'])
        profile = self.local_profile(self.root, spec)
        self.assertEqual(set(profile['categories']), {'SWC-104'})
        self.assertEqual(profile['categories']['SWC-104']['status'], 'supported')
        self.assertTrue(profile['categories']['SWC-104']['basis'][0]['sha256'])
        spec['version']['jar_sha256'] = '0' * 64
        self.assertEqual(self.local_profile(self.root, spec)['categories'], {})

    def test_mythril_default_registered_module_uses_native_swc_metadata(self):
        prefix = '.venv-mythril/lib/python3.10/site-packages/'
        self.write(prefix + 'mythril-1.0.dist-info/METADATA', 'Name: mythril\nVersion: 1.0\n')
        self.write(prefix + 'mythril/analysis/swc_data.py', 'REENTRANCY = "107"\n')
        self.write(prefix + 'mythril/support/support_args.py', 'class Args:\n    use_integer_module = True\n')
        self.write(prefix + 'mythril/analysis/module/loader.py',
                   'from mythril.analysis.module.modules.calls import Calls\n'
                   'class Loader:\n    def _register_mythril_modules(self):\n        self._modules.extend([Calls()])\n')
        self.write(prefix + 'mythril/analysis/module/modules/calls.py',
                   'class Calls:\n    swc_id = REENTRANCY\n')
        spec = dict(tool='mythril', version={'stdout': 'Mythril version v1.0\n'},
                    argv=['myth', 'analyze', '{source}', '-o', 'json'])
        profile = self.local_profile(self.root, spec)
        self.assertEqual(set(profile['categories']), {'SWC-107'})

    def test_storage_pointer_capability_requires_the_registered_specific_rule(self):
        spec = self.slither()
        name = '.venv-elsa/lib/python3.10/site-packages/slither/detectors/example.py'
        self.write(name, 'class Check:\n    ARGUMENT = "uninitialized-storage"\n')
        self.assertEqual(set(self.local_profile(self.root, spec)['categories']), {'SWC-109'})
        self.write(name, 'class Check:\n    ARGUMENT = "uninitialized-state"\n')
        self.assertEqual(self.local_profile(self.root, spec)['categories'], {})

    def test_gas_limit_capability_requires_active_pattern_not_other_gas_or_empty_rule(self):
        import hashlib
        package = self.root / '.local-runtime/npm/lib/node_modules/@smartdec/smartcheck'
        jar = package / 'jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'
        jar.parent.mkdir(parents=True)
        (package / 'package.json').write_text(json.dumps({'version': '2.0.1'}))
        with ZipFile(jar, 'w') as archive:
            archive.writestr('solidity-rules.xml', '''<Rules>
                <Rule><RuleId>SOLIDITY_GAS_LIMIT_IN_LOOPS</RuleId><XPath>//forStatement</XPath></Rule>
                <Rule><RuleId>SOLIDITY_DOS_WITH_THROW</RuleId><Patterns/></Rule>
                <Rule><RuleId>SOLIDITY_EXTRA_GAS_IN_LOOPS</RuleId><XPath>//forStatement</XPath></Rule>
                </Rules>''')
        spec = dict(tool='smartcheck', version={'npm_version': '2.0.1',
                    'jar_sha256': hashlib.sha256(jar.read_bytes()).hexdigest()},
                    argv=['java', '-jar', str(jar), '-p', '{source}'])
        self.assertEqual(set(self.local_profile(self.root, spec)['categories']), {'SWC-128'})

