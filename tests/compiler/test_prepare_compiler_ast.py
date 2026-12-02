from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
import sys

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.common.schema import source_digest

ROOT = PROJECT_ROOT


class CompilerPreparationTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.analysis.prepare_compiler_ast'),
                             'Offline compiler AST acquisition is missing')
        from scripts.analysis.prepare_compiler_ast import prepare_record
        self.prepare = prepare_record
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name)
        self.compilers = ROOT / '.local-runtime/solcx'
        self.compiler = self.compilers / 'solc-v0.4.26'
        if not self.compiler.is_file():
            self.skipTest('Native solc 0.4.26 is not installed')

    def run_prepare(self, record, name='compile', **kwargs):
        return self.prepare(record, self.compilers, self.output / name, **kwargs)

    def test_open_pragma_retries_incompatible_syntax_and_respects_explicit_pin(self):
        versions = ('0.8.33', '0.5.17')
        local = self.output / 'compilers'
        local.mkdir()
        for version in versions:
            binary = self.compilers / ('solc-v' + version)
            if not binary.is_file():
                self.skipTest('The two fixture compiler versions are not installed')
            (local / binary.name).symlink_to(binary)
        source = 'pragma solidity >=0.5.0; contract C { function () external payable {} }'
        record = dict(id='open-pragma', filename='C.sol', source=source)
        automatic = self.prepare(record, local, self.output / 'automatic')
        self.assertEqual(automatic['compiler_ast']['status'], 'ok')
        self.assertEqual(automatic['compiler_ast']['provenance']['compiler']['version'], '0.5.17')
        self.assertEqual(automatic['compiler_ast']['files']['C.sol']['snapshot_id'], source_digest(source))
        self.assertEqual(automatic['ast_preparation']['compiler_calls'], 2)
        pinned = self.prepare(record, local, self.output / 'pinned', compiler=local/'solc-v0.8.33')
        self.assertEqual(pinned['compiler_ast']['status'], 'failed')
        self.assertEqual(pinned['ast_preparation']['compiler_calls'], 1)

    def test_multifile_generation_binds_individual_asts_and_exact_inputs(self):
        value = dict(id='two-files', filename='Main.sol',
            source='pragma solidity ^0.4.19; import "./Dep.sol"; contract Main is Dep {}',
            dependencies={'Dep.sol': 'pragma solidity ^0.4.19; contract Dep { uint8 public n; }'})
        original = copy.deepcopy(value)
        result = self.run_prepare(value)
        self.assertEqual(value, original)
        self.assertEqual(result['compiler_ast']['status'], 'ok')
        aligned = align_candidates(result)
        for path, file in aligned['files'].items():
            self.assertEqual(file['ast_validation']['status'], 'matched')
            self.assertEqual(file['index']['indexing_mode'], 'ast')
            names = {n['name'] for n in file['index']['ast_nodes'] if n['kind'] == 'ContractDefinition'}
            self.assertEqual(names, {Path(path).stem})
        changed = copy.deepcopy(result)
        changed['dependencies']['Dep.sol'] += '\n// different snapshot'
        for file in align_candidates(changed)['files'].values():
            self.assertEqual(file['index']['indexing_mode'], 'lexical_fallback')
            self.assertEqual(file['ast_validation']['status'], 'mismatch')

    def test_import_is_offline_and_rejects_changed_ast_payload(self):
        value = dict(id='import', filename='C.sol', source='pragma solidity ^0.4.19; contract C {}')
        compiled = self.run_prepare(value)
        imported = self.run_prepare(value, 'import', imported=compiled['compiler_ast'])
        self.assertEqual(imported['ast_preparation']['mode'], 'imported')
        self.assertEqual(imported['ast_preparation']['compiler_calls'], 0)
        self.assertEqual(align_candidates(imported)['files']['C.sol']['index']['indexing_mode'], 'ast')
        tampered = copy.deepcopy(compiled['compiler_ast'])
        tampered['files']['C.sol']['ast']['src'] = '0:1:0'
        failed = self.run_prepare(value, 'tampered', imported=tampered)
        self.assertEqual(failed['ast_preparation']['status'], 'invalid')
        self.assertEqual(align_candidates(failed)['files']['C.sol']['index']['indexing_mode'], 'lexical_fallback')

    def test_compile_error_even_with_zero_exit_is_explicit_fallback(self):
        result = self.run_prepare(dict(id='bad', source='pragma solidity ^0.4.19; contract C { function x( }'))
        self.assertEqual(result['compiler_ast']['status'], 'failed')
        self.assertTrue(result['compiler_ast']['diagnostics'])
        self.assertEqual(align_candidates(result)['files']['contract.sol']['index']['indexing_mode'], 'lexical_fallback')

    def test_missing_dependency_and_conflicting_pragmas_do_not_rewrite_source(self):
        value = dict(id='missing', source='pragma solidity ^0.4.19; import "./Missing.sol"; contract C {}')
        result = self.run_prepare(value)
        self.assertEqual(result['source'], value['source'])
        self.assertEqual(result['compiler_ast']['status'], 'failed')
        conflict = dict(value, dependencies={'Missing.sol': 'pragma solidity ^0.8.0; contract Missing {}'})
        result = self.run_prepare(conflict, 'conflict')
        self.assertEqual(result['compiler_ast']['status'], 'unavailable')
        self.assertEqual(result['ast_preparation']['compiler_calls'], 0)

    def test_explicit_incompatible_compiler_is_rejected_before_compile(self):
        value = dict(id='version', source='pragma solidity ^0.8.0; contract C {}')
        result = self.run_prepare(value, compiler=self.compiler)
        self.assertEqual(result['compiler_ast']['status'], 'unavailable')
        self.assertIn('version', result['compiler_ast']['reason'])
        self.assertEqual(result['ast_preparation']['compiler_calls'], 0)

    def test_malformed_import_diagnostics_are_explicit_invalid_fallback(self):
        from contract_evidence.compiler.compiler_ast import seal
        value = dict(id='diagnostics', source='pragma solidity ^0.4.19; contract C {}')
        artifact = self.run_prepare(value)['compiler_ast']
        for index, diagnostics in enumerate([None, ['error']]):
            with self.subTest(diagnostics=diagnostics):
                changed = seal(dict(artifact, diagnostics=diagnostics))
                result = self.run_prepare(value, 'invalid-' + str(index), imported=changed)
                self.assertEqual(result['ast_preparation']['status'], 'invalid')
                self.assertEqual(align_candidates(result)['files']['contract.sol']['index']['indexing_mode'], 'lexical_fallback')

    def test_timeout_archives_partial_output_and_never_claims_ast_success(self):
        binary = self.output / 'solc-v0.4.26'
        binary.write_text('#!' + sys.executable + '\nimport sys,time\n'
            'if "--version" in sys.argv:\n print("Version: 0.4.26")\n'
            'else:\n print("{partial", flush=True)\n time.sleep(2)\n')
        binary.chmod(0o700)
        result = self.run_prepare(dict(source='pragma solidity ^0.4.19; contract C {}'),
                                  'timeout', compiler=binary, timeout=0.2)
        self.assertEqual(result['compiler_ast']['status'], 'timeout')
        self.assertTrue(result['compiler_ast']['provenance']['execution']['external_timeout'])
        self.assertEqual(result['ast_preparation']['compiler_calls'], 1)
        self.assertEqual((self.output / 'timeout/stdout.json').read_text().strip(), '{partial')
        self.assertEqual(align_candidates(result)['files']['contract.sol']['index']['indexing_mode'], 'lexical_fallback')


class CompilerBindingTests(unittest.TestCase):
    def test_legacy_error_diagnostic_overrides_success_return_code(self):
        source = 'contract C {}'
        snapshot = source_digest(source)
        artifact = dict(ast={'id': 1, 'nodeType': 'SourceUnit', 'src': f'0:{len(source)}:0'},
            diagnostics=[{'severity': 'error', 'message': 'semantic failure'}],
            provenance=dict(snapshot_id=snapshot, input_source={'sha256': snapshot},
                execution={'returncode': 0}, compiler={'version': '0.4.26'}))
        value = dict(source=source, compiler_ast=artifact)
        file = align_candidates(value)['files']['contract.sol']
        self.assertEqual(file['ast_validation']['status'], 'failed')
        self.assertEqual(file['index']['indexing_mode'], 'lexical_fallback')
        self.assertEqual(prepare_evidence(value, {'SWC-101': 'Arithmetic'})['packet']['compiler']['status'], 'unknown')

    def test_mismatched_legacy_ast_cannot_contribute_types_or_version(self):
        source = 'contract C { function f(uint8 n) public { n = n + 1; } }'
        start = source.index('n + 1')
        ast = {'ast': {'nodeType': 'BinaryOperation', 'id': 1, 'src': f'{start}:5:0',
                       'operator': '+', 'typeDescriptions': {'typeString': 'uint256'}},
               'provenance': {'snapshot_id': 'wrong', 'input_source': {'sha256': 'wrong'},
                              'execution': {'returncode': 0}, 'compiler': {'version': '0.8.0'}}}
        value = dict(source=source, compiler_ast=ast, evidence=[])
        file = align_candidates(value)['files']['contract.sol']
        self.assertEqual(file['index']['indexing_mode'], 'lexical_fallback')
        self.assertEqual(file['ast_validation']['status'], 'mismatch')
        self.assertEqual(prepare_evidence(value, {'SWC-101': 'Arithmetic'})['packet']['compiler']['status'], 'unknown')

    def test_unbound_ast_is_not_treated_as_compiler_verified(self):
        source = 'contract C {}'
        value = dict(source=source, compiler_ast={'ast': {'id': 1, 'nodeType': 'SourceUnit',
                                                       'src': f'0:{len(source)}:0'}})
        file = align_candidates(value)['files']['contract.sol']
        self.assertEqual(file['index']['indexing_mode'], 'lexical_fallback')
        self.assertEqual(file['ast_validation']['status'], 'unverified')
