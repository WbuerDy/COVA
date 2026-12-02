"""Exact compiler/bytecode binding; current local compilers, no archived fixtures."""
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

from tests.support.paths import PROJECT_ROOT
from scripts.analysis.prepare_compiler_ast import prepare_record
from contract_evidence.collection.candidates import _source_files


class BytecodeLocationTests(unittest.TestCase):
    def compile(self, version='0.8.33', **kwargs):
        source = '// é\npragma solidity ' + version + ';\ncontract C { uint x; function f(uint n) public { x=n+1; } }'
        compiler = PROJECT_ROOT / '.local-runtime/solcx' / ('solc-v' + version)
        record = dict(source=source, evidence=[dict(id='pc', bytecode_location={'pc': 0})])
        with tempfile.TemporaryDirectory() as directory:
            result = prepare_record(record, compiler.parent, Path(directory) / 'out', compiler=compiler, **kwargs)
        self.assertEqual(result['compiler_ast']['status'], 'ok')
        return result

    def test_pc_request_captures_sealed_creation_and_runtime(self):
        for version in ('0.4.26', '0.8.33'):
            with self.subTest(version=version):
                artifact = self.compile(version)['compiler_ast']
                self.assertIn('contract.sol:C', artifact.get('contracts', {}))
                for phase in ('creation', 'runtime'):
                    value = artifact['contracts']['contract.sol:C'][phase]
                    self.assertEqual(value['bytecode_sha256'], hashlib.sha256(bytes.fromhex(value['object'])).hexdigest())
                    self.assertTrue(value['sourceMap'])

    def test_default_ast_only_and_explicit_bytecode(self):
        compiler = PROJECT_ROOT / '.local-runtime/solcx/solc-v0.8.33'
        record = dict(source='pragma solidity 0.8.33; contract C {}')
        with tempfile.TemporaryDirectory() as directory:
            plain = prepare_record(record, compiler.parent, Path(directory)/'plain', compiler=compiler)
            rich = prepare_record(record, compiler.parent, Path(directory)/'rich', compiler=compiler, include_bytecode=True)
        self.assertNotIn('contracts', plain['compiler_ast'])
        self.assertIn('contract.sol:C', rich['compiler_ast']['contracts'])

    def test_exact_pc_mapping_and_invalid_coordinates(self):
        from contract_evidence.compiler.bytecode_locations import map_pc_location
        from contract_evidence.compiler.compiler_ast import seal
        from contract_evidence.common.schema import digest
        record = self.compile()
        primary, files = _source_files(record)
        artifact = record['compiler_ast']
        # Hand-checked instruction starts 0(PUSH1),2(PUSH0),3(ADD),4(STOP).
        phase = artifact['contracts']['contract.sol:C']['runtime']
        phase.update(object='60ff5f0100', sourceMap='5:1:0;:;6:6:0')
        phase.update(object_sha256=digest(phase['object']), bytecode_sha256=hashlib.sha256(bytes.fromhex(phase['object'])).hexdigest(), source_map_sha256=digest(phase['sourceMap']))
        artifact = seal(artifact)
        location = dict(pc=2, kind='runtime', contract='contract.sol:C', bytecode_sha256=phase['bytecode_sha256'])
        mapped = map_pc_location(artifact, location, files, primary)
        self.assertEqual((mapped['status'], mapped['start'], mapped['end']), ('mapped', 4, 5))
        for change in (dict(pc=1), dict(pc=True), dict(pc=4), dict(kind='creation'), dict(bytecode_sha256='0'*64), dict(contract='other:C')):
            self.assertEqual(map_pc_location(artifact, dict(location, **change), files, primary)['status'], 'unresolved')
        damaged = copy.deepcopy(artifact)
        damaged['contracts']['contract.sol:C']['runtime']['sourceMap'] = '0:1:0'
        self.assertEqual(map_pc_location(damaged, location, files, primary)['status'], 'unresolved')
        for code, mapping in [('60', '0:1:0'), ('zz', '0:1:0'), ('00', '3:1:0'), ('00', '0:1:-1'), ('00', '0:1:9')]:
            bad = copy.deepcopy(artifact)
            phase = bad['contracts']['contract.sol:C']['runtime']
            phase.update(object=code, sourceMap=mapping, bytecode_sha256=hashlib.sha256(bytes.fromhex(code) if code != 'zz' else b'').hexdigest(), source_map_sha256=digest(mapping), object_sha256=digest(code))
            bad = seal(bad)
            self.assertEqual(map_pc_location(bad, dict(location, pc=0, bytecode_sha256=phase['bytecode_sha256']), files, primary)['status'], 'unresolved')

    def test_optional_codegen_failure_keeps_valid_ast(self):
        compiler = PROJECT_ROOT / '.local-runtime/solcx/solc-v0.8.33'
        parameters = ','.join('uint a'+str(i) for i in range(20))
        source = 'pragma solidity 0.8.33; contract C { function f('+parameters+') public pure returns(uint) { return a0; } }'
        with tempfile.TemporaryDirectory() as directory:
            record = prepare_record(dict(source=source), compiler.parent, Path(directory)/'out', compiler=compiler, include_bytecode=True)
        self.assertEqual(record['compiler_ast']['status'], 'ok')
        self.assertEqual(record['compiler_ast']['bytecode_attempt']['status'], 'failed')
        self.assertNotIn('contracts', record['compiler_ast'])
        from contract_evidence.compiler.compiler_ast import validate_artifact
        primary, files = _source_files(record)
        self.assertEqual(validate_artifact(record['compiler_ast'], files, primary)['status'], 'matched')

    def test_bytecode_payload_rejects_resealed_binding_and_generated_sources(self):
        from contract_evidence.compiler.bytecode_locations import map_pc_location
        from contract_evidence.compiler.compiler_ast import seal
        from contract_evidence.common.schema import digest
        record = self.compile()
        primary, files = _source_files(record)
        artifact = record['compiler_ast']
        phase = artifact['contracts']['contract.sol:C']['runtime']
        phase.update(object='00', object_sha256=digest('00'), sourceMap='6:6:0', source_map_sha256=digest('6:6:0'), bytecode_sha256=hashlib.sha256(b'\0').hexdigest())
        artifact = seal(artifact)
        location = dict(pc=0, kind='runtime', contract='contract.sol:C', bytecode_sha256=phase['bytecode_sha256'])
        self.assertEqual(map_pc_location(artifact, location, files, primary)['status'], 'mapped')
        for field, value in [('source_ids', {'contract.sol': 3}), ('ast_hashes', {}), ('compiler', {}), ('settings', {})]:
            changed = copy.deepcopy(artifact)
            changed['bytecode_attempt'][field] = value
            self.assertEqual(map_pc_location(seal(changed), location, files, primary)['status'], 'unresolved')
        changed = copy.deepcopy(artifact)
        changed['contracts']['contract.sol:C']['runtime']['generatedSources'] = [dict(id=0)]
        self.assertEqual(map_pc_location(seal(changed), location, files, primary)['status'], 'unresolved')
        changed_files = copy.deepcopy(files)
        changed_files[primary]['source'] += ' '
        self.assertEqual(map_pc_location(artifact, location, changed_files, primary)['status'], 'unresolved')

    def test_pc_resolves_dependency_file_and_conflicting_explicit_file(self):
        from contract_evidence.compiler.bytecode_locations import map_pc_location
        from contract_evidence.collection.report_locations import normalize_report_coordinates
        from contract_evidence.compiler.compiler_ast import seal
        from contract_evidence.common.schema import digest
        compiler = PROJECT_ROOT / '.local-runtime/solcx/solc-v0.8.33'
        record = dict(filename='A.sol', source='pragma solidity 0.8.33; import "B.sol"; contract A is B {}',
                      dependencies={'B.sol': 'pragma solidity 0.8.33; contract B { function f() public {} }'})
        with tempfile.TemporaryDirectory() as directory:
            record = prepare_record(record, compiler.parent, Path(directory)/'out', compiler=compiler, include_bytecode=True)
        primary, files = _source_files(record)
        artifact = record['compiler_ast']
        source_id = artifact['files']['B.sol']['source_id']
        phase = artifact['contracts']['A.sol:A']['runtime']
        mapping = '35:22:'+str(source_id)
        phase.update(object='00', object_sha256=digest('00'), sourceMap=mapping, source_map_sha256=digest(mapping), bytecode_sha256=hashlib.sha256(b'\0').hexdigest())
        artifact = seal(artifact)
        location = dict(pc=0, kind='runtime', contract='A.sol:A', bytecode_sha256=phase['bytecode_sha256'])
        self.assertEqual(map_pc_location(artifact, location, files, primary)['file'], 'B.sol')
        reports, audit = normalize_report_coordinates([dict(id='pc', bytecode_location=location), dict(id='conflict', file='A.sol', bytecode_location=location)], files=files, compiler_artifact=artifact, primary_file=primary)
        self.assertEqual(reports[0]['file'], 'B.sol')
        self.assertEqual(audit['conflict']['status'], 'conflict')
