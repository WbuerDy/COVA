"""Report coordinates retain their units and only bind unique compiler nodes."""
from pathlib import Path
import unittest
from contract_evidence.collection.analyzers import _adapt


class NativeCoordinateTests(unittest.TestCase):
    def test_slither_preserves_individual_byte_spans_not_union_of_lines(self):
        raw = dict(check='reentrancy-eth', elements=[dict(type='node', source_mapping=dict(
            filename_relative='C.sol', lines=[2], start=30, length=9)), dict(type='node', source_mapping=dict(
            filename_relative='C.sol', lines=[2], start=50, length=9))])
        values = _adapt(raw, dict(format='slither'), 'C.sol', Path('/tmp'), {'C.sol': 'C.sol'})
        self.assertEqual([v.get('source_byte_range') for v in values], [dict(start=30, length=9), dict(start=50, length=9)])


class ReportLocationTests(unittest.TestCase):
    def prepared(self, source, version="0.8.33"):
        import tempfile
        from tests.support.paths import PROJECT_ROOT
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from contract_evidence.collection.candidates import _source_files
        from contract_evidence.compiler.compiler_ast import validate_artifact
        from contract_evidence.source.source_index import build_program_index
        compiler = PROJECT_ROOT / '.local-runtime/solcx' / ('solc-v' + version)
        with tempfile.TemporaryDirectory() as temporary:
            record = prepare_record(dict(source=source), compiler.parent, Path(temporary)/'compile', compiler=compiler)
        primary, files = _source_files(record)
        check = validate_artifact(record['compiler_ast'], files, primary)
        for path, file in files.items():
            file['index'] = build_program_index(file['source'], file['snapshot_id'], check['files'][path])
        return record, primary, files

    def bind(self, source, evidence, version="0.8.33"):
        from contract_evidence.collection.report_locations import normalize_report_coordinates, bind_report_locations
        record, primary, files = self.prepared(source, version)
        normalized, audit = normalize_report_coordinates(evidence, files=files, compiler_artifact=record['compiler_ast'], primary_file=primary)
        return normalized, audit, bind_report_locations(normalized, files, audit)

    def test_utf8_bytes_bind_exact_call_and_keep_original(self):
        source = '// é\npragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n} }'
        start = source.index('a.call')
        report = dict(id='r', source_byte_range=dict(start=len(source[:start].encode()), length=10))
        normalized, audit, bound = self.bind(source, [report])
        self.assertNotIn('location_range', report)
        self.assertEqual(normalized[0]['location_range'], dict(start=start, end=start+10, quote='a.call("")'))
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(source[bound['r']['start']:bound['r']['end']], 'a.call("")')
        self.assertIsInstance(bound['r']['function_ast_id'], int)
        self.assertEqual(audit['r']['original'], report)

    def test_same_line_two_calls_and_broad_function_are_ambiguous(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public { a.call(""); a.call(""); } }'
        reports = [dict(id='line', lines=[2]), dict(id='broad', location_range=dict(start=source.index('function'), end=len(source)-2))]
        _, _, bound = self.bind(source, reports)
        self.assertEqual([bound[r['id']]['status'] for r in reports], ['ambiguous', 'ambiguous'])

    def test_invalid_byte_boundary_and_contradiction_do_not_bind(self):
        source = '// é\npragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n} }'
        start = source.index('a.call')
        reports = [dict(id='utf8', source_byte_range=dict(start=4, length=1)),
                   dict(id='conflict', source_byte_range=dict(start=len(source[:start].encode()), length=10), lines=[2])]
        _, audit, bound = self.bind(source, reports)
        self.assertEqual(bound['utf8']['status'], 'unresolved')
        self.assertEqual(bound['conflict']['status'], 'conflict')

    def test_missing_pc_binding_preserves_independent_source_coordinate(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n} }'
        _, audit, bound = self.bind(source, [dict(id='r', lines=[3], bytecode_location=dict(pc=0))])
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(audit['r']['coordinates']['bytecode_location']['status'], 'unresolved')

    def test_point_uses_smallest_operation_not_identifier(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call(""); a.call("");\n} }'
        _, _, bound = self.bind(source, [dict(id='point', source_point=dict(line=3, column=14, column_base=0, column_unit='character'))])
        self.assertEqual(bound['point']['status'], 'mapped')
        self.assertEqual(bound['point']['start'], source.rindex('a.call'))

    def test_function_report_expands_all_category_sinks(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n a.call("");\n} }'
        start, end = source.index('function'), source.rindex('}')-1
        _, _, bound = self.bind(source, [dict(id='function', category='SWC-107', source_byte_range=dict(start=start, length=end-start))])
        self.assertEqual(bound['function']['status'], 'expanded')
        self.assertEqual(len(bound['function']['anchors']), 2)
        self.assertEqual([a['start'] for a in bound['function']['anchors']], [source.index('a.call'), source.rindex('a.call')])
        self.assertIn('function_category_sink_refinement', bound['function']['basis'])

    def test_function_header_drift_refines_but_not_unknown_category(self):
        source = 'pragma solidity 0.8.33;\ncontract C {\n function f(address a) public {\n a.call("");\n }\n}'
        _, _, bound = self.bind(source, [dict(id='known', category='SWC-107', lines=[3]), dict(id='unknown', category='unknown', lines=[3])])
        self.assertEqual(bound['known']['status'], 'expanded')
        self.assertEqual(len(bound['known']['anchors']), 1)
        self.assertEqual(bound['unknown']['status'], 'unresolved')

    def test_function_105_refinement_excludes_zero_value_and_custom_methods(self):
        source = '''pragma solidity 0.8.33;
contract D { function call() external {} }
contract C {
 function f(address payable a, D d) public {
  a.call("");
  a.call{value: 1}("");
  d.call();
 }
}'''
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-105', lines=[4])])
        self.assertEqual(bound['r']['status'], 'expanded')
        self.assertEqual([source[a['start']:a['end']] for a in bound['r']['anchors']], ['a.call{value: 1}("")'])

    def test_smartcheck_preserves_explicit_zero_based_column(self):
        raw = dict(ruleId='R', line='3', column='14')
        values = _adapt(raw, dict(format='smartcheck'), 'C.sol', Path('/tmp'), {'C.sol': 'C.sol'})
        self.assertEqual(values[0]['source_point'], dict(line=3, column=14, column_base=0, column_unit='character'))

    def test_if_keyword_binds_statement_not_raw_identifier(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a, bool ok) public {\n if (ok) { a.call(""); }\n} }'
        _, _, bound = self.bind(source, [dict(id='if', source_point=dict(line=3, column=1, column_base=0, column_unit='character'))])
        self.assertEqual(bound['if']['status'], 'mapped')
        self.assertEqual(bound['if']['kind'], 'IfStatement')
        self.assertEqual(bound['if']['start'], source.index('if ('))

    def test_native_mythril_address_is_preserved_without_guessed_identity(self):
        values = _adapt(dict(title='Issue', address=17, contract='C', function='f()'), dict(format='mythril'), 'C.sol', Path('/tmp'), {'C.sol': 'C.sol'})
        self.assertEqual(values[0]['bytecode_location'], dict(pc=17))

    def test_strict_points_utf8_utf16_and_split_codepoints(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n /* 😀é */ a.call("");\n} }'
        prefix = ' /* 😀é */ '
        points = [dict(line=3, column=len(prefix.encode()), column_base=0, column_unit='utf8'),
                  dict(line=3, column=len(prefix.encode('utf-16-le'))//2, column_base=0, column_unit='utf16'),
                  dict(line=3, column=6, column_base=0, column_unit='utf8'),
                  dict(line=3, column=5, column_base=0, column_unit='utf16')]
        _, _, bound = self.bind(source, [dict(id=str(i), source_point=point) for i, point in enumerate(points)])
        self.assertEqual([bound[str(i)]['status'] for i in range(4)], ['mapped', 'mapped', 'unresolved', 'unresolved'])
        self.assertEqual(bound['0']['ast_id'], bound['1']['ast_id'])

    def test_local_write_and_comparison_have_exact_ast_identities(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(uint n) public {\n uint x = n;\n if (x > 0) { x = 2; }\n} }'
        start = source.index('uint x')
        comparison = source.index('x > 0')
        _, _, bound = self.bind(source, [dict(id='local', location_range=dict(start=start, end=start+10)),
                                       dict(id='condition', location_range=dict(start=comparison, end=comparison+5))])
        self.assertEqual(bound['local']['status'], 'mapped')
        self.assertFalse(bound['local']['sink_capability'])
        self.assertEqual(bound['condition']['status'], 'mapped')
        self.assertEqual(bound['condition']['kind'], 'BinaryOperation')

    def test_fallback_anchor_cannot_use_file_level_ast_mode(self):
        from contract_evidence.collection.report_locations import normalize_report_coordinates, bind_report_locations
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n} }'
        record, primary, files = self.prepared(source)
        evidence, audit = normalize_report_coordinates([dict(id='r', lines=[3])], files=files, compiler_artifact=record['compiler_ast'], primary_file=primary)
        for anchor in files[primary]['index']['anchors']:
            anchor['indexing_mode'] = 'lexical_fallback'
        self.assertEqual(bind_report_locations(evidence, files, audit)['r']['status'], 'unresolved')

    def test_function_105_does_not_expand_explicit_zero_value_calls(self):
        source = '''pragma solidity 0.8.33;
contract C {
 function f(address payable a) public {
  a.call{value: 0}("");
  a.transfer(0);
  a.transfer(1);
 }
}'''
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-105', lines=[3])])
        self.assertEqual(bound['r']['status'], 'expanded')
        self.assertEqual([source[a['start']:a['end']] for a in bound['r']['anchors']], ['a.transfer(1)'])

    def test_line_disambiguates_repeated_identical_quote(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n a.call("");\n} }'
        _, _, bound = self.bind(source, [dict(id='r', lines=[4], quotes=['a.call("")'])])
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(bound['r']['start'], source.rindex('a.call'))

    def test_bound_legacy_source_unit_gets_stable_compilation_identity(self):
        import copy
        from contract_evidence.collection.report_locations import normalize_report_coordinates, bind_report_locations
        from contract_evidence.source.source_index import build_program_index
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address a) public {\n a.call("");\n} }'
        record, primary, files = self.prepared(source)
        wrapper = copy.deepcopy(files[primary]['index']['compiler_ast'])
        wrapper['provenance'].pop('compilation_id')
        files[primary]['index'] = build_program_index(source, files[primary]['snapshot_id'], wrapper)
        evidence, audit = normalize_report_coordinates([dict(id='r', lines=[3])], files=files,
            compiler_artifact=wrapper, primary_file=primary)
        first = bind_report_locations(evidence, files, audit)['r']
        self.assertEqual(first['status'], 'mapped')
        self.assertEqual(first['compilation_basis'], 'legacy_digest')
        self.assertTrue(first['compilation_id'])
        self.assertNotIn('compilation_id', wrapper['provenance'])
        changed = copy.deepcopy(wrapper)
        changed['provenance']['execution']['elapsed_seconds'] = 12345
        files[primary]['index'] = build_program_index(source, files[primary]['snapshot_id'], changed)
        second = bind_report_locations(evidence, files, audit)['r']
        self.assertEqual(first['compilation_id'], second['compilation_id'])
        for broken in ('snapshot', 'unbound', 'failed', 'expression'):
            with self.subTest(broken=broken):
                invalid = copy.deepcopy(wrapper)
                if broken == 'snapshot':
                    invalid['provenance']['snapshot_id'] = '0' * 64
                elif broken == 'unbound':
                    invalid.pop('provenance')
                elif broken == 'failed':
                    invalid['provenance']['execution']['returncode'] = 1
                else:
                    invalid['ast'] = dict(nodeType='FunctionCall', id=900, src='74:10:0')
                files[primary]['index'] = build_program_index(source, files[primary]['snapshot_id'], invalid)
                self.assertEqual(bind_report_locations(evidence, files, audit)['r']['status'], 'unresolved')

    def test_category_prefers_unique_sink_over_argument_operations(self):
        for version, address, call in [('0.4.26', 'address', 'a.call.value(n)(bytes4(keccak256("f()")))'),
                                       ('0.8.33', 'address payable', 'a.call{value:n}(abi.encode(bytes4(keccak256("f()"))))')]:
            # Modern abi.encode contributes a second real builtin argument call.
            source = 'pragma solidity '+version+';\ncontract C { function f('+address+' a, uint n) public {\n '+call+';\n a.send(n-1);\n} }'
            _, _, bound = self.bind(source, [dict(id='call', category='SWC-104', lines=[3]),
                                            dict(id='send', category='SWC-104', lines=[4]),
                                            dict(id='value', category='SWC-105', lines=[3])], version)
            with self.subTest(version=version):
                for key, expected in [('call', call), ('send', 'a.send(n-1)'), ('value', call)]:
                    self.assertEqual(bound[key]['status'], 'mapped')
                    self.assertEqual(source[bound[key]['start']:bound[key]['end']], expected)
                    self.assertEqual(bound[key]['selection_basis'], 'category_verified_sink')

    def test_category_does_not_choose_between_two_actual_sinks(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address payable a, uint n) public {\n a.send(n-1); a.send(n+1);\n} }'
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-104', lines=[3])])
        self.assertEqual(bound['r']['status'], 'expanded')
        self.assertTrue(bound['r']['is_ambiguous_expansion'])
        self.assertEqual(bound['r']['association_precision'], 'ambiguous_line_expansion')
        self.assertEqual({source[a['start']:a['end']] for a in bound['r']['anchors']}, {'a.send(n-1)', 'a.send(n+1)'})

    def test_category_keeps_precise_upstream_arithmetic_without_sink(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address payable a, uint n) public {\n uint amount=n-1;\n a.send(amount);\n} }'
        start = source.index('n-1')
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-104', location_range=dict(start=start,end=start+3))])
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(source[bound['r']['start']:bound['r']['end']], 'n-1')
        self.assertFalse(bound['r']['sink_capability'])

    def test_randomness_category_prefers_verified_hash_over_casts(self):
        for version, expression in [('0.4.26', 'uint8(uint256(keccak256(block.blockhash(b), n)) % 52)'),
                                    ('0.8.33', 'uint8(uint256(keccak256(abi.encode(blockhash(b), n))) % 52)')]:
            source = 'pragma solidity '+version+';\ncontract C { function f(uint b,uint n) public view returns(uint8) {\n return '+expression+';\n} }'
            _, _, bound = self.bind(source, [dict(id='r', category='SWC-120', lines=[3])], version)
            with self.subTest(version=version):
                self.assertEqual(bound['r']['status'], 'mapped')
                self.assertTrue(source[bound['r']['start']:bound['r']['end']].startswith('keccak256('))
                self.assertEqual(bound['r']['selection_basis'], 'category_verified_hash')

    def test_randomness_category_does_not_promote_user_hash_or_multiple_hashes(self):
        sources = [
            'pragma solidity 0.8.33;\ncontract C { function keccak256(bytes memory) internal pure returns(bytes32) { return bytes32(0); } function f(bytes memory v) public pure returns(uint) {\n return uint256(keccak256(v));\n} }',
            'pragma solidity 0.8.33;\ncontract C { function f(bytes memory v) public pure returns(bytes32) {\n return keccak256(abi.encode(keccak256(v)));\n} }']
        for source in sources:
            _, _, bound = self.bind(source, [dict(id='r', category='SWC-120', lines=[3])])
            self.assertEqual(bound['r']['status'], 'ambiguous')

    def test_randomness_modulo_preference_is_location_only(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(uint n,uint divisor,uint limit) public pure returns(uint) {\n return uint256(uint256(n)/divisor) % limit;\n} }'
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-120', lines=[3])])
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(source[bound['r']['start']:bound['r']['end']], 'uint256(uint256(n)/divisor) % limit')
        self.assertEqual(bound['r']['selection_basis'], 'category_numeric_modulo_location')
        self.assertFalse(bound['r']['sink_capability'])
        self.assertNotIn('verdict', bound['r'])
        self.assertNotIn('randomness', bound['r'])
        nested = source.replace('uint256(uint256(n)/divisor) % limit', '(n % divisor) % limit')
        _, _, ambiguous = self.bind(nested, [dict(id='r', category='SWC-120', lines=[3])])
        self.assertEqual(ambiguous['r']['status'], 'ambiguous')

    def test_randomness_legacy_sha3_builtin_is_preferred(self):
        source = 'pragma solidity 0.4.26;\ncontract C { function f() public view returns(uint) {\n return uint(sha3(block.timestamp)) % 2;\n} }'
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-120', lines=[3])], '0.4.26')
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(source[bound['r']['start']:bound['r']['end']], 'sha3(block.timestamp)')
        self.assertEqual(bound['r']['selection_basis'], 'category_verified_hash')

    def test_category_does_not_promote_custom_modulo_or_unknown_category(self):
        overloaded = '''pragma solidity 0.8.33;
type Word is uint;
using {modulo as %} for Word global;
function modulo(Word a, Word b) pure returns(Word) { return Word.wrap(Word.unwrap(a) % Word.unwrap(b)); }
contract C { function f(Word a,Word b) public pure returns(uint) {
 return Word.unwrap(a % b);
} }'''
        _, _, bound = self.bind(overloaded, [dict(id='r', category='SWC-120', lines=[6])])
        self.assertEqual(bound['r']['status'], 'ambiguous')
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address payable a,uint n) public {\n a.send(n-1);\n} }'
        _, _, unknown = self.bind(source, [dict(id='r', category='unknown', lines=[3])])
        self.assertEqual(unknown['r']['status'], 'ambiguous')

    def test_category_does_not_cross_function_owner_or_precise_coordinates(self):
        source = 'pragma solidity 0.8.33;\ncontract C { function f(address payable a,uint n) public { a.send(n-1); } function g(uint n) public pure returns(uint) { return n+1; } }'
        _, _, bound = self.bind(source, [dict(id='r', category='SWC-104', lines=[2])])
        self.assertEqual(bound['r']['status'], 'ambiguous')
        start = source.index('n-1')
        _, _, precise = self.bind(source, [dict(id='r', category='SWC-104', location_range=dict(start=start,end=start+3))])
        self.assertEqual(precise['r']['status'], 'mapped')
        self.assertEqual(source[precise['r']['start']:precise['r']['end']], 'n-1')
        self.assertNotIn('selection_basis', precise['r'])

    def test_delegatecall_category_prefers_native_invocation_and_refines_function(self):
        for version, parameter, argument in [('0.4.26', 'uint n', 'bytes4(n + 1)'),
                                             ('0.8.33', 'uint n', 'abi.encode(n + 1)')]:
            source = ('pragma solidity '+version+';\ncontract C {\n function f(address target,'+parameter+') public {\n'
                      ' target.delegatecall('+argument+');\n target.call("");\n }\n}')
            _, _, bound = self.bind(source, [dict(id='line', category='SWC-112', lines=[4]),
                                             dict(id='header', category='SWC-112', lines=[3])], version)
            with self.subTest(version=version):
                self.assertEqual(bound['line']['status'], 'mapped')
                self.assertEqual(source[bound['line']['start']:bound['line']['end']], 'target.delegatecall('+argument+')')
                self.assertTrue(bound['line']['sink_capability'])
                self.assertEqual(bound['header']['status'], 'expanded')
                self.assertEqual(len(bound['header']['anchors']), 1)
                self.assertEqual(bound['header']['anchors'][0]['ast_id'], bound['line']['ast_id'])

    def test_delegatecall_category_never_prefers_custom_method_or_two_true_calls(self):
        source = '''pragma solidity 0.8.33;
contract D { function delegatecall(bytes memory) external {} }
contract C {
 function f(D d,uint n) public {
  d.delegatecall(abi.encode(n + 1));
 }
 function g(address a,address b) public {
  a.delegatecall(""); b.delegatecall("");
 }
}
'''
        _, _, bound = self.bind(source, [dict(id='custom', category='SWC-112', lines=[5]),
                                         dict(id='header', category='SWC-112', lines=[4]),
                                         dict(id='two', category='SWC-112', lines=[8]),
                                         dict(id='unknown', category='unknown', lines=[7])])
        self.assertEqual(bound['custom']['status'], 'ambiguous')
        self.assertEqual(bound['header']['status'], 'unresolved')
        self.assertEqual(bound['two']['status'], 'expanded')
        self.assertTrue(bound['two']['is_ambiguous_expansion'])
        self.assertEqual(bound['two']['association_precision'], 'ambiguous_line_expansion')
        self.assertEqual({source[a['start']:a['end']] for a in bound['two']['anchors']}, {'a.delegatecall("")', 'b.delegatecall("")'})
        self.assertEqual(bound['unknown']['status'], 'unresolved')

    def test_uninitialized_declaration_is_exact_initial_statement_not_storage_sink(self):
        for version in ('0.4.26', '0.8.33'):
            declaration = 'Game game' if version == '0.4.26' else 'Game memory game'
            source = ('pragma solidity '+version+';\ncontract C { struct Game {uint value;}\n'
                      ' function f() public {\n  '+declaration+';\n }\n}')
            start = source.index(declaration)
            _, _, bound = self.bind(source, [dict(id='line', category='SWC-109', lines=[4]),
                                             dict(id='quote', category='SWC-109', quotes=[declaration+';'])], version)
            with self.subTest(version=version):
                for site in bound.values():
                    self.assertEqual(site['status'], 'mapped')
                    self.assertEqual((site['start'], site['end']), (start, start + len(declaration)))
                    self.assertEqual(site['kind'], 'VariableDeclarationStatement')
                    self.assertFalse(site['sink_capability'])
                    self.assertEqual(site['anchor_ids'], [])
                    self.assertNotIn('verdict', site)

    def test_uninitialized_local_refuses_two_statement_line_and_keeps_initializer_binding(self):
        source = '''pragma solidity 0.8.33;
contract C { function f(uint n) public pure {
 uint first; uint second;
 uint initialized=n+1;
} }
'''
        _, _, bound = self.bind(source, [dict(id='two', category='SWC-109', lines=[3]),
                                         dict(id='initial', category='SWC-109', quotes=['n+1']),
                                         dict(id='broad', category='unknown', lines=[2])])
        self.assertEqual(bound['two']['status'], 'ambiguous')
        self.assertEqual(bound['initial']['status'], 'mapped')
        self.assertEqual(source[bound['initial']['start']:bound['initial']['end']], 'n+1')
        self.assertEqual(bound['broad']['status'], 'unresolved')

    def test_fallback_report_alias_requires_compiler_special_function(self):
        for version, header in [('0.4.26', 'function() public'), ('0.8.33', 'fallback() external')]:
            source = ('pragma solidity '+version+';\ncontract C { address target;\n '+header+' {\n'
                      ' target.delegatecall("");\n }\n}')
            reports = [dict(id=str(i), source='mythril', category='SWC-112', function=name,
                            lines=[4], quotes=['target.delegatecall("")'])
                       for i, name in enumerate(('fallback', 'fallback()', '<fallback>'))]
            reports += [dict(id='header', category='SWC-112', function='fallback', lines=[3]),
                        dict(id='wrong', category='SWC-112', function='different', lines=[4], quotes=['target.delegatecall("")'])]
            _, _, bound = self.bind(source, reports, version)
            with self.subTest(version=version):
                for key in ('0', '1', '2'):
                    self.assertEqual(bound[key]['status'], 'mapped')
                self.assertEqual(bound['header']['status'], 'expanded')
                self.assertEqual(bound['wrong']['status'], 'conflict')
        for header in ('function g() public', 'constructor() public', 'function fallback() public'):
            source = ('pragma solidity 0.4.26;\ncontract C { address target;\n '+header+' {\n'
                      ' target.delegatecall("");\n }\n}')
            _, _, bound = self.bind(source, [dict(id='r', category='SWC-112', function='<fallback>',
                                                lines=[4], quotes=['target.delegatecall("")'])], '0.4.26')
            with self.subTest(header=header):
                self.assertEqual(bound['r']['status'], 'conflict')
