"""Program identities/types are evidence facts, never path or safety proofs."""
from tests.support.paths import PROJECT_ROOT
import tempfile
import json
import subprocess
from pathlib import Path
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.source.program import build_program_index
from contract_evidence.common.schema import source_digest
from scripts.analysis.prepare_compiler_ast import prepare_record

ROOT = PROJECT_ROOT


def value(source, quote, category='SWC-101'):
    return dict(id='facts', source=source, evidence=[dict(id='r1', source='slither',
                category=category, snapshot_id=source_digest(source), quotes=[quote])])


def packet(record):
    result = prepare_evidence(record, {'SWC-101': 'Arithmetic', 'SWC-104': 'Call', 'SWC-107': 'Reentrancy'})['packet']
    validate_packet(result)
    return result


class ProgramFactsTests(unittest.TestCase):
    def compile(self, record):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        result = prepare_record(record, ROOT / '.local-runtime/solcx', Path(directory.name) / 'ast')
        self.assertEqual(result['compiler_ast']['status'], 'ok', result['compiler_ast'].get('diagnostics'))
        return result

    def test_compiler_visibility_distinguishes_outer_entry_from_callback_type(self):
        for declaration, expected in [
            ('function f(uint n)', 'public'),
            ('function f(function() external cb, uint n) public', 'public'),
            ('function f(function() external cb, uint n) internal', 'internal'),
            ('function f(uint n) private', 'private'),
            ('function f(uint n) external', 'external')]:
            source = 'pragma solidity 0.4.26; contract C {' + declaration + '{ uint x = n + 1; }}'
            with self.subTest(declaration=declaration):
                result = packet(self.compile(value(source, 'n + 1')))
                entry = next(f for f in result['evidence'] if f['kind'] == 'function')
                self.assertEqual(entry['visibility'], expected)

    def test_legacy_implicit_visibility_requires_matching_compiler_artifact(self):
        source = 'pragma solidity 0.4.26; contract C {function f(uint n){n += 1;}}'
        standard = dict(language='Solidity', sources={'contract.sol': {'content': source}},
                        settings={'outputSelection': {'*': {'': ['legacyAST']}}})
        run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.26'), '--standard-json'],
                             input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
        output = json.loads(run.stdout)
        self.assertFalse(any(e.get('severity') == 'error' for e in output.get('errors', [])))
        for snapshot, expected in [(source_digest(source), 'public'), ('stale', 'unknown')]:
            record = value(source, 'n += 1')
            record['compiler_ast'] = dict(ast=output['sources']['contract.sol']['legacyAST'],
                provenance=dict(snapshot_id=snapshot, input_source={'sha256': snapshot}, execution={'returncode': 0}))
            with self.subTest(snapshot=snapshot):
                entry = next(f for f in packet(record)['evidence'] if f['kind'] == 'function')
                self.assertEqual(entry['visibility'], expected)

    def test_compiler_input_parameter_identity_is_not_local_return_or_state(self):
        source = ('pragma solidity 0.4.26; contract C {uint stored; '
                  'function f(uint n) public returns(uint result){uint local=n; result=local; stored=result;}}')
        standard = dict(language='Solidity', sources={'contract.sol': {'content': source}},
                        settings={'outputSelection': {'*': {'': ['ast', 'legacyAST']}}})
        run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.26'), '--standard-json'],
                             input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
        output = json.loads(run.stdout)
        for style in ('ast', 'legacyAST'):
            record = value(source, 'local=n')
            snapshot = source_digest(source)
            record['compiler_ast'] = dict(ast=output['sources']['contract.sol'][style],
                provenance=dict(snapshot_id=snapshot, input_source={'sha256': snapshot}, execution={'returncode': 0}))
            operations = [f['expression'] for f in packet(record)['evidence'] if f['kind'] == 'operation']
            symbols = []
            def collect(x):
                if isinstance(x, dict):
                    if x.get('kind') == 'symbol': symbols.append(x)
                    for child in x.values(): collect(child)
                elif isinstance(x, list):
                    for child in x: collect(child)
            collect(operations)
            with self.subTest(style=style):
                self.assertEqual(sum(s['role'] == 'parameter' for s in symbols), 1)
                self.assertTrue(any(s['role'] == 'state' for s in symbols))
                self.assertTrue(any(s['role'] == 'local' for s in symbols))

    def test_lexical_widths_are_retained_from_distinct_declarations(self):
        source = 'contract C { uint16 total; function f(uint8 n, uint256 m) public { uint8 x = n + 1; total += m; require(x > n); } }'
        result = packet(value(source, 'n + 1'))
        self.assertEqual({r.get('bits') for r in result['symbol_types']}, {8, 16, 256})
        self.assertTrue(all(r['type_basis'] == 'lexical_declaration' for r in result['symbol_types']))
        self.assertEqual(result['compiler']['status'], 'unknown')

    def test_unknown_lexical_type_is_explicit_and_never_uint256(self):
        source = 'contract C { function f(Mystery n) public { n = n + 1; } }'
        result = packet(value(source, 'n + 1'))
        self.assertTrue(result['symbol_types'])
        self.assertTrue(all(r['type_family'] == 'unknown' and 'bits' not in r for r in result['symbol_types']))

    def test_native_initializer_target_matches_subsequent_check_and_order(self):
        source = 'pragma solidity ^0.4.19; contract C { function f(uint8 n) public { uint8 x = n + 1; require(x > 0); n = x; } }'
        result = packet(self.compile(value(source, 'n + 1')))
        initial = next(e for e in result['evidence'] if e['kind'] == 'operation'
                       and e['operation'] == 'write' and e['expression'].get('kind') == 'assignment'
                       and e['expression']['operands'][1].get('kind') == 'binary')
        guard = next(e for e in result['evidence'] if e['kind'] == 'guard')
        self.assertEqual(initial['expression']['operands'][0]['id'], guard['condition']['operands'][0]['id'])
        self.assertLess(initial['order'], guard['order'])
        self.assertEqual(guard['applicability'], 'not_proven')

    def test_native_tuple_result_binding_keeps_slots_and_guard_identity(self):
        for lhs, expected in [('(bool ok, bytes memory data)', [0, 1]), ('(, bytes memory data)', [1])]:
            with self.subTest(lhs=lhs):
                check = 'require(ok);' if 'bool ok' in lhs else ''
                source = f'pragma solidity ^0.8.0; contract C {{ function f(address to) public {{ {lhs} = to.call(""); {check} }} }}'
                result = packet(self.compile(value(source, 'to.call("")', 'SWC-104')))
                call = next(e for e in result['evidence'] if e['kind'] == 'operation' and e['operation'] == 'external_call')
                binding = call['result_binding']
                self.assertEqual([slot['index'] for slot in binding['slots']], expected)
                self.assertEqual(len(binding['symbol_ids']), len(expected))
                if check:
                    guard = next(e for e in result['evidence'] if e['kind'] == 'guard')
                    self.assertEqual(binding['symbol_ids'][0], guard['condition']['id'])

    def test_native_shadowed_symbols_have_different_identity_and_width(self):
        source = '''pragma solidity ^0.8.0; contract C { uint256 n;
          function f(uint8 n) public { { uint16 n = 2; n += 1; } n += 1; }
          function g() public { n += 1; } }'''
        result = packet(self.compile(value(source, 'n += 1')))
        writes = [e['expression'] for e in result['evidence'] if e['kind'] == 'operation'
                  and e['expression'].get('kind') == 'assignment' and e['expression']['operator'] == '+=']
        typed = {r['id']: r for r in result['symbol_types']}
        lhs = {e['operands'][0]['id'] for e in writes}
        self.assertGreaterEqual(len(lhs), 2)
        self.assertTrue({8, 16} <= {typed[key]['bits'] for key in lhs})

    def test_direct_program_index_rejects_stale_ast(self):
        source = 'contract C {}'
        ast = {'ast': {'nodeType': 'SourceUnit', 'id': 1, 'src': f'0:{len(source)}:0'},
               'provenance': {'snapshot_id': 'stale', 'input_source': {'sha256': 'stale'},
                              'execution': {'returncode': 0}}}
        result = build_program_index(source, source_digest(source), ast)
        self.assertEqual(result['indexing_mode'], 'lexical_fallback')
        self.assertTrue(result['diagnostics'])

    def test_lexical_array_is_not_mislabeled_as_scalar_integer(self):
        source = 'contract C { uint8[2] amounts; function f(uint8 n) public { amounts[0] += n; } }'
        result = packet(value(source, 'amounts[0] += n'))
        expression = next(e['expression'] for e in result['evidence'] if e['kind'] == 'operation'
                          and e['expression'].get('kind') == 'assignment')
        array_id = expression['operands'][0]['base']['id']
        metadata = next(t for t in result['symbol_types'] if t['id'] == array_id)
        self.assertEqual(metadata['type_family'], 'array')
        self.assertNotIn('bits', metadata)

    def test_inherited_state_reference_uses_same_identity_across_ast_files(self):
        source = 'pragma solidity ^0.8.0; import "./Dep.sol"; contract Main is Dep { function f() public { n += 1; } }'
        record = value(source, 'n += 1')
        record.update(filename='Main.sol', dependencies={'Dep.sol':
            'pragma solidity ^0.8.0; contract Dep { uint8 n; function g() public { n += 1; } }'})
        result = packet(self.compile(record))
        writes = [e for e in result['evidence'] if e['kind'] == 'operation'
                  and e['expression'].get('kind') == 'assignment' and e['expression']['operator'] == '+=']
        self.assertGreaterEqual(len({e['function_id'] for e in writes}), 2)
        self.assertEqual(len({e['expression']['operands'][0]['id'] for e in writes}), 1)

    def test_loop_condition_is_not_replaced_by_declaration_initializer(self):
        source = 'pragma solidity ^0.4.19; contract C { uint total; function f() public { for(uint8 n = 0; n < 10; n++) { total += n; } } }'
        result = packet(self.compile(value(source, 'total += n')))
        guard = next(e for e in result['evidence'] if e['kind'] == 'guard' and e['guard_kind'] == 'for')
        self.assertEqual(guard['condition']['kind'], 'binary')
        self.assertEqual(guard['condition']['operator'], '<')
        self.assertEqual(guard['condition']['operands'][1]['value'], 10)

    def test_legacy_loop_conditions_handle_omitted_header_components(self):
        for header, operator in [('uint8 n = 0; n < 10; n++', '<'),
                                 ('; total < 10;', '<'), (';;', None)]:
            with self.subTest(header=header):
                source = f'pragma solidity ^0.4.19; contract C {{ uint total; function f() public {{ for({header}) {{ total += 1; }} }} }}'
                standard = dict(language='Solidity', sources={'contract.sol': {'content': source}},
                                settings={'outputSelection': {'*': {'': ['legacyAST']}}})
                run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.26'), '--standard-json'],
                                     input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
                output = json.loads(run.stdout)
                self.assertFalse(any(e.get('severity') == 'error' for e in output.get('errors', [])))
                snapshot = source_digest(source)
                record = value(source, 'total += 1')
                record['compiler_ast'] = dict(ast=output['sources']['contract.sol']['legacyAST'],
                    provenance=dict(snapshot_id=snapshot, input_source={'sha256': snapshot}, execution={'returncode': 0}))
                guard = next(e for e in packet(record)['evidence'] if e['kind'] == 'guard' and e['guard_kind'] == 'for')
                if operator:
                    self.assertEqual(guard['condition']['operator'], operator)
                else:
                    self.assertEqual(guard['condition'], dict(kind='literal', literal_kind='boolean', value=True))

    def test_fallback_post_loop_reference_does_not_claim_loop_local_width(self):
        for pragma in ['^0.8.0', '^0.4.19']:
            source = f'pragma solidity {pragma}; contract C {{ uint256 n; function f() public {{ for(uint8 n = 0; n < 10; n++) {{}} n += 1; }} }}'
            result = packet(value(source, 'n += 1'))
            write = next(e['expression'] for e in result['evidence'] if e['kind'] == 'operation'
                         and e['expression'].get('operator') == '+=')
            symbol = write['operands'][0]['id']
            metadata = next(row for row in result['symbol_types'] if row['id'] == symbol)
            # Scope differs between Solidity language versions. Without AST,
            # use an explicit unknown rather than attaching the loop's uint8.
            self.assertEqual(metadata['type_family'], 'unknown')
            self.assertNotIn('bits', metadata)
