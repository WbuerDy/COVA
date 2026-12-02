"""Initializer context follows real compiler reads, independently of report truth."""
import copy
import hashlib
import importlib
import json
import subprocess
import unittest

from tests.collection.test_semantic_alignment import compiled, report
from tests.support.paths import PROJECT_ROOT
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.neural_candidates import augment_candidate_pool, build_neural_queries
from contract_evidence.common.schema import digest
from contract_evidence.compiler.compiler_ast import seal
from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind


def fixture(body, target, *, declarations='uint seed=3;uint unused=7;', extra='',
            version='0.4.26', legacy=False, dependencies=None, source=None):
    address = 'address payable' if version.startswith('0.8.') else 'address'
    source = source or ('pragma solidity ' + version + '; /* λ */ contract C{' + declarations +
        'function f(' + address + ' a,uint n,bool flag)public{' + body + '}' + extra + '}')
    record = compiled(source, [report(source, 'selected', category='unknown', quote=target)],
                      version=version, dependencies=dependencies or {})
    if legacy:
        payload = dict(language='Solidity', sources={'contract.sol': dict(content=source)},
                       settings={'outputSelection': {'*': {'': ['legacyAST']}}})
        run = subprocess.run([str(PROJECT_ROOT / '.local-runtime/solcx' / ('solc-v' + version)),
                              '--standard-json'], input=json.dumps(payload), text=True,
                             capture_output=True, check=True, timeout=10)
        output = json.loads(run.stdout)
        errors = [e for e in output.get('errors', []) if e.get('severity') == 'error']
        if errors:
            raise AssertionError(errors)
        artifact = record['compiler_ast']
        tree = output['sources']['contract.sol']['legacyAST']
        artifact['files']['contract.sol'].update(ast=tree, ast_sha256=digest(tree))
        record['compiler_ast'] = seal(artifact)
    native = align_candidates(record)
    queries = build_neural_queries(record, native)['queries']
    query, node = next((q, n) for q in queries for n in q['allowed_nodes'] if n['code'] == target)
    wire = dict(query_id=query['id'], query_sha256=query['query_sha256'],
                model_identity=dict(base_revision='488639f1ff808d1d3d0ba301aef8c11461451ec5',
                                    adapter_sha256=None, run_id='source-fixture'),
                raw_response=json.dumps(dict(swc_id='SWC-101', ast_node_id=node['ast_node_id'])))
    pool = augment_candidate_pool(record, native, [wire])
    baseline = augment_candidate_pool(record, native, [])
    atomic = build_pool_geometry(record, native, pool, baseline)['atomic']
    return record, native, pool, atomic


def rebind(record):
    """Rebuild real source inventories after an explicit malformed-AST test mutation."""
    native = align_candidates(record)
    pool = augment_candidate_pool(record, native, [])
    atomic = build_pool_geometry(record, native, pool, pool)['atomic']
    return record, native, pool, atomic


class InitializerContextTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.initializer_context')
        except ModuleNotFoundError:
            self.fail('initializer dependency context API is missing')

    def extract(self, *args, **kwargs):
        inputs = fixture(*args, **kwargs)
        before = copy.deepcopy(inputs)
        result = self.api.build_initializer_contexts(*inputs)
        self.assertEqual(inputs, before)
        for item in result['items']:
            file = item['file']
            source = inputs[0]['source'] if file == 'contract.sol' else inputs[0]['dependencies'][file]
            projection = item['projection']
            quote = source[projection['start']:projection['end']]
            self.assertEqual(projection['quote_sha256'], hashlib.sha256(quote.encode()).hexdigest())
            self.assertEqual(item['role'], 'global_initializer')
            self.assertTrue(item['context_only'])
            self.assertFalse(item['static_vote'])
            self.assertFalse(item['hypothesis_added'])
            pairs = {(p['entry_id'], p['anchor_id']) for p in item['associations']}
            for proof in item['proofs']:
                self.assertLessEqual({(p['entry_id'], p['anchor_id']) for p in proof['associations']}, pairs)
                self.assertFalse(proof['runtime_initial_value_proven'])
        return inputs, result

    def quotes(self, inputs, result):
        return sorted((inputs[0]['source'] if item['file'] == 'contract.sol' else
                       inputs[0]['dependencies'][item['file']])[item['projection']['start']:item['projection']['end']]
                      for item in result['items'])

    def test_real_legacy_and_modern_reads_project_only_used_declaration_and_verified_semicolon(self):
        for version, legacy in [('0.4.26', False), ('0.4.26', True), ('0.8.33', False)]:
            with self.subTest(version=version, legacy=legacy):
                inputs, result = self.extract('a.transfer(seed);', 'a.transfer(seed)', version=version,
                                              legacy=legacy)
                self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])
                item = result['items'][0]
                self.assertEqual(item['ast_binding']['kind'], 'VariableDeclaration')
                self.assertEqual(item['ast_binding']['start'], inputs[0]['source'].index('uint seed'))
                self.assertEqual(item['projection']['end'], item['ast_binding']['end'] + 1)
                self.assertTrue(all(p['initialization_epoch'] == 'initialization_epoch_unproven'
                                    for p in item['proofs']))
                self.assertTrue(any(a['anchor_id'].startswith('neural:') for a in item['associations']))

    def test_local_definition_hops_reach_only_real_global_source(self):
        inputs, result = self.extract('uint x=seed;uint y=x+1;a.transfer(y);', 'a.transfer(y)')
        self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])
        self.assertTrue(all(len(p['local_definition_ast_ids']) == 2 for p in result['items'][0]['proofs']))
        self.assertTrue(all(len(p['reference_ast_ids']) == 3 for p in result['items'][0]['proofs']))

    def test_write_only_and_event_only_seed_are_never_read_dependencies(self):
        for body, target, extra, version in [
                ('seed=n;', 'seed=n', '', '0.4.26'),
                ('seed=n;a.transfer(n);', 'a.transfer(n)', '', '0.4.26'),
                ('E(seed);a.transfer(n);', 'a.transfer(n)', 'event E(uint x);', '0.4.26'),
                ('E(seed);', 'E(seed)', 'event E(uint x);', '0.4.26'),
                ('emit E(seed);', 'E(seed)', 'event E(uint x);', '0.8.33')]:
            with self.subTest(body=body):
                _, result = self.extract(body, target, extra=extra, version=version)
                self.assertEqual(result['items'], [])

    def test_public_getter_function_metadata_does_not_read_storage(self):
        for version, legacy in [('0.4.26', False), ('0.4.26', True), ('0.8.33', False)]:
            with self.subTest(version=version, legacy=legacy):
                _, result = self.extract('a.transfer(uint32(this.seed.selector));',
                    'a.transfer(uint32(this.seed.selector))', declarations='uint public seed=3;',
                    version=version, legacy=legacy)
                self.assertEqual(result['items'], [])
        _, result = self.extract('a.transfer(uint160(this.seed.address));',
            'a.transfer(uint160(this.seed.address))', declarations='uint public seed=3;', version='0.8.33')
        self.assertEqual(result['items'], [])

    def test_resolved_invoked_public_getter_is_a_value_read(self):
        for version, legacy in [('0.4.26', False), ('0.4.26', True), ('0.8.33', False)]:
            with self.subTest(version=version, legacy=legacy):
                inputs, result = self.extract('a.transfer(this.seed());', 'a.transfer(this.seed())',
                    declarations='uint public seed=3;', version=version, legacy=legacy)
                self.assertEqual(self.quotes(inputs, result), ['uint public seed=3;'])
                self.assertTrue(all(not p['runtime_initial_value_proven']
                                    for p in result['items'][0]['proofs']))

    def test_storage_alias_overwrite_is_explicitly_unsupported(self):
        for declarations, body, target in [
                ('uint[1] seed=[uint(3)];', 'uint[1] storage x=seed;x[0]=9;a.transfer(seed[0]);',
                 'a.transfer(seed[0])'),
                ('struct S{uint n;}S seed=S(3);', 'S storage x=seed;x.n=9;a.transfer(seed.n);',
                 'a.transfer(seed.n)')]:
            with self.subTest(declarations=declarations):
                _, result = self.extract(body, target, declarations=declarations)
                self.assertEqual(result['items'], [])
                self.assertTrue(any('reference_type' in u['reason'] for u in result['unavailable']))

    def test_memory_reference_hop_cannot_cross_mutating_call(self):
        for version in ('0.4.26', '0.8.33'):
            with self.subTest(version=version):
                _, result = self.extract('uint[1] memory x=[seed];wipe(x);a.transfer(x[0]);',
                    'a.transfer(x[0])', declarations='uint seed=3;', version=version,
                    extra='function wipe(uint[1] memory x)internal{x[0]=9;}')
                self.assertEqual(result['items'], [])
                self.assertTrue(any('reference_type' in u['reason'] for u in result['unavailable']))

    def test_fixed_bytes_value_type_remains_a_supported_scalar_seed(self):
        for version, legacy in [('0.4.26', False), ('0.4.26', True), ('0.8.33', False)]:
            with self.subTest(version=version, legacy=legacy):
                inputs, result = self.extract('a.transfer(uint256(seed));',
                    'a.transfer(uint256(seed))', declarations='bytes32 seed=bytes32(uint256(3));',
                    version=version, legacy=legacy)
                self.assertEqual(self.quotes(inputs, result), ['bytes32 seed=bytes32(uint256(3));'])

    def test_compound_and_increment_lhs_are_reads(self):
        for body, target in [('seed+=n;', 'seed+=n'), ('seed++;', 'seed++')]:
            with self.subTest(body=body):
                inputs, result = self.extract(body, target)
                self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])

    def test_definite_global_overwrite_and_local_redefinition_kill_initializer_path(self):
        for body in ['seed=9;a.transfer(seed);', 'uint x=seed;x=9;a.transfer(x);',
                     'uint x=seed;if(flag){x=9;}a.transfer(x);',
                     'if(flag){seed=9;}a.transfer(seed);']:
            target = 'a.transfer(x)' if 'transfer(x)' in body else 'a.transfer(seed)'
            with self.subTest(body=body):
                _, result = self.extract(body, target)
                self.assertEqual(result['items'], [])
                self.assertTrue(any('write' in u['reason'] or 'definition' in u['reason']
                                    for u in result['unavailable']))

    def test_shadowed_local_and_disconnected_seed_path_do_not_match_by_name(self):
        for body in ['uint seed=n;a.transfer(seed);', 'uint x=seed;uint y=n;a.transfer(y);',
                     '{uint seed=n;a.transfer(seed);}']:
            target = 'a.transfer(seed)' if 'transfer(seed)' in body else 'a.transfer(y)'
            with self.subTest(body=body):
                _, result = self.extract(body, target, version='0.8.33')
                self.assertEqual(result['items'], [])

    def test_builtin_operation_does_not_enumerate_unread_global_initializers(self):
        _, result = self.extract('a.transfer(block.number);', 'block.number',
                                 declarations='uint seed=block.timestamp;uint unused=7;')
        self.assertEqual(result['items'], [])

    def test_initializer_chain_uses_actual_references_and_distinguishes_constants(self):
        inputs, result = self.extract('a.transfer(seed);', 'a.transfer(seed)',
                                     declarations='uint constant base=7;uint seed=base+1;uint unused=9;')
        self.assertEqual(self.quotes(inputs, result), ['uint constant base=7;', 'uint seed=base+1;'])
        constant = next(i for i in result['items'] if i['projection']['start'] < inputs[0]['source'].index('uint seed'))
        self.assertTrue(all(p['initialization_epoch'] == 'constant_declaration' for p in constant['proofs']))
        self.assertTrue(all(p['initializer_declaration_ast_ids'] for p in constant['proofs']))

    def test_prior_unknown_calls_and_assembly_keep_epoch_limit_explicit(self):
        for body, extra in [('helper();a.transfer(seed);', 'function helper()internal{seed=1;}'),
                            ('assembly{sstore(0,1)}a.transfer(seed);', '')]:
            inputs, result = self.extract(body, 'a.transfer(seed)', extra=extra)
            self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])
            self.assertTrue(all(p['write_barriers'] for p in result['items'][0]['proofs']))
            self.assertTrue(all(p['initialization_epoch'] == 'initialization_epoch_unproven'
                                for p in result['items'][0]['proofs']))

    def test_selected_lvalue_operation_is_not_a_read_but_its_index_expression_is(self):
        inputs, result = self.extract('items[0]=n;', 'items[0]',
                                     declarations='uint[] items=new uint[](1);')
        self.assertEqual(result['items'], [])
        inputs, result = self.extract('items[seed]=n;', 'items[seed]',
                                     declarations='uint seed=0;uint[] items=new uint[](1);')
        self.assertEqual(self.quotes(inputs, result), ['uint seed=0;'])

    def test_local_capture_keeps_read_before_later_global_overwrite(self):
        inputs, result = self.extract('uint x=seed;seed=9;a.transfer(x);', 'a.transfer(x)')
        self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])

    def test_compound_local_update_preserves_earlier_value_dependency(self):
        inputs, result = self.extract('uint x=seed;x+=n;a.transfer(x);', 'a.transfer(x)')
        self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])

    def test_assembly_local_overwrite_cannot_be_crossed_as_a_definition_hop(self):
        _, result = self.extract('uint x=seed;assembly{x:=9}a.transfer(x);', 'a.transfer(x)')
        self.assertEqual(result['items'], [])
        self.assertTrue(any('assembly' in u['reason'] for u in result['unavailable']))

    def test_local_increment_reads_its_previous_definition(self):
        inputs, result = self.extract('uint x=seed;x++;a.transfer(x);', 'a.transfer(x)')
        self.assertEqual(self.quotes(inputs, result), ['uint seed=3;'])

    def test_definite_modifier_overwrite_prevents_initializer_path(self):
        source = ('pragma solidity 0.4.26;contract C{uint seed=3;'
                  'modifier replace(){seed=9;_;}'
                  'function f(address a)public replace{a.transfer(seed);}}')
        _, result = self.extract('', 'a.transfer(seed)', source=source)
        self.assertEqual(result['items'], [])
        self.assertTrue(any('write' in u['reason'] for u in result['unavailable']))

    def test_missing_or_unresolved_reference_fails_closed(self):
        for value in (None, 999999):
            inputs = fixture('a.transfer(seed);', 'a.transfer(seed)')
            record = copy.deepcopy(inputs[0])
            for entry in record['compiler_ast']['files'].values():
                for raw, _ in _ast_walk(entry['ast']):
                    if _node_kind(raw) == 'Identifier' and _attrs(raw).get('name') == 'seed':
                        if value is None:
                            _attrs(raw).pop('referencedDeclaration')
                        else:
                            _attrs(raw)['referencedDeclaration'] = value
                entry['ast_sha256'] = digest(entry['ast'])
            record['compiler_ast'] = seal(record['compiler_ast'])
            result = self.api.build_initializer_contexts(*rebind(record))
            self.assertEqual(result['items'], [])
            self.assertTrue(any('reference' in u['reason'] for u in result['unavailable']))

    def test_cross_file_utf8_reference_uses_same_complete_compilation(self):
        base = 'pragma solidity 0.8.33; /* 雪 */ contract B {uint internal seed=3;uint internal unused=7;}'
        source = ('pragma solidity 0.8.33;import "Base.sol"; /* λ */ contract C is B {'
                  'function f(address payable a)public{a.transfer(seed);}}')
        inputs, result = self.extract('', 'a.transfer(seed)', version='0.8.33',
                                     source=source, dependencies={'Base.sol': base})
        self.assertEqual(self.quotes(inputs, result), ['uint internal seed=3;'])
        self.assertEqual(result['items'][0]['file'], 'Base.sol')
        self.assertEqual(result['items'][0]['projection']['start'], base.index('uint internal seed'))
        wrong = copy.deepcopy(inputs)
        wrong[0]['dependencies']['Base.sol'] = base.replace('=3', '=4')
        with self.assertRaises(ValueError):
            self.api.build_initializer_contexts(*wrong)

    def test_repeated_parent_pairs_merge_without_changing_projection_identity(self):
        inputs, result = self.extract('a.transfer(seed);', 'a.transfer(seed)')
        item = result['items'][0]
        self.assertEqual(len(item['associations']), 2)
        self.assertEqual(len(result['items']), 1)
        baseline = augment_candidate_pool(inputs[0], inputs[1], [])
        atomic = build_pool_geometry(inputs[0], inputs[1], baseline, baseline)['atomic']
        native_only = self.api.build_initializer_contexts(inputs[0], inputs[1], baseline, atomic)
        self.assertEqual(native_only['items'][0]['id'], item['id'])
        self.assertEqual(len(native_only['items'][0]['associations']), 1)
        for proof in item['proofs']:
            self.assertEqual(len(proof['associations']), 1)
        forged = copy.deepcopy(inputs)
        forged[2]['entries'][0]['native_anchors'][0]['end'] += 1
        with self.assertRaises(ValueError):
            self.api.build_initializer_contexts(*forged)


if __name__ == '__main__':
    unittest.main()
