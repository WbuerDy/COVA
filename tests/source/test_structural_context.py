"""Real compiler scope projections preserve the frozen operation inventory."""
import copy
import hashlib
import importlib
import json
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.neural_candidates import augment_candidate_pool, build_neural_queries
from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
from tests.collection.test_neural_candidates import wire
from tests.collection.test_semantic_alignment import compiled, report
from tests.source.test_semantic_dependencies import indexed


def fixture(source, selected=('n+1',), *, version='0.4.26', dependencies=None, neural=False, legacy=False):
    reports = [report(source, 'r' + str(i), category='unknown' if neural else 'SWC-101', quote=text)
               for i, text in enumerate(selected)]
    record = compiled(source, reports, version=version, **({'dependencies': dependencies} if dependencies else {}))
    if legacy:
        record['compiler_ast'] = indexed(source, version=version, legacy=True)['compiler_ast']
    native = align_candidates(record)
    baseline = augment_candidate_pool(record, native, [])
    signals = []
    if neural:
        query = next(q for q in build_neural_queries(record, native)['queries']
                     if any(n['kind'] == 'BinaryOperation' for n in q['allowed_nodes']))
        node = next(n['ast_node_id'] for n in query['allowed_nodes'] if n['kind'] == 'BinaryOperation')
        signals.append(wire(query, node, swc='SWC-101'))
    pool = augment_candidate_pool(record, native, signals)
    atomic = build_pool_geometry(record, native, pool, baseline)['atomic']
    return record, native, pool, atomic


class StructuralContextTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.structural_context')
        except ModuleNotFoundError:
            self.fail('structural context API is missing')

    def extract(self, source, selected=('n+1',), **options):
        inputs = fixture(source, selected, **options)
        before = copy.deepcopy(inputs)
        result = self.api.build_scope_contexts(*inputs)
        self.assertEqual(inputs, before)
        for item in result['items']:
            self.assertTrue(item['context_only'])
            self.assertFalse(item['static_vote'])
            self.assertFalse(item['hypothesis_added'])
            projection = item['projection']
            text = source[projection['start']:projection['end']]
            self.assertEqual(projection['quote_sha256'], hashlib.sha256(text.encode()).hexdigest())
            pairs = {(p['entry_id'], p['anchor_id']) for p in item['associations']}
            for proof in item['proofs']:
                self.assertTrue(proof['associations'])
                self.assertLessEqual({(p['entry_id'], p['anchor_id']) for p in proof['associations']}, pairs)
        return inputs, result

    def test_signature_keeps_raw_function_binding_and_projects_header_only(self):
        source = ('pragma solidity 0.4.26; /* λ { */ contract C { uint stored; '
                  'function f(uint n) public returns(uint) /* } */ {stored=n+1; return stored;} '
                  'function absent(uint n) public {} }')
        (record, native, pool, atomic), value = self.extract(source)
        signatures = [i for i in value['items'] if i['role'] == 'function_signature']
        self.assertEqual(len(signatures), 1)
        item = signatures[0]
        self.assertEqual(source[item['projection']['start']:item['projection']['end']],
                         'function f(uint n) public returns(uint) /* } */ {')
        self.assertEqual(source[item['ast_binding']['start']:item['ast_binding']['end']],
                         'function f(uint n) public returns(uint) /* } */ {stored=n+1; return stored;}')
        self.assertIn('compilation_id', item['ast_binding'])
        self.assertEqual(item['scope'], {'kind': 'FunctionDefinition', 'ast_id': item['ast_binding']['ast_node_id']})
        self.assertEqual(item['proofs'][0]['basis'], 'ast_ancestor_scope_only')
        self.assertFalse([i for i in value['items'] if i['role'] == 'closing_delimiter_context'])

    def test_all_source_units_have_compilation_scoped_reference_identity(self):
        dep = 'pragma solidity 0.8.33; contract B { uint internal seed=7; modifier gate(uint n) {require(n>0); _;} }'
        source = 'pragma solidity 0.8.33; import "B.sol"; contract C is B {uint stored; function f(uint n) public gate(n) {stored=n+1;}}'
        inputs = fixture(source, version='0.8.33', dependencies={'B.sol': dep})
        catalog = self.api.source_catalog(inputs[0], inputs[1])
        self.assertEqual(set(catalog['files']), {'contract.sol', 'B.sol'})
        self.assertEqual(len({f['compilation_id'] for f in catalog['files'].values()}), 1)
        refs = [r for r in catalog['refs'].values() if r[1]['kind'] == 'VariableDeclaration' and r[2].get('name') == 'seed']
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0][0], 'B.sol')
        value = self.api.build_scope_contexts(*inputs)
        modifier = next(i for i in value['items'] if i['role'] == 'modifier_invocation')
        self.assertEqual(modifier['proofs'][0]['declaration_file'], 'B.sol')

    def test_modifier_order_resolved_declarations_and_placeholder_identity(self):
        source = ('pragma solidity 0.4.26; contract C {uint stored; '
                  'modifier first(uint n) { require(n>0); _; } modifier second() { _; _; } '
                  'function f(uint n) public first(n) second { stored=n+1; }}')
        _, value = self.extract(source)
        mods = sorted((i for i in value['items'] if i['role'] == 'modifier_invocation'),
                      key=lambda i: i['proofs'][0]['ordinal'])
        self.assertEqual([source[i['projection']['start']:i['projection']['end']] for i in mods], ['first(n)', 'second'])
        self.assertEqual([i['proofs'][0]['ordinal'] for i in mods], [0, 1])
        self.assertEqual([len(i['proofs'][0]['placeholder_ast_ids']) for i in mods], [1, 2])
        self.assertEqual(len({i['proofs'][0]['declaration_ast_id'] for i in mods}), 2)

    def test_real_legacy_ast_preserves_header_invocations_and_bare_block_identity(self):
        source = ('pragma solidity 0.4.26; /* λ */ contract C {uint stored; modifier gate(uint n) {_;} '
                  'function f(uint n) public gate(n) { {stored=n+1;} }}')
        _, value = self.extract(source, legacy=True)
        self.assertEqual(len([i for i in value['items'] if i['role'] == 'function_signature']), 1)
        modifier = next(i for i in value['items'] if i['role'] == 'modifier_invocation')
        self.assertEqual(source[modifier['projection']['start']:modifier['projection']['end']], 'gate(n)')
        self.assertEqual(len([i for i in value['items'] if i['role'] == 'closing_delimiter_context']), 2)

    def test_native_049_unresolved_modifier_is_diagnostic_and_has_no_invented_callee(self):
        from tests.source.test_discovery_legacy_ast import native_index
        index = native_index('{stored=n+1;}', extra='modifier gate(){_;}', returns='gate')
        source = index['source']
        record = dict(source=source, compiler_ast=index['compiler_ast'],
                      evidence=[report(source, 'r', category='SWC-101', quote='n+1')])
        native = align_candidates(record)
        pool = augment_candidate_pool(record, native, [])
        atomic = build_pool_geometry(record, native, pool, pool)['atomic']
        value = self.api.build_scope_contexts(record, native, pool, atomic)
        self.assertEqual(len([i for i in value['items'] if i['role'] == 'function_signature']), 1)
        self.assertEqual(len([i for i in value['items'] if i['role'] == 'closing_delimiter_context']), 2)
        self.assertFalse([i for i in value['items'] if i['role'] == 'modifier_invocation'])
        self.assertIn('modifier_declaration_unresolved_or_ambiguous', {i['reason'] for i in value['unavailable']})

    def test_no_selected_operation_and_context_only_neural_origin_supply_no_scope(self):
        source = 'pragma solidity 0.4.26; contract C {function f(uint n) public {}}'
        inputs = fixture(source, selected=())
        self.assertEqual(self.api.selected_origins(*inputs), [])
        self.assertEqual(self.api.build_scope_contexts(*inputs), dict(items=[], unavailable=[]))
        record = compiled(source, [report(source, 'coarse', category='unknown')])
        native = align_candidates(record)
        baseline = augment_candidate_pool(record, native, [])
        query = build_neural_queries(record, native)['queries'][0]
        node = next(n['ast_node_id'] for n in query['allowed_nodes'] if n['kind'] == 'FunctionDefinition')
        pool = augment_candidate_pool(record, native, [wire(query, node)])
        atomic = build_pool_geometry(record, native, pool, baseline)['atomic']
        self.assertEqual(self.api.selected_origins(record, native, pool, atomic), [])
        self.assertEqual(self.api.build_scope_contexts(record, native, pool, atomic)['items'], [])

    def test_valid_origin_with_unsupported_atomic_boundary_still_has_scope_only_signature(self):
        source = 'pragma solidity 0.4.26; contract C {function f(uint n) public {while(n+1>0){}}}'
        inputs, value = self.extract(source)
        self.assertTrue(inputs[3]['unavailable'])
        self.assertTrue(self.api.selected_origins(*inputs))
        self.assertEqual([i['role'] for i in value['items']], ['function_signature'])

    def test_if_else_and_unchecked_keywords_are_structural_and_all_leaves_remain_required(self):
        source = ('pragma solidity 0.8.33; contract C {uint stored; function f(uint n) public {'
                  'if(n+1>0){unchecked {stored=n+2;}}else{stored=n+3;} }}')
        _, value = self.extract(source, ('n+1', 'n+2', 'n+3'), version='0.8.33')
        closings = [i for i in value['items'] if i['role'] == 'closing_delimiter_context']
        self.assertEqual(len(closings), 4)
        _, partial = self.extract(source, ('n+1', 'n+2'), version='0.8.33')
        self.assertFalse([i for i in partial['items'] if i['role'] == 'closing_delimiter_context'
                          and i['projection']['start'] == len(source)-3])

    def test_abstract_interface_and_unselected_empty_functions_supply_no_context(self):
        source = ('pragma solidity 0.8.33; interface I {function pending(uint n) external;} '
                  'abstract contract A {function pending(uint n) public virtual;} '
                  'contract C {uint stored; function empty() public {} function f(uint n) public {stored=n+1;}}')
        _, value = self.extract(source, version='0.8.33')
        headers = [source[i['projection']['start']:i['projection']['end']] for i in value['items'] if i['role'] == 'function_signature']
        self.assertEqual(headers, ['function f(uint n) public {'])
        self.assertEqual(len([i for i in value['items'] if i['role'] == 'closing_delimiter_context']), 1)

    def test_bare_blocks_and_literal_comment_braces_close_only_actual_selected_blocks(self):
        for version in ('0.4.26', '0.8.33'):
            source = ('pragma solidity ' + version + '; /* λ */ contract C {uint stored; '
                      'function f(uint n) public { { stored=n+1; /* } { */ } '
                      'string memory text="} {"; } function empty() public {} }')
            _, value = self.extract(source, version=version)
            closings = [i for i in value['items'] if i['role'] == 'closing_delimiter_context']
            self.assertEqual(len(closings), 1)
            self.assertEqual(closings[0]['projection']['start'], source.index('} string'))
            self.assertEqual(source[closings[0]['projection']['start']:closings[0]['projection']['end']], '}')
            self.assertTrue(closings[0]['proofs'][0]['diagnostic_only'])

    def test_terminal_loop_and_assembly_tokens_prevent_incomplete_block_credit(self):
        for tail in ('return;', 'for(uint i=0;i<n;i++){stored=2;}', 'assembly { mstore(0, 1) }'):
            source = ('pragma solidity 0.4.26; contract C {uint stored; function f(uint n) public {stored=n+1;' + tail + '}}')
            _, value = self.extract(source)
            function_close = len(source)-2
            self.assertFalse([i for i in value['items'] if i['role'] == 'closing_delimiter_context'
                              and i['projection']['start'] == function_close], tail)

    def test_full_nested_block_coverage_has_only_associated_existing_origins(self):
        source = 'pragma solidity 0.4.26; contract C {uint stored; function f(uint n) public { if(n+1>0) {stored=n+2;} }}'
        (record, native, pool, atomic), value = self.extract(source, ('n+1', 'n+2'), neural=True)
        origins = self.api.selected_origins(record, native, pool, atomic)
        pairs = {(o['entry_id'], o['anchor_id']) for o in origins}
        self.assertTrue(any(a.startswith('neural:') for _, a in pairs))
        closings = [i for i in value['items'] if i['role'] == 'closing_delimiter_context']
        self.assertEqual(len(closings), 2)
        inner = next(i for i in closings if i['projection']['start'] == source.index(';}')+1)
        by_anchor = {o['anchor_id']:o for o in origins}
        for association in inner['associations']:
            self.assertEqual(by_anchor[association['anchor_id']]['start'], source.index('n+2'))
        self.assertTrue(all((a['entry_id'],a['anchor_id']) in pairs for i in value['items'] for a in i['associations']))

    def test_source_pool_ast_and_atomic_tampering_fail_closed(self):
        source = 'pragma solidity 0.4.26; contract C {uint stored; function f(uint n) public {stored=n+1;}}'
        inputs = fixture(source)
        for mode in ('source', 'atomic_range', 'atomic_origin', 'anchor', 'votes', 'normalized', 'context_catalog', 'entry_id'):
            changed = copy.deepcopy(inputs)
            record, native, pool, atomic = changed
            if mode == 'source': record['source'] += ' '
            elif mode == 'atomic_range': atomic['spans'][0]['end'] += 1
            elif mode == 'atomic_origin': atomic['spans'][0]['origin_node_id'] = 'forged'
            elif mode == 'anchor': pool['entries'][0]['native_anchors'][0]['ast_id'] = 999999
            elif mode == 'votes': pool['entries'][0]['static_swc_votes'] = {'SWC-107':['forged']}
            elif mode == 'normalized': native['files']['contract.sol']['index']['ast_nodes'][-1]['end'] -= 1
            elif mode == 'entry_id': pool['entries'][0]['id'] = 'forged_parent'
            else: native['files']['contract.sol']['source'] += ' '
            value = self.api.build_scope_contexts(record, native, pool, atomic)
            self.assertEqual(value['items'], [], mode)
            self.assertTrue(value['unavailable'], mode)

    def test_context_identity_excludes_aggregation_and_never_cross_products_associations(self):
        binding = dict(ast_node_id=7,kind='FunctionDefinition',start=10,end=40,compilation_id='compilation')
        projection = dict(start=10,end=20,quote_sha256='a'*64)
        common = dict(role='function_signature',file='λ.sol',snapshot_id='snapshot',ast_binding=binding,
                      projection=projection,scope=dict(kind='FunctionDefinition',ast_id=7))
        pairs = [dict(entry_id='e1',anchor_id='a1'),dict(entry_id='e2',anchor_id='a2')]
        first = self.api.context_item(**common,associations=pairs[:1],proofs=[dict(basis='first',associations=pairs[:1])])
        second = self.api.context_item(**common,associations=pairs[1:],proofs=[dict(basis='second',associations=pairs[1:])])
        self.assertEqual(first['id'], second['id'])
        encoded = json.dumps(common,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
        self.assertEqual(first['id'], 'context:'+hashlib.sha256(encoded).hexdigest())
        merged = self.api.merge_context_items([second,first,first])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]['associations'], pairs)
        self.assertEqual(merged[0]['proofs'], sorted([first['proofs'][0],second['proofs'][0]],key=lambda p:json.dumps(p,sort_keys=True,ensure_ascii=False,separators=(',',':'))))
        self.assertEqual(first['associations'], pairs[:1])
        with self.assertRaises(ValueError):
            self.api.context_item(**common,associations=pairs[:1],proofs=[dict(associations=pairs[1:])])
        with self.assertRaises(ValueError):
            self.api.context_item(**common,associations=pairs,proofs=[dict(associations=pairs[:1])])
        forged = copy.deepcopy(first)
        forged['projection']['end'] += 1
        with self.assertRaises(ValueError):
            self.api.merge_context_items([forged])


if __name__ == '__main__':
    unittest.main()
