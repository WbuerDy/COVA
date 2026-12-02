"""Causal graph witnesses, with compiler-backed negative controls."""
import hashlib
import importlib
import json
import subprocess
import unittest
from tests.support.paths import PROJECT_ROOT
from contract_evidence.source.source_index import build_program_index


def indexed(source, version='0.4.26', legacy=False):
    style = 'legacyAST' if legacy else 'ast'
    payload = dict(language='Solidity', sources={'contract.sol': {'content': source}},
                   settings={'outputSelection': {'*': {'': [style]}}})
    run = subprocess.run([str(PROJECT_ROOT / '.local-runtime/solcx' / ('solc-v' + version)), '--standard-json'],
        input=json.dumps(payload), text=True, capture_output=True, check=True, timeout=10)
    result = json.loads(run.stdout)
    errors = [e for e in result.get('errors', []) if e.get('severity') == 'error']
    if errors:
        raise AssertionError(errors)
    snapshot = hashlib.sha256(source.encode()).hexdigest()
    artifact = dict(ast=result['sources']['contract.sol'][style], provenance=dict(snapshot_id=snapshot,
        input_source={'sha256': snapshot}, execution={'returncode': 0}))
    return build_program_index(source, snapshot, artifact)


def contract(body, helpers=''):
    return 'pragma solidity 0.4.26; contract C { uint stored; function f(address a,uint n,bool flag) public {' + body + '}' + helpers + '}'


class SemanticDependenciesTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.semantic_dependencies')
        except ModuleNotFoundError:
            self.fail('semantic dependency API is not implemented')

    def graph(self, body, legacy=False, helpers=''):
        source = contract(body, helpers)
        return source, self.api.build_semantic_graph(indexed(source, legacy=legacy), 'contract.sol')

    def node(self, source, graph, text, kind=None):
        nodes = [n for n in graph['nodes'].values() if source[n['start']:n['end']] == text
                 and (kind is None or n['kind'] == kind)]
        self.assertEqual(len(nodes), 1, (text, nodes))
        return nodes[0]['id']

    def test_real_compact_and_legacy_data_chain_has_exact_hops(self):
        for legacy in (False, True):
            source, graph = self.graph('uint x=n+1; a.transfer(x);', legacy)
            start = self.node(source, graph, 'n+1')
            end = self.node(source, graph, 'a.transfer(x)')
            self.assertIsNone(self.api.find_dependency_path(graph, start, end, 1))
            path = self.api.find_dependency_path(graph, start, end, 2)
            self.assertIsNotNone(path)
            self.assertEqual(path['hops'], 2)
            self.assertEqual(path['node_ids'][::2], [start, end])
            self.assertEqual(len(path['edge_ids']), 2)
            self.assertIsNone(self.api.find_dependency_path(graph, end, start, 10))
            self.assertEqual(self.api.find_dependency_path(graph, end, end, 0)['hops'], 0)

    def test_overwrite_kills_prior_definition(self):
        source, graph = self.graph('uint x=n+1; x=7; a.transfer(x);')
        first = self.node(source, graph, 'n+1')
        sink = self.node(source, graph, 'a.transfer(x)')
        self.assertIsNone(self.api.find_dependency_path(graph, first, sink, 20))
        self.assertIsNotNone(self.api.find_dependency_path(graph, self.node(source, graph, 'x=7'), sink, 1))

    def test_branches_have_control_dependence_without_cross_arm_paths(self):
        source, graph = self.graph('if(n>1){a.transfer(n);}else{stored=3;}')
        condition = self.node(source, graph, 'n>1')
        transfer = self.node(source, graph, 'a.transfer(n)')
        write = self.node(source, graph, 'stored=3')
        self.assertIsNotNone(self.api.find_dependency_path(graph, condition, transfer, 1))
        self.assertIsNone(self.api.find_dependency_path(graph, transfer, write, 20))
        self.assertEqual({e['kind'] for e in graph['edges'] if e['source'] == condition}, {'control'})
        self.assertTrue(all(e.get('branch') for e in graph['edges'] if e['kind'] == 'control'))

    def test_shadowed_local_is_not_storage_and_cannot_feed_outer_use(self):
        source = contract('uint x=n; {uint x=3; x+=1;} a.transfer(x); stored=n;').replace('0.4.26', '0.8.28').replace('address a', 'address payable a')
        graph = self.api.build_semantic_graph(indexed(source, '0.8.28'), 'contract.sol')
        inner = self.node(source, graph, 'x+=1')
        transfer = self.node(source, graph, 'a.transfer(x)')
        self.assertIsNone(graph['nodes'][inner]['sink_kind'])
        self.assertIsNone(self.api.find_dependency_path(graph, inner, transfer, 20))
        self.assertEqual({graph['nodes'][i]['sink_kind'] for i in graph['sinks']}, {'external_call', 'storage_write'})

    def test_independent_sinks_and_functions_do_not_become_edges(self):
        source, graph = self.graph('a.transfer(1); a.transfer(2); helper(n);', helpers='function helper(uint n) internal {stored=n;}')
        a = self.node(source, graph, 'a.transfer(1)')
        b = self.node(source, graph, 'a.transfer(2)')
        c = self.node(source, graph, 'stored=n')
        self.assertIsNone(self.api.find_dependency_path(graph, a, b, 20))
        self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph, 'helper(n)'), c, 20))
        self.assertTrue(graph['limitations'])

    def test_unsupported_loop_and_alias_do_not_bridge_definitions(self):
        source, graph = self.graph('uint x=n+1; while(flag){x=7;} a.transfer(x);')
        self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph, 'n+1'), self.node(source, graph, 'a.transfer(x)'), 20))
        self.assertTrue(any('loop' in x for x in graph['limitations']))
        source = 'pragma solidity 0.4.26; contract C {uint[] xs; function f(uint n) public {uint[] storage alias=xs; alias[0]=n; xs[1]=n;}}'
        graph = self.api.build_semantic_graph(indexed(source), 'contract.sol')
        self.assertTrue(any('alias' in x for x in graph['limitations']))
        self.assertNotIn(self.node(source, graph, 'alias[0]=n'), graph['sinks'])

    def test_ids_are_file_qualified_stable_and_utf8_ranges_are_characters(self):
        source = contract('/* λ */ uint x=n+1; a.transfer(x);')
        index = indexed(source)
        first = self.api.build_semantic_graph(index, 'one.sol')
        self.assertEqual(first, self.api.build_semantic_graph(index, 'one.sol'))
        second = self.api.build_semantic_graph(index, 'two.sol')
        self.assertFalse(set(first['nodes']) & set(second['nodes']))
        node = first['nodes'][self.node(source, first, 'n+1')]
        self.assertEqual(node['start'], source.index('n+1'))
        self.assertEqual(node['file'], 'one.sol')
        self.assertIsInstance(node['function_ast_id'], int)

    def test_missing_ast_is_explicitly_unavailable_and_hop_types_are_strict(self):
        source = contract('a.transfer(n);')
        graph = self.api.build_semantic_graph(build_program_index(source, hashlib.sha256(source.encode()).hexdigest()), 'x.sol')
        self.assertEqual(graph['status'], 'unavailable')
        self.assertFalse(graph['edges'])
        for hops in (-1, True, 1.5, '2'):
            with self.assertRaises(ValueError):
                self.api.find_dependency_path(graph, 'x', 'y', hops)

    def test_call_option_setters_are_not_sinks_but_inner_invocations_survive(self):
        source, graph = self.graph('a.call.value(n); a.call.value(n)(); a.call.gas(a.send(n)?1:2);')
        texts = {source[graph['nodes'][i]['start']:graph['nodes'][i]['end']] for i in graph['sinks']}
        self.assertEqual(texts, {'a.call.value(n)()', 'a.send(n)'})

    def test_reentry_effect_needs_same_resolved_storage_access(self):
        for legacy in (False, True):
            source = 'pragma solidity 0.4.26; contract C {mapping(address=>uint) balances; function f(address a) public {a.call.value(balances[msg.sender])(); balances[msg.sender]=0;}}'
            graph = self.api.build_semantic_graph(indexed(source, legacy=legacy), 'contract.sol')
            call = self.node(source, graph, 'a.call.value(balances[msg.sender])()')
            write = self.node(source, graph, 'balances[msg.sender]=0')
            path = self.api.find_dependency_path(graph, call, write, 1)
            self.assertIsNotNone(path)
            edge = next(e for e in graph['edges'] if e['id'] in path['edge_ids'])
            self.assertEqual(edge['kind'], 'effect')
            self.assertTrue(edge['storage_access_id'])
            source = source.replace('balances[msg.sender]=0', 'balances[a]=0')
            graph = self.api.build_semantic_graph(indexed(source, legacy=legacy), 'contract.sol')
            self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph, 'a.call.value(balances[msg.sender])()'), self.node(source, graph, 'balances[a]=0'), 9))

    def test_effect_is_killed_by_overwrite_and_cannot_cross_branches(self):
        for body in ('a.call.value(stored)(); stored=7; stored=0;',
                     'if(flag){a.call.value(stored)();}else{stored=0;}'):
            source, graph = self.graph(body)
            call = self.node(source, graph, 'a.call.value(stored)()')
            write = self.node(source, graph, 'stored=0')
            self.assertIsNone(self.api.find_dependency_path(graph, call, write, 1))

    def test_storage_read_through_local_value_retains_effect_witness(self):
        source, graph = self.graph('uint amount=stored; a.call.value(amount)(); stored=0;')
        self.assertIsNotNone(self.api.find_dependency_path(graph, self.node(source, graph, 'a.call.value(amount)()'), self.node(source, graph, 'stored=0'), 1))

    def test_high_risk_sink_resolves_loop_feature_in_actual_helper(self):
        source, graph = self.graph('helper(n); a.call.value(n)();', helpers='function helper(uint n) internal {for(uint i=0;i<n;i++){stored+=i;}}')
        sink = self.node(source, graph, 'a.call.value(n)()')
        matches = [b for b in graph.get('blind_spots', []) if b['sink_id'] == sink]
        self.assertTrue(matches)
        self.assertTrue(any(b['feature_kind'] == 'complex_loop' and b['call_path'] for b in matches))
        source, graph = self.graph('a.call.value(n)();', helpers='function verifyProof(uint n) internal {stored=n;}')
        self.assertEqual(graph.get('blind_spots'), [])

    def test_unresolved_mapping_index_and_intervening_write_cannot_prove_effect(self):
        for body in ('a.call.value(balances[key(a)])(); balances[a]=0;',
                     'a.call.value(balances[msg.sender])(); balances[a]=7; balances[msg.sender]=0;'):
            source = 'pragma solidity 0.4.26; contract C {mapping(address=>uint) balances; function f(address a) public {' + body + '} function key(address a) internal returns(address){return a;}}'
            graph = self.api.build_semantic_graph(indexed(source), 'contract.sol')
            call = next(n['id'] for n in graph['nodes'].values() if n['sink_kind']=='external_call')
            last = max((n for n in graph['nodes'].values() if n['sink_kind']=='storage_write'), key=lambda n:n['start'])['id']
            self.assertIsNone(self.api.find_dependency_path(graph, call, last, 1))

    def test_legacy_builtin_destruction_is_sink_but_user_name_is_not(self):
        source, graph = self.graph('selfdestruct(a);')
        self.assertEqual([graph['nodes'][i]['sink_kind'] for i in graph['sinks']], ['destruction'])
        source, graph = self.graph('suicide(n);', helpers='function suicide(uint n) internal {stored=n;}')
        self.assertNotIn(self.node(source, graph, 'suicide(n)'), graph['sinks'])

    def test_partial_root_and_invalid_overwrite_do_not_supply_stale_definitions(self):
        import copy
        source = contract('uint x=n+1; x=7; a.transfer(x);')
        original = indexed(source)
        artifact = copy.deepcopy(original['compiler_ast'])
        from contract_evidence.source.source_index import _ast_walk, _node_kind
        assignment = next(n for n,_ in _ast_walk(artifact['ast']) if _node_kind(n)=='Assignment')
        assignment['src']='-1:3:0'
        index = build_program_index(source, hashlib.sha256(source.encode()).hexdigest(), artifact)
        graph = self.api.build_semantic_graph(index, 'contract.sol')
        self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph, 'n+1'), self.node(source, graph, 'a.transfer(x)'), 20))
        artifact['ast'] = next(n for n,_ in _ast_walk(original['compiler_ast']['ast']) if _node_kind(n)=='FunctionDefinition')
        graph = self.api.build_semantic_graph(build_program_index(source, hashlib.sha256(source.encode()).hexdigest(), artifact), 'contract.sol')
        self.assertEqual(graph['status'], 'unavailable')

    def test_opposite_branch_witnesses_cannot_be_stitched_through_join(self):
        source, graph = self.graph('uint x=0; if(flag){x=n+1;}else{a.transfer(x);}')
        self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph, 'n+1'), self.node(source, graph, 'a.transfer(x)'), 20))

    def test_if_statement_projection_retains_statement_and_condition_ids(self):
        source = contract('if(n>1){a.transfer(n);}')
        index = indexed(source)
        graph = self.api.build_semantic_graph(index, 'contract.sol')
        statement = next(n for n in index['ast_nodes'] if n['kind']=='IfStatement')
        projection = graph.get('statement_aliases', {}).get(statement['id'])
        self.assertIsNotNone(projection)
        self.assertEqual(projection['statement_ast_id'], statement['id'])
        self.assertEqual(projection['node_id'], self.node(source, graph, 'n>1'))
        self.assertEqual(projection['basis'], 'if_condition')

    def test_sink_inventory_survives_unsupported_loop_and_legacy_sstore(self):
        for legacy in (False,True):
            source, graph = self.graph('while(flag){a.transfer(n);} assembly {sstore(0,1)}', legacy)
            self.assertEqual({graph['nodes'][i]['sink_kind'] for i in graph['sinks']}, {'external_call','storage_write'})
            self.assertTrue(graph['blind_spots'])

    def test_old_storage_value_cannot_prove_effect_after_storage_overwrite(self):
        source, graph = self.graph('uint amount=stored; stored=7; a.call.value(amount)(); stored=0;')
        self.assertIsNone(self.api.find_dependency_path(graph, self.node(source,graph,'a.call.value(amount)()'), self.node(source,graph,'stored=0'), 1))

    def test_unknown_call_return_does_not_shortcut_argument_to_output(self):
        source, graph = self.graph('uint x=n+1; uint y=helper(x); a.transfer(y);', helpers='function helper(uint n) internal returns(uint){return 7;}')
        self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph,'n+1'), self.node(source, graph,'a.transfer(y)'), 20))

    def test_conditional_expression_cannot_stitch_opposite_effects(self):
        for body in ('flag ? a.call.value(stored)() : (stored=0)==1;', 'flag ? (stored=0)==1 : a.call.value(stored)();'):
            source, graph = self.graph(body)
            self.assertIsNone(self.api.find_dependency_path(graph, self.node(source, graph,'a.call.value(stored)()'), self.node(source, graph,'stored=0'), 20))

    def test_unknown_helper_argument_does_not_resurrect_storage_provenance(self):
        for initializer, expected in [('helper(stored)', False), ('stored', True)]:
            source, graph = self.graph('uint amount='+initializer+'; a.call.value(amount)(); stored=0;', helpers='function helper(uint n) internal returns(uint){return 7;}')
            path = self.api.find_dependency_path(graph, self.node(source, graph,'a.call.value(amount)()'), self.node(source, graph,'stored=0'), 1)
            self.assertEqual(path is not None, expected)
