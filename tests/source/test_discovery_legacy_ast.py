"""Native 0.4.9 CLI discovery, separate from compiler certificates."""
import copy
import hashlib
import importlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from tests.support.paths import PROJECT_ROOT
from contract_evidence.source.source_index import build_program_index, _ast_walk, _attrs
from contract_evidence.source.semantic_dependencies import build_semantic_graph
from contract_evidence.source.blind_spots import structure_blind_spots
from contract_evidence.compiler.compiler_failure_paths import _Check


def native_index(body, extra='', returns=''):
    source = 'pragma solidity 0.4.9; contract C { uint stored; function f(address a,uint n) public ' + returns + ' {' + body + '}' + extra + '}'
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'contract.sol'
        path.write_text(source)
        run = subprocess.run([str(PROJECT_ROOT / '.local-runtime/solcx/solc-v0.4.9'), '--ast-json', str(path)], capture_output=True, text=True, check=True, timeout=10)
    root = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index('{'):])[0]
    snapshot = hashlib.sha256(source.encode()).hexdigest()
    artifact = dict(ast=root, provenance=dict(snapshot_id=snapshot, input_source={'sha256':snapshot}, execution={'returncode':0}, compiler={'version':'0.4.9'}))
    return build_program_index(source, snapshot, artifact)


class DiscoveryLegacyTests(unittest.TestCase):
    def discovery(self, index):
        api = importlib.import_module('contract_evidence.source.semantic_dependencies')
        self.assertTrue(hasattr(api, 'build_discovery_semantic_graph'))
        return api.build_discovery_semantic_graph(index, 'contract.sol')

    def test_primitive_parameter_storage_and_native_certificate_unchanged(self):
        index = native_index('stored=n+1;')
        before = copy.deepcopy(index)
        strict = build_semantic_graph(index, 'contract.sol')
        self.assertFalse(_Check(index['source'], index).complete())
        graph = self.discovery(index)
        hits = structure_blind_spots(index, 'contract.sol', graph)['hits']
        self.assertIn('BS4', [h['rule_id'] for h in hits])
        self.assertTrue(any(n['sink_kind']=='storage_write' for n in graph['nodes'].values()))
        self.assertTrue(any(e.get('basis')=='source_ast_unique_lexical' for e in graph['edges']))
        self.assertEqual(strict, build_semantic_graph(index, 'contract.sol'))
        self.assertEqual(index, before)
        self.assertFalse(_Check(index['source'], index).complete())

    def test_old_native_call_and_environment(self):
        for body, rule in [('a.call.value(n)();','BS1'), ('if(now>n){a.send(1);}','BS3'), ('if(tx.origin!=a) throw; a.send(1);','BS3'), ('suicide(a);','BS2'), ('sha3(n); stored=n+1;','BS4')]:
            with self.subTest(body=body):
                index=native_index(body)
                result=structure_blind_spots(index,'contract.sol',self.discovery(index))
                self.assertIn(rule,[h['rule_id'] for h in result['hits']], result)

    def test_unknown_helper_shadow_and_configured_only_fail_closed(self):
        for body, extra in [('stored=helper(n);','function helper(uint x) internal returns(uint){return x+1;}'), ('uint stored=n; stored+=1;',''), ('a.call.value(n);','')]:
            index=native_index(body,extra)
            result=structure_blind_spots(index,'contract.sol',self.discovery(index))
            self.assertFalse(result['hits'],result)

    def test_invalid_identity_and_explicit_reference_do_not_recover(self):
        for mutation in ('source','duplicate','reference','version'):
            index=native_index('stored=n+1;')
            if mutation=='source': index['source']+=' '
            elif mutation=='duplicate': index['ast_nodes'].append(copy.deepcopy(index['ast_nodes'][-1]))
            elif mutation=='version': index['compiler_ast']['provenance']['compiler']['version']='0.4.24'
            else:
                for raw,_ in _ast_walk(index['compiler_ast']['ast']):
                    if raw.get('name')=='Identifier': raw['attributes']['referencedDeclaration']=999999
            result=structure_blind_spots(index,'contract.sol',self.discovery(index))
            self.assertFalse(result['hits'], (mutation,result))

    def test_unresolved_fingerprints_are_not_equal_symbols(self):
        from contract_evidence.source.blind_spots.arithmetic import fingerprint
        self.assertIsNone(fingerprint({'name':'Identifier','attributes':{'value':'x'}}))

    def test_omitted_statements_parameters_and_members_fail_coverage(self):
        from contract_evidence.source.discovery_ast import DiscoveryAST
        for drop in ('statement','parameter','member'):
            index=native_index('uint x=n; stored=x+1;')
            root=index['compiler_ast']['ast']
            if drop=='member': root['children'][1]['children'].pop(0)
            else:
                for raw,_ in list(_ast_walk(root)):
                    if raw.get('name')==('Block' if drop=='statement' else 'ParameterList') and raw.get('children'):
                        raw['children'].pop(0); break
            # Reindex the damaged AST too: coverage must catch an omission even
            # when normalized/raw dictionaries agree on what remains.
            index=build_program_index(index['source'],index['snapshot_id'],index['compiler_ast'])
            self.assertFalse(DiscoveryAST(index,'contract.sol').source_unit_complete,drop)
            self.assertFalse(structure_blind_spots(index,'contract.sol',self.discovery(index))['hits'])

    def test_builtin_and_address_shadow_custom_member_and_inheritance(self):
        cases=[('suicide(a);','function suicide(address x) internal {}'),
               ('sha3(n); stored=n+1;','function sha3(uint x) internal returns(bytes32){return bytes32(x);}'),
               ('uint now=n; if(now>1){a.send(1);}',''),
               ('uint x=n; {uint y=x;} stored=x+1;','')]
        for body,extra in cases:
            index=native_index(body,extra)
            result=structure_blind_spots(index,'contract.sol',self.discovery(index))
            # nested blocks with unused locals are source complete, but a use of
            # a nested local cannot be lexically recovered.
            if 'uint now=' in body: self.assertNotIn('BS3',[h['rule_id'] for h in result['hits']])
            elif 'uint y=' not in body: self.assertFalse(result['hits'],(body,result))
        index=native_index('stored=n+1;')
        source=index['source'].replace('contract C {','contract B {} contract C is B {')
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'contract.sol';path.write_text(source)
            run=subprocess.run([str(PROJECT_ROOT/'.local-runtime/solcx/solc-v0.4.9'),'--ast-json',str(path)],capture_output=True,text=True,check=True)
        root=json.JSONDecoder().raw_decode(run.stdout[run.stdout.index('{'):])[0]
        snapshot=hashlib.sha256(source.encode()).hexdigest()
        artifact=dict(ast=root,provenance=dict(snapshot_id=snapshot,input_source={'sha256':snapshot},execution={'returncode':0},compiler={'version':'0.4.9'}))
        index=build_program_index(source,snapshot,artifact)
        self.assertFalse(structure_blind_spots(index,'contract.sol',self.discovery(index))['hits'])

    def test_nested_local_unknown_join_overwrite_and_hash_output(self):
        for body in ['uint x=n+1; x=7; stored=x;',
                     'uint x=n+1; if(n>2){x=7;} stored=x;',
                     'uint x=n; {uint y=x; stored=y+1;}',
                     'stored=uint(sha3(n+1));']:
            index=native_index(body)
            result=structure_blind_spots(index,'contract.sol',self.discovery(index))
            self.assertNotIn('BS4',[h['rule_id'] for h in result['hits']],(body,result))

    def test_old_gas_configuration_final_invocation_only_and_type_conflict(self):
        from contract_evidence.source.discovery_ast import DiscoveryAST
        index=native_index('a.call.gas(n).value(1)();')
        sidecar=DiscoveryAST(index,'contract.sol')
        calls=[n for n,_ in _ast_walk(index['compiler_ast']['ast']) if n.get('name')=='FunctionCall']
        self.assertEqual(sum(bool(sidecar.native_call(n)) for n in calls),1)
        self.assertEqual(sum(bool(sidecar.call_configuration(n)) for n in calls),2)
        for n,_ in _ast_walk(index['compiler_ast']['ast']):
            if _attrs(n).get('member_name')=='value': n['attributes']['type']='function (uint256) returns (bool)'
        self.assertFalse(any(DiscoveryAST(index,'contract.sol').native_call(n) for n in calls))

    def test_discovery_slice_independently_reconstructs(self):
        from contract_evidence.source.evidence_slices import extract_evidence_slice,validate_evidence_slice
        index=native_index('stored=n+1;')
        files={'contract.sol':dict(index=index,source=index['source'],snapshot_id=index['snapshot_id'])}
        graph=self.discovery(index)
        seeds=[dict(graph['nodes'][graph['sinks'][0]])]
        value=extract_evidence_slice(files,{'contract.sol':graph},seeds)
        self.assertEqual(value.get('graph_policy'),'source_bound_discovery_v1')
        self.assertTrue(validate_evidence_slice(value,files,seeds)['valid'])
        forged=copy.deepcopy(value);forged['graph_policy']='compiler_native'
        self.assertFalse(validate_evidence_slice(forged,files,seeds)['valid'])

    def test_native_mapping_address_primitive_arithmetic(self):
        index=native_index('balances[msg.sender]+=n;','mapping(address => uint) balances;')
        graph=self.discovery(index)
        result=structure_blind_spots(index,'contract.sol',graph)
        self.assertIn('BS4',[h['rule_id'] for h in result['hits']],result)
        self.assertTrue(any(graph['nodes'][s]['sink_kind']=='storage_write' for s in graph['sinks']))

    def test_native_missing_reference_is_unknown_in_later_legacy_schema(self):
        from tests.source.test_semantic_dependencies import indexed
        from contract_evidence.source.discovery_ast import DiscoveryAST
        index=indexed('pragma solidity 0.4.26; contract C {uint x; function f(uint n) public {x=n+1;}}',legacy=True)
        index['compiler_ast']['provenance']['compiler']={'version':'0.4.26'}
        for raw,_ in _ast_walk(index['compiler_ast']['ast']):
            if raw.get('name')=='Identifier': raw['attributes'].pop('referencedDeclaration',None)
        self.assertFalse(DiscoveryAST(index,'contract.sol').available)
        graph=self.discovery(index)
        self.assertNotIn('discovery_basis',graph)
        self.assertFalse(structure_blind_spots(index,'contract.sol',graph)['hits'])

    def test_send_assigned_and_returned_success(self):
        for body in ['bool ok=a.send(n); if(!ok) throw;', 'return a.send(n);']:
            index=native_index(body,returns='returns(bool)' if body.startswith('return') else '')
            result=structure_blind_spots(index,'contract.sol',self.discovery(index))
            self.assertFalse(result['refusals'],result)
            self.assertNotIn('BS1',[h['rule_id'] for h in result['hits']])

    def test_unknown_address_helper_does_not_prove_native_receiver(self):
        index=native_index('helper(a).send(n);','function helper(address x) internal returns(address result){return x;}')
        graph=self.discovery(index)
        self.assertFalse(graph['sinks'])
        self.assertFalse(structure_blind_spots(index,'contract.sol',graph)['hits'])

    def test_duplicate_raw_ids_bad_parent_and_bad_declaration_type(self):
        from contract_evidence.source.discovery_ast import DiscoveryAST
        for mutation in ['duplicate_raw','parent','declaration_type','explicit_state']:
            index=native_index('stored=n+1;')
            if mutation=='parent': index['ast_nodes'][-1]['parent_id']=999999
            elif mutation=='duplicate_raw':
                root=index['compiler_ast']['ast'];root['children'].append(copy.deepcopy(root['children'][-1]))
            else:
                for raw,_ in _ast_walk(index['compiler_ast']['ast']):
                    if raw.get('name')=='VariableDeclaration' and _attrs(raw).get('name')=='stored':
                        raw['attributes']['type' if mutation=='declaration_type' else 'stateVariable']='uint8' if mutation=='declaration_type' else False
            graph=self.discovery(index)
            self.assertFalse(structure_blind_spots(index,'contract.sol',graph)['hits'],mutation)
            if mutation!='explicit_state': self.assertFalse(DiscoveryAST(index,'contract.sol').source_unit_complete)
