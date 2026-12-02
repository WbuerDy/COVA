import unittest
import copy
from unittest.mock import patch
from types import SimpleNamespace
from contract_evidence.evaluations.neural_candidate_validation import heldout_pointer_accuracy, pool_counts
from tests.learning.test_neural_anchor_schema import query

class NeuralCandidateValidationTests(unittest.TestCase):
    def test_heldout_score_is_model_response_against_target(self):
        q=query();rows=[dict(id='a',query=q,target=dict(swc_id='SWC-107',ast_node_id=12)),dict(id='b',query=q,target=dict(swc_id='SWC-107',ast_node_id=12))]
        artifact=dict(predictions=[dict(query_id=q['id'],raw_response='{"swc_id":null,"ast_node_id":null}')],rejected=[])
        result=heldout_pointer_accuracy(rows,artifact)
        self.assertEqual(result['pointer_correct'],0)
        self.assertEqual(result['abstained'],2)
        self.assertEqual(result['examples'],2)
    def test_attached_anchor_requires_witness_even_when_source_ast_is_valid(self):
        from contract_evidence.evaluations.neural_candidate_validation import validate_pool
        ast=dict(id=7,kind='FunctionCall',start=1,end=3)
        graph_node=dict(id='n',ast_id=7,file='x.sol',snapshot_id='s',function_ast_id=2,start=1,end=3,kind='FunctionCall',sink_kind='external_call')
        validator=SimpleNamespace(files={'x.sol':dict(snapshot_id='s',index=dict(ast_nodes=[ast],declarations=[]))},graphs={'x.sol':dict(nodes={'n':graph_node},edges=[])})
        validator.graphs_for=lambda policy:validator.graphs
        group=dict(id='g',record_ids=['r'],anchor_nodes=[graph_node])
        binding=dict(file='x.sol',snapshot_id='s',start=1,end=3,kind='FunctionCall',function_ast_id=2,graph_node_id='n')
        anchor=dict(binding,ast_node_id=7,signal_id='N',context_only=False,sink_kind='forged_sink')
        entry=dict(id='g',native_group_id='g',native_snapshot=group,record_ids=['r'],categories=[],native_anchors=[graph_node],static_swc_votes={},neural_anchors=[],witnessed_links=[])
        baseline=dict(entries=[copy.deepcopy(entry)])
        entry['neural_anchors']=[anchor]
        pool=dict(entries=[entry],signals=[dict(id='N',proposal={'swc_id':'SWC-107','ast_node_id':7},binding=binding,static_vote=False,neural_signal=True)])
        with patch('contract_evidence.evaluations.neural_candidate_validation.EvidenceSliceValidator',return_value=validator),patch('contract_evidence.evaluations.neural_candidate_validation._trusted_files',return_value={}),patch('contract_evidence.evaluations.neural_candidate_validation._structure',return_value=({},[],[])):
            audit=validate_pool(dict(evidence=[dict(id='r')]),dict(semantic_alignment=dict(groups=[group])),pool,baseline)
        self.assertIn('neural_attachment_witness_missing',audit['issues'])
        self.assertIn('neural_anchor_sink_kind_invalid',audit['issues'])
    def test_legacy_discovery_sink_and_witness_use_independent_canonical_policy(self):
        import hashlib
        import json
        from pathlib import Path
        import subprocess
        import tempfile
        from tests.support.paths import PROJECT_ROOT
        from tests.collection.test_semantic_alignment import report
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import build_neural_queries, augment_candidate_pool
        from contract_evidence.evaluations.neural_candidate_validation import validate_pool
        from contract_evidence.evaluations.alignment_validation import _trusted_files
        from contract_evidence.source.evidence_slices import EvidenceSliceValidator
        source = ('pragma solidity ^0.4.0; contract C { mapping(address => uint) balances; '
                  'function withdraw() public { uint amount = balances[msg.sender]; '
                  'if (!(msg.sender.call.value(amount)())) { throw; } balances[msg.sender] = 0; }}')
        call = 'msg.sender.call.value(amount)()'
        with tempfile.TemporaryDirectory() as temporary:
            Path(temporary, 'contract.sol').write_text(source)
            compiled = subprocess.run([str(PROJECT_ROOT / '.local-runtime/solcx/solc-v0.4.9'),
                '--combined-json', 'ast', 'contract.sol'], cwd=temporary, text=True,
                capture_output=True, check=True, timeout=10)
            tree = json.loads(compiled.stdout)['sources']['contract.sol']['AST']
        digest = hashlib.sha256(source.encode()).hexdigest()
        record = dict(source=source, evidence=[report(source, 'u', category='unknown', quote=call),
            report(source, 'known', tool='mythril', category='SWC-107', quote=call)],
            compiler_ast=dict(ast=tree, provenance=dict(snapshot_id=digest, input_source={'sha256': digest},
                execution={'returncode': 0}, compiler={'version': '0.4.9'})))
        native = align_candidates(record)
        q = build_neural_queries(record, native)['queries'][0]
        target = next(n for n in q['allowed_nodes'] if n['code'] == call)
        wire = dict(query_id=q['id'], query_sha256=q['query_sha256'], model_identity=dict(
            base_revision='488639f1ff808d1d3d0ba301aef8c11461451ec5', adapter_sha256=None, run_id='legacy-policy'),
            raw_response=json.dumps(dict(swc_id='SWC-107', ast_node_id=target['ast_node_id'])))
        baseline = augment_candidate_pool(record, native, [])
        pool = augment_candidate_pool(record, native, [wire])
        validator = EvidenceSliceValidator(_trusted_files(record))
        node_id = q['bindings'][str(target['ast_node_id'])]['graph_node_id']
        self.assertIsNone(validator.graphs['contract.sol']['nodes'][node_id]['sink_kind'])
        discovered = validator.graphs_for({'graph_policy': 'source_bound_discovery_v1'})
        self.assertEqual(discovered['contract.sol']['nodes'][node_id],
                         native['semantic_alignment']['graphs']['contract.sol']['nodes'][node_id])
        self.assertTrue(any(e['witnessed_links'] for e in pool['entries']))
        self.assertEqual(validate_pool(record, native, pool, baseline)['issues'], [])
        forged = copy.deepcopy(pool)
        attached = next(e for e in forged['entries'] if e['witnessed_links'])
        attached['neural_anchors'][0]['sink_kind'] = 'forged_sink'
        attached['witnessed_links'][0].update(basis='dependency_path', hops=1,
            node_ids=[node_id, node_id], edge_ids=['forged_edge'], target_id=node_id)
        issues = validate_pool(record, native, forged, baseline)['issues']
        self.assertIn('neural_anchor_sink_kind_invalid', issues)
        self.assertIn('neural_attachment_witness_invalid', issues)
    def alias_material(self):
        from tests.collection.test_semantic_alignment import compiled, report
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import augment_candidate_pool
        source = 'pragma solidity ^0.4.26; contract C { function f(address a,uint n) public { if(n>0){a.transfer(n);} } }'
        record = compiled(source, [report(source, 'condition', category='SWC-107', quote='if(n>0){a.transfer(n);}'),
            report(source, 'sink', tool='mythril', category='SWC-107', quote='a.transfer(n)')])
        native = align_candidates(record)
        pool = augment_candidate_pool(record, native, [])
        return record, native, pool
    def test_native_structure_and_core_survive_json_alias_keys_without_mutation(self):
        import json
        from contract_evidence.evaluations.neural_candidate_validation import validate_pool
        record, native, pool = self.alias_material()
        aliases = native['semantic_alignment']['graphs']['contract.sol']['statement_aliases']
        self.assertTrue(aliases)
        self.assertTrue(any(site.get('statement_alias') for g in native['semantic_alignment']['groups'] for site in g['initial_sites']))
        live = validate_pool(record, native, pool, pool)
        self.assertEqual(live['native_structure_audit']['issues'], [])
        persisted = json.loads(json.dumps(native))
        before = copy.deepcopy(persisted)
        original_pool = copy.deepcopy(pool)
        cached = validate_pool(record, persisted, pool, pool)
        self.assertEqual(cached['issues'], [])
        self.assertEqual(cached['native_structure_audit'], live['native_structure_audit'])
        self.assertEqual(cached['native_core_ranges'], live['native_core_ranges'])
        self.assertEqual(persisted, before)
        self.assertEqual(pool, original_pool)
    def test_forged_and_colliding_statement_alias_keys_fail_closed(self):
        import json
        from contract_evidence.evaluations.neural_candidate_validation import validate_pool
        record, native, pool = self.alias_material()
        for mutation in ('forged', 'collision', 'noncanonical_key'):
            persisted = json.loads(json.dumps(native))
            aliases = persisted['semantic_alignment']['graphs']['contract.sol']['statement_aliases']
            key = next(iter(aliases))
            if mutation == 'forged': aliases[key]['node_id'] = 'forged-node'
            elif mutation == 'collision': aliases[int(key)] = copy.deepcopy(aliases[key])
            else: aliases['0' + key] = aliases.pop(key)
            before = copy.deepcopy(persisted)
            with self.subTest(mutation=mutation):
                result = validate_pool(record, persisted, pool, pool)
                self.assertIn('native_statement_alias_binding_invalid', result['issues'])
                self.assertEqual(persisted, before)
    def test_unique_counts_do_not_treat_repeated_entries_as_new_sites(self):
        node=dict(file='x.sol',snapshot_id='s',ast_id=7,start=0,end=2,kind='FunctionCall',context_only=False)
        entry=dict(id='a',neural_anchors=[node],neural_hypotheses=[dict(swc_id='SWC-107',ast_node_id=7)])
        counts=pool_counts(dict(entries=[entry,{**entry,'id':'b'}],signals=[],rejected=[]))
        self.assertEqual(counts['unique_operation_sites'],1)
        self.assertEqual(counts['entries'],2)

if __name__=='__main__':unittest.main()
