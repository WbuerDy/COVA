"""Real old-compiler source discovery through the complete alignment pipeline."""
import copy
import unittest

from tests.source.test_discovery_legacy_ast import native_index
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.compiler.compiler_failure_paths import _Check
from contract_evidence.evaluations.alignment_validation import validate_alignment_records
from contract_evidence.source.atomic_spans import group_atomic_statement_spans
from contract_evidence.source.evidence_slices import validate_evidence_slice
from contract_evidence.source.discovery_ast import SCHEMA as DISCOVERY_SCHEMA
from contract_evidence.source.source_index import _ast_walk, _node_kind


def row_for(index, evidence=None):
    return dict(id='local-old-compiler',source=index['source'],filename='contract.sol',
                snapshot_id=index['snapshot_id'],compiler_ast=index['compiler_ast'],
                evidence=list(evidence or []),tool_runs=[])


class CandidateRecallIntegrationTests(unittest.TestCase):
    def test_native_049_pending_structural_contexts_keep_real_source_nodes_and_raw_ast(self):
        for body,rule in [('stored=n+1;','BS4'), ('a.call.value(n)();','BS1'),
                          ('if(now>n){a.send(1);}','BS3'), ('suicide(a);','BS2')]:
            with self.subTest(body=body):
                index = native_index(body)
                row = row_for(index)
                before = copy.deepcopy(row)
                result = align_candidates(row)
                semantic = result['semantic_alignment']
                groups = semantic['groups']
                matching = [g for g in groups if any(h.get('rule_id') == rule for h in g['blind_feature_links'])]
                self.assertTrue(matching,(rule,groups))
                self.assertTrue(all(g['structural_pending'] for g in matching))
                self.assertTrue(all(g['id'] in semantic['pending_structural_candidate_ids'] for g in matching))
                self.assertEqual(row,before)
                file = result['files']['contract.sol']
                self.assertEqual(file['index']['compiler_ast']['ast'],before['compiler_ast']['ast'])
                self.assertFalse(_Check(index['source'],index).complete())
                raw = {n['id']:n for n,_ in _ast_walk(index['compiler_ast']['ast']) if type(n.get('id')) is int}
                for group in groups:
                    self.assertEqual(group['atomic_statement_spans'],group_atomic_statement_spans(result['files'],group['anchor_nodes']))
                    for node in group['anchor_nodes']:
                        self.assertIn(node['ast_id'],raw)
                        self.assertEqual(node['kind'],_node_kind(raw[node['ast_id']]))
                        self.assertEqual(node['file'],'contract.sol')
                        self.assertEqual(node['snapshot_id'],index['snapshot_id'])
                    if group['evidence_slice'] is not None:
                        self.assertEqual(group['evidence_slice']['graph_policy'],'source_bound_discovery_v1')
                        checked = validate_evidence_slice(group['evidence_slice'],result['files'],group['anchor_nodes'])
                        self.assertTrue(checked['valid'],checked)
                audit = validate_alignment_records([row])
                self.assertEqual(audit['counts']['structural_issues'],0,audit['cases'][0]['structure'])
                self.assertEqual(audit['counts']['invalid_slice_groups'],0)
                self.assertEqual(audit['counts']['invalid_atomic_groups'],0)

    def test_native_report_binder_and_alignment_share_discovery_sink_identity(self):
        index = native_index('a.call.value(n)();')
        source = index['source']
        start = source.index('a.call.value(n)()')
        report = dict(id='r',source='slither',category='SWC-104',file='contract.sol',
                      location_range=dict(start=start,end=start+len('a.call.value(n)()')))
        row = row_for(index,[report])
        result = align_candidates(row)
        semantic = result['semantic_alignment']
        graph = semantic['graphs']['contract.sol']
        self.assertEqual(graph.get('discovery_basis'),DISCOVERY_SCHEMA)
        location = semantic['report_locations']['r']
        self.assertEqual(location['status'],'mapped',location)
        sink_ids = {graph['nodes'][ident]['ast_id'] for ident in graph['sinks']}
        self.assertIn(location['ast_id'],sink_ids)
        native = [g for g in semantic['groups'] if 'r' in g['record_ids']]
        self.assertTrue(native)
        self.assertTrue(any(g['sink_ids'] for g in native))
        audit = validate_alignment_records([row])
        self.assertEqual(audit['counts']['structural_issues'],0,audit['cases'][0]['structure'])

    def test_main_alignment_atomic_inventory_exists_and_freezes_before_truth_loader(self):
        row = row_for(native_index('stored=n+1;'))
        generated = []
        def generate(whitelisted,**kwargs):
            self.assertNotIn('truth',whitelisted)
            result = align_candidates(whitelisted,**kwargs)
            generated.append(result)
            return result
        def loader():
            self.assertEqual(len(generated),1)
            groups = generated[0]['semantic_alignment']['groups']
            self.assertTrue(groups)
            self.assertTrue(all('atomic_statement_spans' in group for group in groups))
            self.assertTrue(any(group['atomic_statement_spans']['spans'] for group in groups))
            groups[0]['atomic_statement_spans']['spans'].clear()
            return {'records':[]}
        baseline = validate_alignment_records([row])
        row['truth'] = 'generation-must-not-read-this'
        audit = validate_alignment_records([row],aligner=generate,raw_manifest_loader=loader)
        self.assertEqual(audit['atomic_statement_inventory_sha256'],baseline['atomic_statement_inventory_sha256'])
        self.assertEqual(audit['counts']['invalid_atomic_groups'],0)
        self.assertEqual(audit['counts']['structural_issues'],0)
