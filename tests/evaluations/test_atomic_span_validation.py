"""Atomic recall is additive; trusted reconstruction precedes annotation access."""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

from tests.source.test_atomic_spans import fixture
from contract_evidence.source.atomic_spans import group_atomic_statement_spans
from contract_evidence.source.semantic_dependencies import build_semantic_graph
from contract_evidence.evaluations.alignment_validation import validate_alignment_records


def material():
    source, index, anchors = fixture('if (\n a.call()\n) {\n stored=2;\n}\nuint unrelated=9;', ['a.call()'])
    files = {'contract.sol':dict(source=source,snapshot_id=index['snapshot_id'],index=index)}
    graph = build_semantic_graph(index, 'contract.sol')
    anchors = [dict(graph['nodes'][anchors[0]['id']])]
    group = dict(id='g',categories=['SWC-107'],anchor_nodes=anchors,record_ids=[],matches=[],
                 atomic_statement_spans=group_atomic_statement_spans(files,anchors))
    row = dict(id='c',source=source,filename='contract.sol',snapshot_id=index['snapshot_id'],compiler_ast=index['compiler_ast'],truth='SWC-107',evidence=[])
    out = dict(files=files,candidates=[],semantic_alignment=dict(groups=[group],graphs={'contract.sol':graph}))
    return row, out


class AtomicValidationTests(unittest.TestCase):
    def evaluate(self, row, out, target=') {', *, loader=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'raw.sol'
            source = row['source']
            line = source.count('\n',0,source.index(target))+2
            path.write_text('// @vulnerable_at_lines: '+str(line)+'\n'+source)
            manifest = {'records':[dict(id='c',raw_matches=[dict(path=str(path))])]}
            return validate_alignment_records([row],aligner=lambda row,**kw:out,
                **({'raw_manifest_loader':lambda: loader(manifest)} if loader else {'raw_manifest':manifest}))

    def test_header_continuation_is_atomic_gain_with_strict_and_slice_unchanged(self):
        row,out = material()
        result = self.evaluate(row,out)
        self.assertEqual(result['counts']['covered_sites'],0)
        self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),1)
        self.assertEqual(result['coverage_metrics']['atomic_statement_site_recall']['covered'],1)
        self.assertEqual(result['coverage_metrics']['routed_atomic_statement_site_recall']['covered'],1)
        site = result['cases'][0]['annotation']['sites'][0]
        self.assertEqual(site['atomic_statement_group_ids'],['g'])
        self.assertTrue(site['atomic_statement_covered'])
        self.assertEqual(result['counts']['slice_code_covered_sites'],0)
        self.assertEqual(result['atomic_statement_policy']['policy_id'],'atomic-statement-v1')

    def test_body_outside_valid_header_receives_no_atomic_credit(self):
        row,out = material()
        result = self.evaluate(row,out,'stored=2;')
        self.assertEqual(result['counts']['covered_sites'],0)
        self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),0)

    def test_mutated_full_envelope_is_refused_by_trusted_reconstruction(self):
        for mutation in ('body_end','hash','owner','witness','missing','extra','policy','deleted'):
            row,out = material()
            value = out['semantic_alignment']['groups'][0]['atomic_statement_spans']
            span = value['spans'][0]
            if mutation == 'body_end':
                span['end'] = row['source'].index('stored=2;')+len('stored=2;')
                span['quote_sha256'] = hashlib.sha256(row['source'][span['start']:span['end']].encode()).hexdigest()
            elif mutation == 'hash': span['quote_sha256'] = '0'*64
            elif mutation == 'owner': span['function_ast_id'] += 1
            elif mutation == 'witness': span['witness']['condition_ast_id'] += 1
            elif mutation == 'missing': value['spans'].clear()
            elif mutation == 'extra': value['spans'].append(copy.deepcopy(span))
            elif mutation == 'policy': value['policy_sha256'] = '0'*64
            else: del out['semantic_alignment']['groups'][0]['atomic_statement_spans']
            with self.subTest(mutation=mutation):
                result = self.evaluate(row,out)
                self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),0)
                audit = result['cases'][0]['structure']['atomic_statements'][0]
                self.assertFalse(audit['valid'])
                self.assertTrue(audit['issues'])

    def test_noise_boundary_and_invalid_group_do_not_gain_atomic_credit(self):
        for kind in ('NOISE','BOUNDARY','invalid'):
            row,out = material()
            group = out['semantic_alignment']['groups'][0]
            if kind == 'invalid': group['record_ids'] = ['forged']
            else: group['opaque_tier'] = kind
            with self.subTest(kind=kind):
                result = self.evaluate(row,out)
                self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),0)

    def test_frozen_hash_and_independent_reconstruction_precede_truth_loader(self):
        row,out = material()
        baseline = self.evaluate(row,copy.deepcopy(out))
        def loader(manifest):
            out['semantic_alignment']['groups'][0]['atomic_statement_spans']['spans'].clear()
            out['files']['contract.sol']['index']['ast_nodes'].clear()
            return manifest
        result = self.evaluate(row,out,loader=loader)
        self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),1)
        self.assertIn('atomic_statement_inventory_sha256', result)
        self.assertEqual(result['atomic_statement_inventory_sha256'],baseline['atomic_statement_inventory_sha256'])
        row['truth'] = 'SWC-999'
        _,fresh = material()
        changed = self.evaluate(row,fresh)
        self.assertEqual(changed['atomic_statement_inventory_sha256'],baseline['atomic_statement_inventory_sha256'])

    def test_strict_hit_remains_atomic_when_boundary_expansion_unavailable(self):
        row,out = material()
        # An absent envelope cannot create broader context, but an independently
        # verified strict hit remains in the explicitly inclusive atomic metric.
        del out['semantic_alignment']['groups'][0]['atomic_statement_spans']
        result = self.evaluate(row,out,'a.call()')
        self.assertEqual(result['counts']['covered_sites'],1)
        self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),1)

    def test_archive_route_retains_atomic_recall_but_not_routed_credit(self):
        row,out = material()
        out['semantic_alignment']['groups'][0]['routing_policy'] = dict(status='ARCHIVE_ONLY',samples=0)
        result = self.evaluate(row,out)
        self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),1)
        self.assertEqual(result['counts'].get('routed_atomic_statement_covered_sites'),0)

    def test_forged_producer_function_owner_cannot_receive_atomic_strict_fallback(self):
        row,out = material()
        group = out['semantic_alignment']['groups'][0]
        node = group['anchor_nodes'][0]
        node['function_ast_id'] = 9999
        out['semantic_alignment']['graphs']['contract.sol']['nodes'][node['id']].update(node)
        out['files']['contract.sol']['index']['declarations'].append(dict(
            id='forged', ast_id=9999, kind='function', start=node['start'], end=node['end'], indexing_mode='ast'))
        group['atomic_statement_spans'] = group_atomic_statement_spans(out['files'],group['anchor_nodes'])
        result = self.evaluate(row,out,'a.call()')
        self.assertEqual(result['counts'].get('atomic_statement_covered_sites'),0)
        self.assertIn('atomic_origin_not_bound_to_trusted_ast',result['cases'][0]['structure']['atomic_statements'][0]['issues'])

    def test_discovery_context_risk_seed_is_checked_against_independent_discovery_graph(self):
        from tests.source.test_discovery_legacy_ast import native_index
        from contract_evidence.source.semantic_dependencies import build_discovery_semantic_graph
        from contract_evidence.source.evidence_slices import extract_evidence_slice
        index = native_index('stored=n+1;')
        source = index['source']
        files = {'contract.sol':dict(source=source,snapshot_id=index['snapshot_id'],index=index)}
        graph = build_discovery_semantic_graph(index,'contract.sol')
        seed = dict(graph['nodes'][graph['sinks'][0]])
        value = extract_evidence_slice(files,{'contract.sol':graph},[seed])
        self.assertEqual(value['graph_policy'],'source_bound_discovery_v1')
        report = dict(id='r',source='slither',file='contract.sol',category='SWC-101',
                      location_range=dict(start=seed['start'],end=seed['end']))
        row = dict(id='c',source=source,filename='contract.sol',snapshot_id=index['snapshot_id'],
                   compiler_ast=index['compiler_ast'],evidence=[report])
        group = dict(id='g',categories=['SWC-101'],record_ids=['r'],opaque_tier='HIGH',
                     anchor_nodes=[],slice_seed_nodes=[seed],evidence_slice=value,matches=[])
        out = dict(files=files,candidates=[],semantic_alignment=dict(groups=[group],graphs={'contract.sol':graph}))
        result = validate_alignment_records([row],aligner=lambda row,**kw:out)
        audit = result['cases'][0]['structure']['evidence_slices'][0]
        self.assertTrue(audit['valid'],audit)
        self.assertEqual(result['counts']['invalid_slice_groups'],0)

    def test_discovery_dependency_witness_uses_independent_graph_of_same_policy(self):
        from tests.source.test_discovery_legacy_ast import native_index
        from contract_evidence.source.semantic_dependencies import build_discovery_semantic_graph, find_dependency_path
        from contract_evidence.source.evidence_slices import extract_evidence_slice
        index = native_index('stored=n+1;')
        source = index['source']
        files = {'contract.sol':dict(source=source,snapshot_id=index['snapshot_id'],index=index)}
        graph = build_discovery_semantic_graph(index,'contract.sol')
        first = next(dict(n) for n in graph['nodes'].values() if source[n['start']:n['end']] == 'n+1')
        sink = dict(graph['nodes'][graph['sinks'][0]])
        path = find_dependency_path(graph,first['id'],sink['id'],3)
        self.assertIsNotNone(path)
        seeds = [first,sink]
        value = extract_evidence_slice(files,{'contract.sol':graph},seeds)
        reports = [dict(id=rid,source='slither',category='SWC-101') for rid in ('a','b')]
        row = dict(id='c',source=source,filename='contract.sol',snapshot_id=index['snapshot_id'],
                   compiler_ast=index['compiler_ast'],evidence=reports)
        group = dict(id='g',categories=['SWC-101'],record_ids=['a','b'],anchor_nodes=seeds,
            atomic_statement_spans=group_atomic_statement_spans(files,seeds),evidence_slice=value,
            initial_sites=[dict(report_id=rid,node_id=node['id']) for rid,node in zip(('a','b'),seeds)],
            matches=[dict(path,basis='dependency_path',record_ids=['a','b'],source_id=first['id'],sink_id=sink['id'])])
        locations = {rid:dict(node,status='mapped') for rid,node in zip(('a','b'),seeds)}
        out = dict(files=files,candidates=[],semantic_alignment=dict(groups=[group],graphs={'contract.sol':graph},report_locations=locations))
        result = validate_alignment_records([row],aligner=lambda row,**kw:out)
        self.assertEqual(result['counts']['structural_issues'],0,result['cases'][0]['structure'])
