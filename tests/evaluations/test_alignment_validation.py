"""Candidate localization is evaluated after generation, independently of truth."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.support.paths import PROJECT_ROOT

SOURCE = '''contract C {
 function f(address a) public {
  a.call("");
  uint gap = 1;
  a.send(2);
 }
}
'''


def material(identifier='c', truth='SWC-107'):
    return dict(id=identifier, source=SOURCE, filename='c.sol',
                snapshot_id=hashlib.sha256(SOURCE.encode()).hexdigest(), truth=truth,
                labels=['WITHHELD_CANARY'], expected_category='WITHHELD_CANARY',
                evidence=[dict(id='r', source='slither', category='SWC-107', lines=[3])],
                tool_runs=[dict(id='s', tool='slither', status='ok')])


def aligned(record, *, alignment_k_hop=3):
    """Controlled canonical output; injection keeps evolving generation independent."""
    start = SOURCE.index('a.call'); end = SOURCE.index(';', start)
    node = dict(id='n', ast_id=2, kind='FunctionCall', file='c.sol',
                snapshot_id=record['snapshot_id'], function_ast_id=1,
                declaration_id='f', start=start, end=end, sink_kind='external_call')
    declaration = dict(id='f', ast_id=1, kind='function', start=SOURCE.index('function'),
                       end=SOURCE.rindex('}')-1, indexing_mode='ast')
    return dict(files={'c.sol': dict(source=SOURCE, snapshot_id=record['snapshot_id'],
                 index=dict(source=SOURCE, snapshot_id=record['snapshot_id'], ast_nodes=[dict(id=2, kind='FunctionCall', start=start, end=end)],
                            declarations=[declaration]))}, candidates=[dict(id='q', category='SWC-107')],
                semantic_alignment=dict(k_hop=alignment_k_hop, report_locations={'r': dict(node, status='mapped')}, opaque_regions=[],
                  groups=[dict(id='g', candidate_id='g', record_ids=['r'], categories=['SWC-107'],
                    alignment_status='SINGLE_TOOL', anchor_nodes=[node], initial_sites=[dict(report_id='r', node_id='n')], matches=[])]))


class AlignmentValidationTests(unittest.TestCase):
    def validate(self, *args, **kwargs):
        spec = importlib.util.find_spec('contract_evidence.evaluations.alignment_validation')
        self.assertIsNotNone(spec, 'alignment-only validation API must exist')
        from contract_evidence.evaluations.alignment_validation import validate_alignment_records
        return validate_alignment_records(*args, **kwargs)

    def manifest(self, directory, text, identifier='c'):
        path = Path(directory)/'raw.sol'; path.write_text(text)
        return dict(records=[dict(id=identifier, raw_matches=[dict(path=str(path),
            sha256=hashlib.sha256(path.read_bytes()).hexdigest())])])

    def test_truth_permutation_cannot_reach_generation_or_change_candidates(self):
        rows = [material(), material('other', 'SWC-101')]
        seen = []
        def checked(record, **kwargs):
            self.assertEqual(set(record), {'id', 'source', 'filename', 'snapshot_id', 'evidence', 'tool_runs'})
            self.assertNotIn('WITHHELD_CANARY', json.dumps(record))
            seen.append(copy.deepcopy(record)); return aligned(record, **kwargs)
        first = self.validate(rows, aligner=checked)
        rows[0]['truth'], rows[1]['truth'] = rows[1]['truth'], rows[0]['truth']
        second = self.validate(rows, aligner=checked)
        self.assertEqual(first['generation_input_sha256'], second['generation_input_sha256'])
        self.assertEqual(first['candidate_inventory_sha256'], second['candidate_inventory_sha256'])
        self.assertEqual(first['counts']['cases'], 2)
        self.assertEqual(first['counts']['category_covered_cases'], 1)
        self.assertEqual(len(seen), 4)

    def test_annotation_maps_only_after_generation_and_code_agreement(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.manifest(tmp, '// @vulnerable_at_lines: 4\n'+SOURCE)
            result = self.validate([material()], raw_manifest=manifest, aligner=aligned)
        row = result['cases'][0]
        self.assertEqual(row['annotation']['status'], 'mapped')
        self.assertEqual(row['annotation']['sites'][0]['prepared_lines'], [3])
        self.assertEqual(row['annotation']['sites'][0]['coverage'], 'covered')
        self.assertEqual(result['counts']['annotated_sites'], 1)
        self.assertEqual(result['counts']['mapped_sites'], 1)
        self.assertEqual(result['counts']['covered_sites'], 1)

    def test_different_code_refuses_mapping_and_keeps_site_denominator(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.manifest(tmp, '// @vulnerable_at_lines: 4\n'+SOURCE.replace('a.call', 'a.transfer'))
            result = self.validate([material()], raw_manifest=manifest, aligner=aligned)
        self.assertEqual(result['counts']['annotated_sites'], 1)
        self.assertEqual(result['counts']['unmapped_sites'], 1)
        self.assertEqual(result['counts']['covered_sites'], 0)
        self.assertEqual(result['cases'][0]['annotation']['sites'][0]['reason'], 'source_code_mismatch')

    def test_anchor_union_does_not_fill_gap_between_operations(self):
        def two(record, **kw):
            out=aligned(record, **kw); group=out['semantic_alignment']['groups'][0]
            other=copy.deepcopy(group['anchor_nodes'][0]); other.update(id='n2',ast_id=3,
                start=SOURCE.index('a.send'),end=SOURCE.index(';',SOURCE.index('a.send')))
            group['anchor_nodes'].append(other)
            out['files']['c.sol']['index']['ast_nodes'].append(dict(id=3,kind='FunctionCall',start=other['start'],end=other['end']))
            group.update(start=other['start'],end=other['end'])
            return out
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,'// @vulnerable_at_lines: 5\n'+SOURCE)
            result=self.validate([material()],raw_manifest=manifest,aligner=two)
        self.assertEqual(result['counts']['category_covered_cases'],1)
        self.assertEqual(result['counts']['covered_sites'],0)
        self.assertEqual(result['cases'][0]['annotation']['sites'][0]['coverage'],'missed')

    def test_function_anchor_and_bad_source_binding_cannot_count_as_exact_site(self):
        for mutation in ('function','snapshot','ast','range','function_id'):
            def broken(record, **kw):
                out=aligned(record,**kw); node=out['semantic_alignment']['groups'][0]['anchor_nodes'][0]
                if mutation=='function':node.update(kind='FunctionDefinition',start=SOURCE.index('function'),end=len(SOURCE)-2)
                elif mutation=='snapshot':node['snapshot_id']='stale'
                elif mutation=='ast':node['ast_id']=999
                elif mutation=='range':node['end']=len(SOURCE)+1
                else:node['function_ast_id']=999
                return out
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as tmp:
                manifest=self.manifest(tmp,'// @vulnerable_at_lines: 4\n'+SOURCE)
                result=self.validate([material()],raw_manifest=manifest,aligner=broken)
                self.assertEqual(result['counts']['covered_sites'],0)
                self.assertTrue(result['cases'][0]['structure']['issues'])

    def test_missing_annotations_failures_and_unknown_truth_retain_all_cases(self):
        rows=[material(),material('unknown',None),material('error')]
        def fails(record,**kw):
            if record['id']=='error':raise ValueError('controlled failure')
            return aligned(record,**kw)
        result=self.validate(rows,aligner=fails)
        self.assertEqual(result['counts']['cases'],3)
        self.assertEqual(result['counts']['generation_errors'],1)
        self.assertEqual(result['counts']['annotation_unavailable_cases'],3)
        self.assertEqual(result['counts']['category_truth_cases'],2)
        self.assertEqual(result['counts']['category_covered_cases'],1)
        self.assertEqual(len(result['cases']),3)

    def test_manifest_hash_mismatch_and_multiple_conflicting_annotations_refuse_gold(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,'// @vulnerable_at_lines: 4\n'+SOURCE)
            manifest['records'][0]['raw_matches'][0]['sha256']='bad'
            result=self.validate([material()],raw_manifest=manifest,aligner=aligned)
            self.assertEqual(result['cases'][0]['annotation']['status'],'unavailable')
            first=self.manifest(tmp,'// @vulnerable_at_lines: 4\n'+SOURCE)
            other=Path(tmp)/'other.sol';other.write_text('// @vulnerable_at_lines: 6\n'+SOURCE)
            first['records'][0]['raw_matches'].append(dict(path=str(other)))
            result=self.validate([material()],raw_manifest=first,aligner=aligned)
            self.assertEqual(result['cases'][0]['annotation']['status'],'ambiguous')
            self.assertEqual(result['counts']['covered_sites'],0)

    def test_no_candidate_result_is_a_miss_and_not_a_safety_verdict(self):
        def empty(record,**kw):
            out=aligned(record,**kw);out['candidates']=[];out['semantic_alignment']['groups']=[];return out
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,'// @vulnerable_at_lines: 4\n'+SOURCE)
            result=self.validate([material()],raw_manifest=manifest,aligner=empty)
        self.assertEqual(result['counts']['covered_sites'],0)
        self.assertEqual(result['counts']['no_candidate_cases'],1)
        self.assertNotIn('prediction',result['cases'][0])

    def test_k_rejects_bool_negative_and_noninteger(self):
        for value in (True,-1,1.5,'3'):
            with self.subTest(value=value),self.assertRaises(ValueError):self.validate([],alignment_k_hop=value,aligner=aligned)

    def test_default_aligner_is_late_bound(self):
        with patch('contract_evidence.collection.candidates.align_candidates',aligned):
            result=self.validate([material()])
        self.assertEqual(result['counts']['groups'],1)

    def test_cli_outside_cwd_and_exclusive_output(self):
        cli=PROJECT_ROOT/'scripts/audits/validate_candidate_alignment.py'
        self.assertTrue(cli.is_file(),'offline CLI must exist')
        with tempfile.TemporaryDirectory() as tmp:
            records=Path(tmp)/'records.json';records.write_text('[]')
            command=[sys.executable,'-B',str(cli),'--records',str(records)]
            result=subprocess.run(command,cwd=tmp,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(result.stdout)['counts']['cases'],0)
            output=Path(tmp)/'audit.json';output.write_text('protected')
            result=subprocess.run(command+['--output',str(output)],cwd=tmp,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(output.read_text(),'protected')

class AlignmentStructureHardeningTests(unittest.TestCase):
    validate = AlignmentValidationTests.validate
    manifest = AlignmentValidationTests.manifest
    def test_actual_graph_witness_checks_direction_hops_and_sink(self):
        record=material();record['evidence'].append(dict(id='other',source='mythril',category='SWC-107',lines=[4]))
        def witnessed(record, **kw):
            out=aligned(record,**kw);group=out['semantic_alignment']['groups'][0]
            sink=group['anchor_nodes'][0]
            start=dict(sink,id='start',ast_id=3,start=SOURCE.index('uint gap'),
                       end=SOURCE.index(';',SOURCE.index('uint gap')),kind='VariableDeclarationStatement',sink_kind=None)
            out['files']['c.sol']['index']['ast_nodes'].append(dict(id=3,kind=start['kind'],start=start['start'],end=start['end']))
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={'n':sink,'start':start},
                edges=[dict(id='edge',source='start',target='n',kind='data')],sinks=['n'])}
            group['record_ids']=['r','other'];group['anchor_nodes'].append(start)
            group['initial_sites']=[dict(report_id='r',node_id='n'),dict(report_id='other',node_id='start')]
            out['semantic_alignment']['report_locations']['other']=dict(start,status='mapped')
            group['matches']=[dict(basis='dependency_path',record_ids=['r','other'],source_id='start',sink_id='n',
                                  node_ids=['start','n'],edge_ids=['edge'],hops=1)]
            return out
        clean=self.validate([record],aligner=witnessed)
        self.assertEqual(clean['counts']['structural_issues'],0)
        for mutation in ('direction','hops','sink','missing_edge','source_id'):
            def broken(record,**kw):
                out=witnessed(record,**kw);semantic=out['semantic_alignment'];w=semantic['groups'][0]['matches'][0]
                if mutation=='direction':semantic['graphs']['c.sol']['edges'][0].update(source='n',target='start')
                elif mutation=='hops':w['hops']=4
                elif mutation=='sink':semantic['graphs']['c.sol']['nodes']['n']['sink_kind']=None
                elif mutation=='source_id':w['source_id']='foreign'
                else:w['edge_ids']=['missing']
                return out
            with self.subTest(mutation=mutation):
                result=self.validate([record],aligner=broken)
                self.assertIn('invalid_dependency_witness',[issue['reason'] for issue in result['cases'][0]['structure']['issues']])

    def test_core_ranges_admit_only_graph_bound_nodes_and_never_an_envelope(self):
        def forged(record,**kw):
            out=aligned(record,**kw);group=out['semantic_alignment']['groups'][0]
            group['core_anchor']=dict(ranges=[dict(file='c.sol',snapshot_id=record['snapshot_id'],
                 start=SOURCE.index('a.call'),end=SOURCE.index('a.send')+len('a.send(2)'),node_ids=['n'])])
            return out
        result=self.validate([material()],aligner=forged)
        self.assertIn('invalid_core_anchor_union',[issue['reason'] for issue in result['cases'][0]['structure']['issues']])

    def test_source_string_is_not_an_independent_annotation(self):
        source='contract C { string x = "@vulnerable_at_lines: 1"; }'
        row=material();row['source']=source
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,source)
            result=self.validate([row],raw_manifest=manifest,aligner=lambda r,**kw:{})
        self.assertEqual(result['counts']['annotated_sites'],0)
        self.assertEqual(result['cases'][0]['annotation']['status'],'unavailable')

    def test_all_generation_precedes_raw_annotation_file_reads(self):
        rows=[material(),material('second')]
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,'// @vulnerable_at_lines: 4\n'+SOURCE)
            def checked(record,**kw):
                if record['id']=='second':
                    Path(manifest['records'][0]['raw_matches'][0]['path']).unlink()
                return aligned(record,**kw)
            result=self.validate(rows,raw_manifest=manifest,aligner=checked)
        self.assertEqual(result['cases'][0]['annotation']['status'],'unavailable')

    def test_dependency_to_intermediate_retains_independent_downstream_sink_path(self):
        record=material();record['evidence'].append(dict(id='other',source='mythril',category='SWC-107',lines=[4]))
        def chained(record,**kw):
            out=aligned(record,**kw);group=out['semantic_alignment']['groups'][0];sink=group['anchor_nodes'][0]
            mid=dict(sink,id='mid',ast_id=3,start=SOURCE.index('uint gap'),end=SOURCE.index(';',SOURCE.index('uint gap')),sink_kind=None)
            start=dict(mid,id='start',ast_id=4)
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={'n':sink,'mid':mid,'start':start},edges=[
                dict(id='e1',source='start',target='mid',kind='data'),dict(id='e2',source='mid',target='n',kind='data')])}
            group['record_ids']=['r','other'];group['anchor_nodes'].extend([start,mid])
            out['files']['c.sol']['index']['ast_nodes'].extend([dict(id=n['ast_id'],kind=n['kind'],start=n['start'],end=n['end']) for n in [start,mid]])
            out['semantic_alignment']['report_locations'].update(r=dict(start,status='mapped'),other=dict(mid,status='mapped'))
            group['initial_sites']=[dict(report_id='r',node_id='start'),dict(report_id='other',node_id='mid')]
            group['matches']=[dict(basis='dependency_path',record_ids=['r','other'],source_id='start',target_id='mid',sink_id='n',
                node_ids=['start','mid'],edge_ids=['e1'],hops=1,
                sink_path=dict(node_ids=['mid','n'],edge_ids=['e2'],hops=1))]
            return out
        self.assertEqual(self.validate([record],aligner=chained)['counts']['structural_issues'],0)
        def broken(record,**kw):
            out=chained(record,**kw);out['semantic_alignment']['groups'][0]['matches'][0]['sink_path']['edge_ids']=['missing'];return out
        self.assertTrue(self.validate([record],aligner=broken)['cases'][0]['structure']['issues'])

    def test_exact_ast_fallback_is_localized_with_unavailable_graph_binding(self):
        def fallback(record,**kw):
            out=aligned(record,**kw);node=out['semantic_alignment']['groups'][0]['anchor_nodes'][0]
            node.update(id='site-qualified',basis='compiler_ast_location',sink_kind=None)
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={},edges=[],sinks=[])}
            return out
        result=self.validate([material()],aligner=fallback)
        structure=result['cases'][0]['structure']
        self.assertEqual(structure['issues'],[])
        self.assertEqual(structure['valid_anchor_count'],1)
        self.assertEqual(structure['verified_sink_anchor_count'],0)
        self.assertEqual(structure['graph_binding_unavailable'],['site-qualified'])
        def forged(record,**kw):
            out=fallback(record,**kw);out['semantic_alignment']['groups'][0]['anchor_nodes'][0]['basis']='compiler_ast_dependency';return out
        self.assertTrue(self.validate([material()],aligner=forged)['cases'][0]['structure']['issues'])

    def test_resolved_function_ast_cannot_hide_behind_operation_kind(self):
        def coarse(record,**kw):
            out=aligned(record,**kw);node=out['semantic_alignment']['groups'][0]['anchor_nodes'][0]
            node.update(id='site-coarse',basis='compiler_ast_location',ast_id=1,kind='operation',sink_kind=None,
                        start=SOURCE.index('function'),end=SOURCE.rindex('}')-1)
            out['files']['c.sol']['index']['ast_nodes']=[dict(id=1,kind='FunctionDefinition',start=node['start'],end=node['end'])]
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={},edges=[],sinks=[])}
            return out
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,'// @vulnerable_at_lines: 5\n'+SOURCE)
            result=self.validate([material()],raw_manifest=manifest,aligner=coarse)
        self.assertEqual(result['counts']['covered_sites'],0)
        self.assertIn('coarse_anchor_not_exact_site',[i['reason'] for i in result['cases'][0]['structure']['issues']])

    def test_returned_file_and_index_must_match_actual_input_source_and_hash(self):
        for mutation in ('file_source','file_snapshot','index_source','index_snapshot'):
            def changed(record,**kw):
                out=aligned(record,**kw);file=out['files']['c.sol'];idx=file['index']
                if mutation=='file_source':file['source']=SOURCE.replace('gap = 1','gap = 9')
                elif mutation=='file_snapshot':file['snapshot_id']='forged'
                elif mutation=='index_source':idx['source']=SOURCE.replace('gap = 1','gap = 9')
                else:idx['snapshot_id']='forged'
                return out
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as tmp:
                manifest=self.manifest(tmp,'// @vulnerable_at_lines: 4\n'+SOURCE)
                result=self.validate([material()],raw_manifest=manifest,aligner=changed)
                self.assertEqual(result['counts']['covered_sites'],0)
                self.assertIn('input_source_binding_mismatch',[i['reason'] for i in result['cases'][0]['structure']['issues']])

    def test_multi_report_consensus_requires_complete_sink_witness_before_site_credit(self):
        record=material();record['evidence'].append(dict(id='other',source='mythril',category='SWC-107',lines=[4]))
        def false_merge(row,**kw):
            out=aligned(row,**kw);group=out['semantic_alignment']['groups'][0];node=group['anchor_nodes'][0]
            node.update(kind='VariableDeclarationStatement',sink_kind=None,start=SOURCE.index('uint gap'),end=SOURCE.index(';',SOURCE.index('uint gap')))
            out['files']['c.sol']['index']['ast_nodes'][0].update(kind=node['kind'],start=node['start'],end=node['end'])
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={'n':node},edges=[],sinks=[])}
            group.update(alignment_status='CONSENSUS',independent_tools=['mythril','slither'],record_ids=['r','other'],sink_ids=[])
            return out
        for k in (0,3):
            with self.subTest(k=k),tempfile.TemporaryDirectory() as tmp:
                manifest=self.manifest(tmp,'// @vulnerable_at_lines: 5\n'+SOURCE)
                result=self.validate([record],aligner=false_merge,raw_manifest=manifest,alignment_k_hop=k)
                self.assertEqual(result['counts']['covered_sites'],0)
                self.assertIn('unwitnessed_semantic_group',[i['reason'] for i in result['cases'][0]['structure']['issues']])

    def test_convergence_is_forbidden_at_zero_k_even_if_claimed_zero_hop_paths(self):
        record=material();record['evidence'].append(dict(id='other',source='mythril',category='SWC-107',lines=[3]))
        def convergence(row,**kw):
            out=aligned(row,**kw);group=out['semantic_alignment']['groups'][0];node=group['anchor_nodes'][0]
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={'n':node},edges=[],sinks=['n'])}
            path=dict(node_ids=['n'],edge_ids=[],hops=0)
            group.update(alignment_status='CONSENSUS',record_ids=['r','other'],independent_tools=['mythril','slither'],sink_ids=['n'],
              matches=[dict(basis='unique_sink_convergence',record_ids=['r','other'],source_id=None,sink_id='n',paths=[path,path],
                            node_ids=['n'],edge_ids=[],hops=0)])
            return out
        result=self.validate([record],aligner=convergence,alignment_k_hop=0)
        self.assertIn('invalid_dependency_witness',[i['reason'] for i in result['cases'][0]['structure']['issues']])

    def test_pair_witness_must_bind_both_initial_report_sites(self):
        record=material();record['evidence'].append(dict(id='other',source='mythril',category='SWC-107',lines=[4]))
        def two_sites(row,**kw):
            out=aligned(row,**kw);g=out['semantic_alignment']['groups'][0];sink=g['anchor_nodes'][0]
            start=dict(sink,id='start',ast_id=3,kind='VariableDeclarationStatement',sink_kind=None,
                       start=SOURCE.index('uint gap'),end=SOURCE.index(';',SOURCE.index('uint gap')))
            g.update(alignment_status='CONSENSUS',record_ids=['r','other'],independent_tools=['slither','mythril'],
                     anchor_nodes=[sink,start],sink_ids=['n'],initial_sites=[dict(report_id='r',node_id='n'),dict(report_id='other',node_id='start')])
            out['files']['c.sol']['index']['ast_nodes'].append(dict(id=3,kind=start['kind'],start=start['start'],end=start['end']))
            out['semantic_alignment']['report_locations']['other']=dict(start,status='mapped')
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={'n':sink,'start':start},edges=[],sinks=['n'],node_by_ast={2:'n',3:'start'})}
            return out
        for basis in ('same_sink','dependency_path'):
            def forged(row,**kw):
                out=two_sites(row,**kw);out['semantic_alignment']['groups'][0]['matches']=[dict(basis=basis,
                    record_ids=['r','other'],source_id='n',target_id='n',sink_id='n',node_ids=['n'],edge_ids=[],hops=0)]
                return out
            with self.subTest(basis=basis),tempfile.TemporaryDirectory() as tmp:
                manifest=self.manifest(tmp,'// @vulnerable_at_lines: 5\n'+SOURCE)
                result=self.validate([record],raw_manifest=manifest,aligner=forged)
                self.assertEqual(result['counts']['covered_sites'],0)
                self.assertTrue(result['cases'][0]['structure']['issues'])
        def actual_path(row,**kw):
            out=two_sites(row,**kw);out['semantic_alignment']['graphs']['c.sol']['edges']=[dict(id='edge',source='start',target='n',kind='data')]
            out['semantic_alignment']['groups'][0]['matches']=[dict(basis='dependency_path',record_ids=['r','other'],
                source_id='start',target_id='n',sink_id='n',node_ids=['start','n'],edge_ids=['edge'],hops=1)]
            return out
        with tempfile.TemporaryDirectory() as tmp:
            manifest=self.manifest(tmp,'// @vulnerable_at_lines: 5\n'+SOURCE)
            result=self.validate([record],raw_manifest=manifest,aligner=actual_path)
        self.assertEqual(result['counts']['structural_issues'],0)
        self.assertEqual(result['counts']['covered_sites'],1)

        def same_actual_sink(row,**kw):
            out=two_sites(row,**kw);g=out['semantic_alignment']['groups'][0];sink=g['anchor_nodes'][0]
            g['anchor_nodes']=[sink];g['initial_sites']=[dict(report_id='r',node_id='n'),dict(report_id='other',node_id='n')]
            out['semantic_alignment']['report_locations']['other']=dict(sink,status='mapped')
            g['matches']=[dict(basis='same_sink',record_ids=['r','other'],source_id='n',sink_id='n',node_ids=['n'],edge_ids=[],hops=0)]
            return out
        record['evidence'][1]['lines']=[3]
        result=self.validate([record],aligner=same_actual_sink,alignment_k_hop=0)
        self.assertEqual(result['counts']['structural_issues'],0)

    def test_shared_intermediate_converges_only_with_each_reports_bound_positive_path(self):
        source='contract C {\n function f(address a,uint n) public {\n  uint x = n;\n  a.call(x);\n }\n}\n'
        record=material();record.update(source=source,snapshot_id=hashlib.sha256(source.encode()).hexdigest());record['evidence'][0]['lines']=[3]
        record['evidence'].append(dict(id='other',source='mythril',category='SWC-107',lines=[3]))
        def shared(row,**kw):
            out=aligned(row,**kw);g=out['semantic_alignment']['groups'][0];sink=g['anchor_nodes'][0]
            sink.update(start=source.index('a.call'),end=source.index(';',source.index('a.call')))
            file=out['files']['c.sol'];file['source']=source;file['index'].update(source=source,snapshot_id=row['snapshot_id'])
            file['index']['ast_nodes'][0].update(start=sink['start'],end=sink['end'])
            file['index']['declarations'][0].update(start=source.index('function'),end=source.rindex('}')-1)
            initial=dict(sink,id='initial',ast_id=3,kind='VariableDeclarationStatement',sink_kind=None,
                         start=source.index('uint x'),end=source.index(';',source.index('uint x')))
            g.update(alignment_status='CONSENSUS',record_ids=['r','other'],anchor_nodes=[sink,initial],sink_ids=['n'],
                     independent_tools=['mythril','slither'],initial_sites=[dict(report_id=r,node_id='initial') for r in ['r','other']])
            out['files']['c.sol']['index']['ast_nodes'].append(dict(id=3,kind=initial['kind'],start=initial['start'],end=initial['end']))
            out['semantic_alignment']['report_locations']={r:dict(initial,status='mapped') for r in ['r','other']}
            out['semantic_alignment']['graphs']={'c.sol':dict(nodes={'n':sink,'initial':initial},edges=[dict(id='edge',source='initial',target='n',kind='data')],sinks=['n'])}
            g['matches']=[dict(basis='unique_sink_convergence',record_ids=['r','other'],source_id=None,sink_id='n',
                node_ids=['initial','n'],edge_ids=['edge'],hops=1,paths=[dict(report_id=r,node_ids=['initial','n'],edge_ids=['edge'],hops=1) for r in ['r','other']])]
            return out
        positive=self.validate([record],aligner=shared)
        self.assertEqual(positive['counts']['structural_issues'],0)
        for mutation in ('wrong_report_path','missing_edge','zero_k'):
            def forged(row,**kw):
                out=shared(row,**kw)
                if mutation=='wrong_report_path':out['semantic_alignment']['groups'][0]['matches'][0]['paths'][1]['report_id']='r'
                elif mutation=='missing_edge':out['semantic_alignment']['graphs']['c.sol']['edges']=[]
                return out
            with self.subTest(mutation=mutation):
                result=self.validate([record],aligner=forged,alignment_k_hop=0 if mutation=='zero_k' else 3)
                self.assertTrue(result['cases'][0]['structure']['issues'])
