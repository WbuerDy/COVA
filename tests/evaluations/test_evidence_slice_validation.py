"""Behavioral metrics and truth-boundary controls, independent of corpus data."""
import copy
import importlib
import json
from pathlib import Path
import tempfile
import unittest

from tests.source.test_evidence_slices import sample
from tests.evaluations.test_alignment_validation import aligned, material, SOURCE
from contract_evidence.evaluations.alignment_validation import validate_alignment_records
from contract_evidence.source.evidence_slices import extract_evidence_slice


class SliceEvaluationTests(unittest.TestCase):
    def manifest(self, directory, source, lines):
        path = Path(directory)/'raw.sol'
        path.write_text('// @vulnerable_at_lines: '+lines+'\n'+source)
        return dict(records=[dict(id='c', raw_matches=[dict(path=str(path))])])

    def test_registry_is_directional_identity_only_and_no_causal_alias(self):
        try:
            registry = importlib.import_module('contract_evidence.evaluations.category_compatibility')
        except ModuleNotFoundError:
            self.fail('evaluation-only directional registry missing')
        for candidate, benchmark, expected in [('SWC-112','SWC-105',True),('SWC-105','SWC-112',False),
                ('SWC-109','benchmark_other',True),('benchmark_other','SWC-109',False),
                ('SWC-107','SWC-124',False),('SWC-107','SWC-107',True),('SWC-112','SWC-107',False)]:
            self.assertEqual(registry.category_compatible(candidate,benchmark),expected)

    def test_legacy_overlap_preserved_but_ambiguous_and_snapped_not_precise(self):
        for flag in ('is_ambiguous_expansion','snapped_from_line'):
            def uncertain(record, **kw):
                out=aligned(record,**kw)
                out['semantic_alignment']['report_locations']['r'][flag] = True if flag.startswith('is_') else 2
                return out
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as tmp:
                result=validate_alignment_records([material()],aligner=uncertain,raw_manifest=self.manifest(tmp,SOURCE,'4'))
            self.assertEqual(result['counts']['covered_sites'],1)
            self.assertEqual(result['counts'].get('precise_anchor_covered_sites'),0)
            self.assertEqual(result['counts'].get('uncertain_association_groups'),1)

    def test_noise_keeps_denominator_and_legacy_but_receives_no_slice_credit(self):
        def noise(record,**kw):
            out=aligned(record,**kw)
            out['semantic_alignment']['groups'][0].update(opaque_tier='NOISE', route_status='ARCHIVE_ONLY', evidence_slice={'forged':True})
            return out
        with tempfile.TemporaryDirectory() as tmp:
            result=validate_alignment_records([material()],aligner=noise,raw_manifest=self.manifest(tmp,SOURCE,'4'))
        self.assertEqual(result['counts']['annotated_sites'],1)
        self.assertEqual(result['counts']['covered_sites'],1)
        self.assertEqual(result['counts'].get('routed_covered_sites'),0)
        self.assertEqual(result['counts'].get('slice_code_covered_sites'),0)
        self.assertEqual(result['counts'].get('archived_noise_groups'),1)

    def test_generation_and_hash_freeze_precede_manifest_loader(self):
        outputs=[]
        def generate(row,**kw):
            out=aligned(row,**kw);outputs.append(out);return out
        def loader():
            self.assertEqual(len(outputs),2)
            # Loader-side mutation must not rewrite the frozen inventory.
            outputs[0]['semantic_alignment']['groups'].clear()
            return {'records':[]}
        rows=[material(),material('second')]
        baseline=validate_alignment_records(rows,aligner=aligned)
        result=validate_alignment_records(rows,aligner=generate,raw_manifest_loader=loader)
        self.assertEqual(result['candidate_inventory_sha256'],baseline['candidate_inventory_sha256'])
        self.assertEqual(result['counts']['groups'],2)
        rows[0]['truth']='SWC-104'
        changed=validate_alignment_records(rows,aligner=aligned)
        self.assertEqual(result['slice_inventory_sha256'],changed['slice_inventory_sha256'])

    def test_full_gold_tokens_and_complete_closure_are_distinct(self):
        files,graphs,seeds,artifact=sample()
        source=files['c.sol']['source']
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,
                 truth='SWC-105',evidence=[dict(id='r',source='slither',category='SWC-112')])
        def generate(row,**kw):
            group=dict(id='g',record_ids=['r'],categories=['SWC-112'],anchor_nodes=seeds,matches=[],initial_sites=[dict(report_id='r',node_id=seeds[0]['id'])],
                evidence_slice=extract_evidence_slice(files,graphs,seeds), alignment_status='SINGLE_TOOL')
            return dict(files=files,candidates=[dict(id='q',category='SWC-112')],semantic_alignment=dict(groups=[group],graphs=graphs,report_locations={'r':dict(seeds[0],status='mapped')}))
        # Full line contains the excluded gap; legacy overlap is deliberately weaker.
        with tempfile.TemporaryDirectory() as tmp:
            result=validate_alignment_records([row],aligner=generate,raw_manifest=self.manifest(tmp,source,'2'))
        self.assertEqual(result['counts']['covered_sites'],1)
        self.assertEqual(result['counts'].get('slice_code_covered_sites'),0)
        self.assertEqual(result['counts'].get('compatible_category_covered_sites'),1)
        self.assertEqual(result['counts']['category_covered_sites'],0)
        self.assertEqual(result['counts'].get('complete_slice_groups'),1)

    def test_coordinated_producer_ast_graph_and_slice_tampering_refused(self):
        files,graphs,seeds,artifact=sample()
        source=files['c.sol']['source']
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,truth='SWC-105',evidence=[])
        def poison(row,**kw):
            altered_files=copy.deepcopy(files);altered_graphs=copy.deepcopy(graphs);altered_seeds=copy.deepcopy(seeds)
            seed=altered_seeds[0];seed.update(start=0,end=len(source))
            altered_graphs['c.sol']['nodes'][seed['id']].update(seed)
            for node in altered_files['c.sol']['index']['ast_nodes']:
                if node['id']==seed['ast_id']:node.update(start=0,end=len(source))
            value=extract_evidence_slice(altered_files,altered_graphs,altered_seeds)
            return dict(files=altered_files,candidates=[],semantic_alignment=dict(graphs=altered_graphs,groups=[dict(id='g',categories=['SWC-105'],anchor_nodes=altered_seeds,evidence_slice=value)]))
        with tempfile.TemporaryDirectory() as tmp:
            result=validate_alignment_records([row],aligner=poison,raw_manifest=self.manifest(tmp,source,'2'))
        self.assertEqual(result['counts'].get('slice_code_covered_sites'),0)
        self.assertEqual(result['counts'].get('invalid_slice_groups'),1)

    def test_cli_manifest_json_is_loaded_after_generation(self):
        import importlib.util
        import contextlib
        import io
        from unittest.mock import patch
        from tests.support.paths import PROJECT_ROOT
        spec=importlib.util.spec_from_file_location('slice_audit_cli',PROJECT_ROOT/'scripts/audits/validate_candidate_alignment.py')
        cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
        with tempfile.TemporaryDirectory() as tmp:
            records=Path(tmp)/'records.json'; records.write_text(json.dumps([material()]))
            manifest=Path(tmp)/'manifest.json'; manifest.write_text('invalid-before-generation')
            def generation(row,**kwargs):
                manifest.write_text('{"records":[]}')
                return aligned(row,**kwargs)
            with patch('contract_evidence.collection.candidates.align_candidates',generation), contextlib.redirect_stdout(io.StringIO()) as output:
                code=cli.main(['--records',str(records),'--raw-manifest',str(manifest)])
            self.assertEqual(code,0)
            report=json.loads(output.getvalue())
            self.assertEqual(report['counts']['groups'],1)
            self.assertEqual(report['inputs']['raw_manifest']['bytes'],14)

    def test_full_operation_line_has_slice_credit_but_helper_blocks_complete_recall(self):
        for helper in (False,True):
            files,graphs,seeds,artifact=sample(multiline=True,helper=helper)
            source=files['c.sol']['source']
            row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,truth='SWC-105',evidence=[])
            def generate(row,**kw):
                return dict(files=files,candidates=[],semantic_alignment=dict(graphs=graphs,groups=[dict(id='g',categories=['SWC-112'],anchor_nodes=seeds,evidence_slice=extract_evidence_slice(files,graphs,seeds))]))
            line=source.count('\n',0,source.index('stored ='))+2
            with self.subTest(helper=helper),tempfile.TemporaryDirectory() as tmp:
                report=validate_alignment_records([row],aligner=generate,raw_manifest=self.manifest(tmp,source,str(line)))
            self.assertEqual(report['counts']['slice_code_covered_sites'],1)
            self.assertEqual(report['counts']['slice_compatible_category_covered_sites'],1)
            self.assertEqual(report['counts']['evidence_slice_covered_sites'],int(not helper))
            self.assertEqual(report['counts']['slice_partial_sites'],int(helper))

    def test_ambiguity_limit_reaches_generation_and_rejects_invalid_values(self):
        seen=[]
        def generate(row,*,alignment_k_hop,max_ambiguity_sinks):
            seen.append(max_ambiguity_sinks)
            return aligned(row,alignment_k_hop=alignment_k_hop)
        report=validate_alignment_records([material()],aligner=generate,max_ambiguity_sinks=2)
        self.assertEqual(seen,[2])
        self.assertEqual(report['max_ambiguity_sinks'],2)
        for invalid in (True,0,-1,1.5):
            with self.assertRaises(ValueError):
                validate_alignment_records([],max_ambiguity_sinks=invalid)

    def test_independent_ast_binding_blocks_coordinated_core_span_tampering(self):
        files,graphs,seeds,artifact=sample(multiline=True)
        source=files['c.sol']['source']
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,truth='SWC-105',evidence=[])
        def poison(row,**kw):
            out_files=copy.deepcopy(files);out_graphs=copy.deepcopy(graphs);out_seeds=copy.deepcopy(seeds)
            node=out_seeds[0]
            node['start']=source.index('uint gap')
            out_graphs['c.sol']['nodes'][node['id']].update(node)
            for ast in out_files['c.sol']['index']['ast_nodes']:
                if ast['id']==node['ast_id']:ast['start']=node['start']
            return dict(files=out_files,candidates=[],semantic_alignment=dict(graphs=out_graphs,groups=[dict(id='g',anchor_nodes=out_seeds,categories=['SWC-105'])]))
        gapline=source.count('\n',0,source.index('uint gap'))+2
        with tempfile.TemporaryDirectory() as tmp:
            report=validate_alignment_records([row],aligner=poison,raw_manifest=self.manifest(tmp,source,str(gapline)))
        self.assertEqual(report['counts']['covered_sites'],0)
        self.assertTrue(report['cases'][0]['structure']['issues'])

    def test_routed_metrics_use_actual_routing_policy_and_exclude_markers(self):
        for status in ('ARCHIVE_ONLY','COVERAGE_MARKER_ONLY'):
            def archive(row,**kw):
                out=aligned(row,**kw)
                out['semantic_alignment']['groups'][0]['routing_policy']=dict(status=status,samples=0)
                return out
            with self.subTest(status=status),tempfile.TemporaryDirectory() as tmp:
                report=validate_alignment_records([material()],aligner=archive,raw_manifest=self.manifest(tmp,SOURCE,'4'))
            self.assertEqual(report['counts']['covered_sites'],1)
            self.assertEqual(report['counts']['routed_covered_sites'],0)
            self.assertEqual(report['counts']['routed_groups'],0)

    def test_invalid_semantic_group_cannot_pool_slices_for_coverage(self):
        files,graphs,seeds,artifact=sample(multiline=True)
        source=files['c.sol']['source']
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,truth='SWC-105',evidence=[dict(id='a'),dict(id='b')])
        def invalid(row,**kw):
            return dict(files=files,candidates=[],semantic_alignment=dict(graphs=graphs,groups=[dict(id='g',record_ids=['a','b'],categories=['SWC-112'],anchor_nodes=seeds,evidence_slice=extract_evidence_slice(files,graphs,seeds),matches=[])]))
        line=source.count('\n',0,source.index('stored ='))+2
        with tempfile.TemporaryDirectory() as tmp:
            report=validate_alignment_records([row],aligner=invalid,raw_manifest=self.manifest(tmp,source,str(line)))
        self.assertEqual(report['counts']['covered_sites'],0)
        self.assertEqual(report['counts']['slice_code_covered_sites'],0)

    def test_alternate_seed_cannot_replace_valid_group_anchor_for_slice_credit(self):
        files,graphs,seeds,artifact=sample(multiline=True)
        source=files['c.sol']['source']
        gap=next(n for n in graphs['c.sol']['nodes'].values() if n['kind']=='VariableDeclarationStatement')
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,truth='SWC-105',evidence=[])
        def substituted(row,**kw):
            group=dict(id='g',categories=['SWC-105'],anchor_nodes=seeds,slice_seed_nodes=[gap],
                       evidence_slice=extract_evidence_slice(files,graphs,[gap]))
            return dict(files=files,candidates=[],semantic_alignment=dict(graphs=graphs,groups=[group]))
        line=source.count('\n',0,source.index('uint gap'))+2
        with tempfile.TemporaryDirectory() as tmp:
            report=validate_alignment_records([row],aligner=substituted,raw_manifest=self.manifest(tmp,source,str(line)))
        self.assertEqual(report['counts']['covered_sites'],0)
        for field in ('slice_code_covered_sites','evidence_slice_covered_sites','slice_category_covered_sites',
                      'slice_compatible_category_covered_sites'):
            self.assertEqual(report['counts'][field],0,field)
        self.assertEqual(report['counts']['invalid_slice_groups'],1)

    def test_invalid_alternate_seeds_are_rejected_without_fallback_to_anchors(self):
        files,graphs,seeds,artifact=sample(multiline=True)
        source=files['c.sol']['source']
        gap=next(n for n in graphs['c.sol']['nodes'].values() if n['kind']=='VariableDeclarationStatement')
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,truth='SWC-105',evidence=[])
        for alternate in ([gap],seeds):
            def generated(row,**kw):
                group=dict(id='g',categories=['SWC-105'],anchor_nodes=seeds,slice_seed_nodes=alternate,
                           evidence_slice=extract_evidence_slice(files,graphs,seeds))
                return dict(files=files,candidates=[],semantic_alignment=dict(graphs=graphs,groups=[group]))
            line=source.count('\n',0,source.index('stored ='))+2
            with self.subTest(same=alternate==seeds),tempfile.TemporaryDirectory() as tmp:
                report=validate_alignment_records([row],aligner=generated,raw_manifest=self.manifest(tmp,source,str(line)))
            self.assertEqual(report['counts']['covered_sites'],1)
            self.assertEqual(report['counts']['slice_code_covered_sites'],int(alternate==seeds))
            self.assertEqual(report['counts']['invalid_slice_groups'],int(alternate!=seeds))

    def test_context_seed_requires_high_tier_and_independent_report_scope_sink(self):
        files,graphs,seeds,artifact=sample(multiline=True)
        source=files['c.sol']['source']
        line=source.count('\n',0,source.index('stored ='))+1
        gap=next(n for n in graphs['c.sol']['nodes'].values() if n['kind']=='VariableDeclarationStatement')
        native=dict(id='r',source='slither',category='SWC-105',file='c.sol',lines=[line])
        row=dict(id='c',source=source,filename='c.sol',snapshot_id=files['c.sol']['snapshot_id'],compiler_ast=artifact,
                 truth='SWC-105',evidence=[native])
        for tier,risk_seeds,scope_line,expected in [('HIGH',seeds,line,1),('BOUNDARY',seeds,line,0),
                ('HIGH',[gap],line,0),('HIGH',seeds,999,0)]:
            selected=copy.deepcopy(row);selected['evidence'][0]['lines']=[scope_line]
            def generated(row,**kw):
                group=dict(id='g',record_ids=['r'],categories=['SWC-105'],anchor_nodes=[],opaque_tier=tier,
                           slice_seed_nodes=risk_seeds,evidence_slice=extract_evidence_slice(files,graphs,risk_seeds))
                return dict(files=files,candidates=[],semantic_alignment=dict(graphs=graphs,groups=[group]))
            with self.subTest(tier=tier,sink=risk_seeds==seeds,scope_line=scope_line),tempfile.TemporaryDirectory() as tmp:
                report=validate_alignment_records([selected],aligner=generated,raw_manifest=self.manifest(tmp,source,str(line+1)))
            self.assertEqual(report['counts']['covered_sites'],0)
            self.assertEqual(report['counts']['slice_code_covered_sites'],expected)
            self.assertEqual(report['counts']['invalid_slice_groups'],1-expected)
