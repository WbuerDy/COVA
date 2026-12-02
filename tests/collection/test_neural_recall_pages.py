"""Source/compiler-backed recall pages: the compiler is the fixture authority."""
import copy
import importlib
import json
import unittest
from unittest.mock import patch
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.neural_candidates import build_neural_queries, augment_candidate_pool
from contract_evidence.common.schema import digest
from contract_evidence.learning.neural_anchor_schema import freeze_query, anchor_messages
from tests.collection.test_semantic_alignment import compiled, report
from tests.collection.test_neural_candidates import wire


SOURCE = '''pragma solidity ^0.4.26;
contract C { uint state;
 function f(address a,uint n) public {
  uint x = n + (n * 2);
  uint y = x;
  a.transfer(y);
  state = n;
 }
 function harmless() public pure returns(uint) { return 1; }
}
'''


class SourceRecallPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = compiled(SOURCE, [report(SOURCE,'unknown',category='unknown',quote='uint x = n + (n * 2)')])
        cls.aligned = align_candidates(cls.record)
        cls.legacy = build_neural_queries(cls.record, cls.aligned)

    def modules(self):
        groups = importlib.util.find_spec('contract_evidence.collection.neural_target_groups')
        pages = importlib.util.find_spec('contract_evidence.collection.neural_query_pages')
        self.assertIsNotNone(groups, 'source-owned target grouping is required')
        self.assertIsNotNone(pages, 'additive source page builder is required')
        return importlib.import_module(groups.name), importlib.import_module(pages.name)

    def test_nested_operations_share_one_actual_atomic_group_and_context_stays_explicit(self):
        groups, _ = self.modules()
        q = self.legacy['queries'][0]
        result = groups.target_groups_for_query(q,source=SOURCE,index=self.aligned['files']['contract.sol']['index'])
        nested = [n for n in q['allowed_nodes'] if n['kind']=='BinaryOperation']
        self.assertEqual(len(nested),2)
        entries = [result['nodes'][str(n['ast_node_id'])] for n in nested]
        self.assertEqual(len({n['group_id'] for n in entries}),1)
        self.assertTrue(all(n['eligible'] for n in entries))
        boundary = entries[0]['boundary']
        self.assertEqual(SOURCE[boundary['start']:boundary['end']], 'uint x = n + (n * 2);')
        self.assertNotIn('origin_ast_id',boundary)
        self.assertEqual(result['coordinate_mode'],'equivalent')
        self.assertEqual(set(result['nodes']),set(q['bindings']))
        for n in q['allowed_nodes']:
            if n['context_only']:
                self.assertFalse(result['nodes'][str(n['ast_node_id'])]['eligible'])
        self.assertEqual(result['integrity_sha256'],digest({k:v for k,v in result.items() if k!='integrity_sha256'}))

    def test_utf8_byte_char_modes_verify_actual_compiler_coordinates_and_reject_mixture(self):
        groups, _ = self.modules()
        source = SOURCE.replace('contract C', '// café 雪\ncontract C')
        record=compiled(source,[report(source,'u',category='unknown',quote='uint x = n + (n * 2)')])
        aligned=align_candidates(record);q=build_neural_queries(record,aligned)['queries'][0]
        index=aligned['files']['contract.sol']['index']
        chars=groups.target_groups_for_query(q,source=source,index=index)
        self.assertEqual(chars['coordinate_mode'],'char')
        byteq=copy.deepcopy(q)
        actual={n['id']:n for n in index['ast_nodes']}
        for ident,binding in byteq['bindings'].items():
            offset,length,_=map(int,actual[int(ident)]['src'].split(':'))
            binding.update(start=offset,end=offset+length)
        byteq=freeze_query(byteq)
        bytes_=groups.target_groups_for_query(byteq,source=source,index=index)
        self.assertEqual(bytes_['coordinate_mode'],'byte')
        self.assertEqual(chars['nodes'],bytes_['nodes'])
        one=next(iter(byteq['bindings']))
        mixed=copy.deepcopy(byteq);mixed['bindings'][one]=q['bindings'][one];mixed=freeze_query(mixed)
        with self.assertRaises(ValueError):groups.target_groups_for_query(mixed,source=source,index=index)
        forged=copy.deepcopy(q);forged['bindings'][one]['start']+=1;forged=freeze_query(forged)
        with self.assertRaises(ValueError):groups.target_groups_for_query(forged,source=source,index=index)
        stale=copy.deepcopy(index);stale['ast_nodes'][0]['end']-=1
        with self.assertRaises(ValueError):groups.target_groups_for_query(q,source=source,index=stale)

    def test_paging_retains_old_queries_and_prompts_with_bounded_distinct_targets(self):
        groups,pages=self.modules()
        built=pages.build_neural_paged_queries(self.record,self.aligned,max_nodes=1,paging_options={})
        legacy=build_neural_queries(self.record,self.aligned,max_nodes=1)
        by_id={q['id']:q for q in built['queries']}
        self.assertEqual([by_id[q['id']] for q in legacy['queries']],legacy['queries'])
        self.assertEqual([anchor_messages(by_id[q['id']]) for q in legacy['queries']], [anchor_messages(q) for q in legacy['queries']])
        new=[q for q in built['queries'] if q['id'] not in {q['id'] for q in legacy['queries']}]
        self.assertTrue(new)
        exposed=set()
        for q in new:
            self.assertLessEqual(len(q['allowed_nodes']),1)
            self.assertLessEqual(len(q['code']),6500)
            side=groups.target_groups_for_query(q,source=SOURCE,index=self.aligned['files']['contract.sol']['index'])
            ids=[n['group_id'] for n in side['nodes'].values()]
            self.assertEqual(len(ids),len(set(ids)))
            self.assertTrue(all(n['eligible'] for n in side['nodes'].values()))
            exposed.update(ids)
        self.assertGreaterEqual(len(exposed),4)
        self.assertIn('page_audit',built['audit'])
        self.assertEqual(pages.build_neural_paged_queries(self.record,self.aligned),self.legacy)
        sidecar=groups.build_neural_target_sidecar(self.record,self.aligned,built['queries'])
        self.assertEqual(sidecar['schema'],'neural-target-sidecar-v1')
        self.assertEqual(set(sidecar['queries']),set(by_id))

    def test_page_caps_audit_every_omitted_target_and_union_actual_parents(self):
        _,pages=self.modules()
        record=compiled(SOURCE,[report(SOURCE,'a',category='unknown',description='one'),report(SOURCE,'b',category='unknown',description='two')])
        aligned=align_candidates(record)
        built=pages.build_neural_paged_queries(record,aligned,max_nodes=1,paging_options={'max_targets_per_page':1,'max_pages_per_function':1})
        extra=[q for q in built['queries'] if q.get('page_lane')=='report_scope_page']
        self.assertEqual(len(extra),1)
        self.assertEqual(extra[0]['parent_report_ids'],['a','b'])
        self.assertEqual(extra[0]['scope_uncertainty'],'coarse_report_risk_function_fanout')
        omissions=built['audit']['page_audit']['omitted_groups']
        self.assertTrue(any(o['reason']=='function_page_limit' for o in omissions))
        considered=set(built['audit']['page_audit']['considered_group_ids'])
        emitted=set(built['audit']['page_audit']['emitted_group_ids'])
        self.assertTrue(considered<=emitted|{o['group_id'] for o in omissions})
        self.assertFalse(any(SOURCE[q['code_start']:q['code_end']].strip()=='return 1' for q in extra))
        self.assertEqual(aligned,align_candidates(record))

    def test_gap_lane_handles_prequery_unlocated_report_without_claiming_silence_or_owner(self):
        _,pages=self.modules()
        record=compiled(SOURCE,[report(SOURCE,'u',category='unknown',lines=[9999])])
        aligned=align_candidates(record)
        old=build_neural_queries(record,aligned)
        self.assertFalse(old['queries'])
        built=pages.build_neural_paged_queries(record,aligned,paging_options={})
        gaps=[q for q in built['queries'] if q.get('page_lane')=='source_evidence_gap']
        self.assertTrue(gaps)
        self.assertTrue(all(q['task']=='propose_source_evidence_gap' and len(q['allowed_nodes'])<=4 for q in gaps))
        self.assertTrue(all(q['parent_report_ids']==['u'] for q in gaps))
        self.assertTrue(all(q['scope_uncertainty']=='source_evidence_gap_under_native_alarm' for q in gaps))
        self.assertFalse([q for q in built['queries'] if q['task']=='propose_blind_spot'])
        self.assertTrue(all(p['native_scope']['function_ast_id'] is None for q in gaps for p in q['page_provenance']))
        self.assertEqual(aligned,align_candidates(record))
        bad=copy.deepcopy(record);bad['evidence'][0]['snapshot_id']='bad'
        rejected=pages.build_neural_paged_queries(bad,align_candidates(bad),paging_options={})
        self.assertFalse(rejected['queries'])

    def test_source_windows_page_late_groups_without_changing_any_ast_span(self):
        groups,pages=self.modules()
        source='contract C { function f(uint n) public {uint before_=n;/*'+('x'*6600)+'*/uint after_=n+1;} }'
        record=compiled(source,[report(source,'u',category='unknown',quote='uint before_=n')]);aligned=align_candidates(record)
        built=pages.build_neural_paged_queries(record,aligned,paging_options={})
        report_pages=[q for q in built['queries'] if q.get('page_lane')=='report_scope_page']
        self.assertEqual(len(report_pages),1)
        self.assertTrue(any('after_' in q['code'] for q in report_pages))
        self.assertTrue(all(q['code_end']-q['code_start']<=6500 for q in report_pages))
        persisted=json.loads(json.dumps(aligned))
        self.assertEqual(built,pages.build_neural_paged_queries(record,persisted,paging_options={}))
        for q in report_pages:
            side=groups.target_groups_for_query(q,source=source,index=aligned['files']['contract.sol']['index'])
            for ident,node in side['nodes'].items():
                self.assertEqual((node['source_ast_binding']['start'],node['source_ast_binding']['end']),
                                 (q['bindings'][ident]['start'],q['bindings'][ident]['end']))

    def test_gap_lane_stops_at_three_hops_and_does_not_bridge_unsupported_flow(self):
        _,pages=self.modules()
        source='contract C { function f(address a,uint n,bool flag) public {uint first=n;uint second=first;uint third=second;uint fourth=third;a.transfer(fourth);uint disconnected=n+9;while(flag){a.transfer(n);}}}'
        record=compiled(source,[report(source,'u',category='unknown')]);aligned=align_candidates(record)
        built=pages.build_neural_paged_queries(record,aligned,paging_options={})
        gaps=[q for q in built['queries'] if q.get('page_lane')=='source_evidence_gap']
        self.assertTrue(gaps)
        selected=[n['code'] for q in gaps for n in q['allowed_nodes']]
        self.assertNotIn('uint first=n',selected)
        self.assertIn('uint second=first',selected)
        self.assertNotIn('n+9',selected)
        self.assertNotIn('uint disconnected=n+9',selected)
        witnesses=[w for q in gaps for paths in q['source_gap_witnesses'].values() for w in paths]
        self.assertTrue(any(w['hops']==3 for w in witnesses))
        self.assertTrue(all(0<=w['hops']<=3 for w in witnesses))
        isolated=next(n['id'] for n in aligned['semantic_alignment']['graphs']['contract.sol']['nodes'].values()
                      if source[n['start']:n['end']]=='a.transfer(n)')
        self.assertTrue(any(w['sink_id']==isolated and w['hops']==0 for w in witnesses))
        self.assertFalse(any(w['sink_id']==isolated and w['hops']>0 for w in witnesses))

    def test_grouping_uses_normalized_compact_legacy_and_modern_compiler_nodes(self):
        groups,_=self.modules()
        from tests.source.test_semantic_dependencies import indexed
        for version,legacy in [('0.4.26',False),('0.4.26',True),('0.8.28',False)]:
            source='pragma solidity '+version+'; /* café */ contract C {function f(uint n) public pure returns(uint){return n+(n*2);}}'
            index=indexed(source,version,legacy)
            result=groups.source_target_groups(source=source,index=index)
            nested=[n for n in index['ast_nodes'] if n['kind']=='BinaryOperation']
            self.assertEqual(len(nested),2)
            self.assertEqual(len({result[str(n['id'])]['group_id'] for n in nested}),1)
            self.assertTrue(all(result[str(n['id'])]['eligible'] for n in nested))

    def test_coarse_fanout_and_record_caps_leave_complete_group_accounting(self):
        _,pages=self.modules()
        source='contract C {'+''.join('function f'+str(i)+'(address a) public {a.transfer(1);}' for i in range(4))+'}'
        record=compiled(source,[report(source,'u',category='unknown')]);aligned=align_candidates(record)
        built=pages.build_neural_paged_queries(record,aligned,paging_options={'max_risk_functions_per_scope':2,'max_pages_per_record':1})
        audit=built['audit']['page_audit']
        self.assertEqual(audit['new_query_count'],1)
        self.assertTrue({'scope_fanout_limit','record_page_limit'}<={o['reason'] for o in audit['omitted_groups']})
        self.assertEqual(set(audit['considered_group_ids'])-set(audit['emitted_group_ids'])-
                         {o['group_id'] for o in audit['omitted_groups']},set())
        for options in [{'max_pages_per_record':True},{'max_targets_per_page':9},{'whitelist':[]}]:
            with self.assertRaises(ValueError):pages.build_neural_paged_queries(record,aligned,paging_options=options)

    def test_gap_path_discovery_is_memoized_only_within_one_verified_build(self):
        _,pages=self.modules()
        record=compiled(SOURCE,[report(SOURCE,'a',category='unknown'),report(SOURCE,'b',category='unknown')])
        aligned=align_candidates(record)
        resolver=pages._risk_targets
        with patch.object(pages,'_risk_targets',wraps=resolver) as paths:
            first=pages.build_neural_paged_queries(record,aligned,paging_options={})
            self.assertEqual(paths.call_count,1)
            second=pages.build_neural_paged_queries(record,aligned,paging_options={})
            self.assertEqual(paths.call_count,2)
        self.assertEqual(first,second)
        changed=copy.deepcopy(aligned)
        changed['semantic_alignment']['graphs']['contract.sol']['edges'].append(
            dict(id='forged',source='invented',target='invented',kind='data'))
        with self.assertRaises(ValueError):pages.build_neural_paged_queries(record,changed,paging_options={})

    def test_report_pages_exclude_already_represented_groups_for_every_deduplicated_parent(self):
        groups,pages=self.modules()
        source='contract C { function f(address a) public {a.transfer(1);} }'
        record=compiled(source,[report(source,'a',category='unknown'),report(source,'b',category='unknown')])
        aligned=align_candidates(record)
        old=build_neural_queries(record,aligned)
        self.assertEqual(len(old['queries']),1)
        self.assertEqual(old['queries'][0]['parent_report_ids'],['a','b'])
        self.assertEqual(old['queries'][0]['excluded_node_count'],0)
        built=pages.build_neural_paged_queries(record,aligned,paging_options={})
        self.assertEqual([q for q in built['queries'] if q.get('page_lane')=='report_scope_page'],[])
        self.assertEqual(built['queries'][:len(old['queries'])],old['queries'])
        # Evidence-gap reproposals have a separate, intentionally narrow policy.
        gaps=[q for q in built['queries'] if q.get('page_lane')=='source_evidence_gap']
        self.assertTrue(gaps)
        self.assertTrue(all(q['parent_report_ids']==['a','b'] for q in gaps))

    def test_report_pages_expose_only_missing_atomic_groups_after_nested_deduplication(self):
        groups,pages=self.modules()
        record=compiled(SOURCE,[report(SOURCE,'a',category='unknown'),report(SOURCE,'b',category='unknown')])
        aligned=align_candidates(record)
        old=build_neural_queries(record,aligned,max_nodes=1)
        index=aligned['files']['contract.sol']['index']
        represented=set()
        for q in old['queries']:
            side=groups.target_groups_for_query(q,source=SOURCE,index=index)
            represented.update(n['group_id'] for n in side['nodes'].values() if n['eligible'])
        self.assertEqual(len(represented),1)
        built=pages.build_neural_paged_queries(record,aligned,max_nodes=1,paging_options={})
        added=[q for q in built['queries'] if q.get('page_lane')=='report_scope_page']
        self.assertEqual(len(added),3)
        self.assertTrue(all(q['parent_report_ids']==['a','b'] for q in added))
        for q in added:
            side=groups.target_groups_for_query(q,source=SOURCE,index=index)
            self.assertFalse(represented & {n['group_id'] for n in side['nodes'].values() if n['eligible']})

    def test_original_nested_whitelist_spends_one_group_and_pages_only_later_statement(self):
        groups,pages=self.modules()
        source='contract C { function f(uint n) public {uint x=n+(n*2);uint y=n+9;} }'
        record=compiled(source,[report(source,'u',category='unknown')]);aligned=align_candidates(record)
        old=build_neural_queries(record,aligned,max_nodes=2)
        self.assertEqual(len(old['queries'][0]['allowed_nodes']),2)
        represented=groups.target_groups_for_query(old['queries'][0],source=source,index=aligned['files']['contract.sol']['index'])
        self.assertEqual(len({n['group_id'] for n in represented['nodes'].values()}),1)
        built=pages.build_neural_paged_queries(record,aligned,max_nodes=2,paging_options={})
        added=[q for q in built['queries'] if q.get('page_lane')=='report_scope_page']
        self.assertEqual(len(added),1)
        self.assertEqual([n['code'] for n in added[0]['allowed_nodes']],['uint y=n+9'])
        self.assertTrue(any(o['reason']=='already_represented_by_original_query' for o in built['audit']['page_audit']['omitted_groups']))

    def test_quiet_tool_sink_budget_pages_keep_the_original_strict_silence_gate(self):
        _,pages=self.modules()
        source='contract C { function f(address a) public {'+('a.transfer(1);'*12)+'} }'
        runs=[dict(id=t,tool=t,status='ok',scope={'files':['contract.sol']}) for t in ['slither','mythril','smartcheck']]
        record=compiled(source,[],tool_runs=runs);aligned=align_candidates(record)
        built=pages.build_neural_paged_queries(record,aligned,max_nodes=1,paging_options={})
        extra=[q for q in built['queries'] if q.get('page_lane')=='strict_blind_page']
        self.assertEqual(sum(len(q['allowed_nodes']) for q in extra),11)
        original=[q for q in built['queries'] if not q.get('page_lane')]
        self.assertEqual(sum(len(q['allowed_nodes']) for q in original+extra),12)
        self.assertTrue(all(q['task']=='propose_blind_spot' and q['scope_uncertainty']=='strict_three_tool_silence' for q in extra))
        self.assertTrue(all(q['parent_report_ids']==[] for q in extra))
        for kind in ['timeout','unscoped','style_inside','unknown_alarm']:
            changed=copy.deepcopy(record)
            if kind=='timeout':changed['tool_runs'][0]['status']='timeout'
            elif kind=='unscoped':changed['tool_runs'][0]['scope']=None
            elif kind=='style_inside':changed['evidence']=[report(source,'style',category='unknown',detector='naming-convention',quote='a.transfer(1)')]
            else:changed['evidence']=[report(source,'u',category='unknown')]
            guarded=pages.build_neural_paged_queries(changed,align_candidates(changed),paging_options={})
            self.assertFalse([q for q in guarded['queries'] if q['task']=='propose_blind_spot'])

    def test_coarse_scope_explicitly_audits_harmless_group_exclusion(self):
        _,pages=self.modules()
        record=compiled(SOURCE,[report(SOURCE,'u',category='unknown')]);aligned=align_candidates(record)
        built=pages.build_neural_paged_queries(record,aligned,paging_options={})
        omitted=built['audit']['page_audit']['omitted_groups']
        self.assertTrue(any(o['reason']=='no_risk_function' for o in omitted))

    def test_forged_graph_inventory_cannot_authorize_source_pages_or_gap_neighbors(self):
        _,pages=self.modules()
        changed=copy.deepcopy(self.aligned)
        graph=changed['semantic_alignment']['graphs']['contract.sol']
        graph['edges'].append(dict(id='forged',source='invented',target='invented',kind='data'))
        with self.assertRaises(ValueError):
            pages.build_neural_paged_queries(self.record,changed,paging_options={})

    def test_legacy_scope_validation_is_memoized_only_within_one_build(self):
        # Repeating source ownership checks per risk function is quadratic in
        # native report count. Wrap the real validator to measure the boundary.
        from contract_evidence.collection import neural_candidates as legacy
        record=compiled(SOURCE,[report(SOURCE,str(i),category='unknown') for i in range(5)])
        aligned=align_candidates(record)
        resolver=legacy.resolve_report_scope
        with patch.object(legacy,'resolve_report_scope',wraps=resolver) as checked:
            first=legacy.build_neural_queries(record,aligned)
            self.assertEqual(checked.call_count,5)
            second=legacy.build_neural_queries(record,aligned)
            self.assertEqual(checked.call_count,10)
        self.assertEqual(first,second)
        changed=copy.deepcopy(record);changed['evidence'][0]['snapshot_id']='wrong'
        self.assertNotEqual(legacy.build_neural_queries(changed,align_candidates(changed)),first)

    def test_pool_rebuilds_page_inventory_and_keeps_native_votes_zero(self):
        _,pages=self.modules()
        built=pages.build_neural_paged_queries(self.record,self.aligned,max_nodes=1,paging_options={})
        q=next(q for q in built['queries'] if q.get('page_lane')=='report_scope_page')
        signal=wire(q,q['allowed_nodes'][0]['ast_node_id'])
        disabled=augment_candidate_pool(self.record,self.aligned,[signal])
        self.assertFalse(disabled['signals'])
        pool=augment_candidate_pool(self.record,self.aligned,[signal],query_options={'max_nodes':1},paging_options={})
        self.assertEqual(len(pool['signals']),1)
        self.assertFalse(pool['signals'][0]['static_vote'])
        baseline=augment_candidate_pool(self.record,self.aligned,[])
        self.assertEqual(baseline['audit']['native_static_vote_snapshot'],pool['audit']['native_static_vote_snapshot'])
        hook=align_candidates(self.record,neural_signals=[signal],neural_query_options={'max_nodes':1},neural_paging_options={})
        self.assertEqual(hook['candidate_pool'],pool)
        from contract_evidence.evaluations.neural_candidate_validation import validate_pool
        self.assertEqual(validate_pool(self.record,self.aligned,pool,baseline)['issues'],[])

if __name__=='__main__':unittest.main()
