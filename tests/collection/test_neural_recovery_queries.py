"""Recovery pages use frozen model/source evidence, never annotations."""
import copy
import importlib
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.neural_candidates import augment_candidate_pool
from contract_evidence.collection.neural_query_pages import build_neural_paged_queries
from contract_evidence.collection.neural_target_groups import build_neural_target_sidecar
from contract_evidence.common.schema import seal_artifact
from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
from tests.collection.test_semantic_alignment import compiled, report
from tests.collection.test_neural_candidates import wire

SOURCE='''pragma solidity ^0.4.26;
/* café 雪 */ contract C { uint state;
 function f(address a,uint n) public {
  uint x=n+(n*2);
  uint y=x;
  a.transfer(y);
  state=n;
 }
}
'''


def parent_fixture(source=SOURCE, *, known=True, select='uint x=n+(n*2)'):
    reports=[report(source,'u',category='unknown')]
    if known:reports.append(report(source,'k',tool='mythril',category='SWC-107',quote='a.transfer(y)'))
    record=compiled(source,reports);native=align_candidates(record)
    built=build_neural_paged_queries(record,native,paging_options={})
    queries=built['queries'];signals=[]
    if select:
        query,node=next((q,n) for q in queries for n in q['allowed_nodes'] if n['code']==select)
        signals=[wire(query,node['ast_node_id'])]
    sidecar=build_neural_target_sidecar(record,native,queries)
    pool=augment_candidate_pool(record,native,signals,paging_options={})
    baseline=augment_candidate_pool(record,native,[],paging_options={})
    atomic=build_pool_geometry(record,native,pool,baseline)['atomic']
    context=dict(parent_queries=queries,parent_target_groups=sidecar,parent_signals=signals,
                 parent_pool=pool,parent_atomic=atomic,paging_options={})
    return record,native,context


class NeuralRecoveryQueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.fixture=parent_fixture()

    def api(self):
        spec=importlib.util.find_spec('contract_evidence.collection.neural_recovery_queries')
        self.assertIsNotNone(spec,'source/model-only recovery builder is required')
        return importlib.import_module(spec.name)

    def test_recovery_excludes_entire_native_and_neural_union_and_only_reuses_offered_nodes(self):
        api=self.api();record,native,context=copy.deepcopy(self.fixture)
        before=copy.deepcopy((record,native,context))
        built=api.build_neural_recovery_queries(record,native,**context)
        parents=context['parent_queries'];self.assertEqual(built['queries'][:len(parents)],parents)
        new=built['queries'][len(parents):]
        self.assertEqual(len(new),1)
        self.assertEqual([n['code'] for n in new[0]['allowed_nodes']],['uint y=x','state=n'])
        offered={n['ast_node_id'] for q in parents for n in q['allowed_nodes']}
        self.assertTrue(all(n['ast_node_id'] in offered for q in new for n in q['allowed_nodes']))
        self.assertTrue(all(q['page_lane']=='source_coverage_recovery' for q in new))
        self.assertTrue(all(q['scope_uncertainty']=='source_owned_model_coverage_gap' for q in new))
        self.assertTrue(all('silence' not in q['scope_uncertainty'] for q in new))
        sidecar=build_neural_target_sidecar(record,native,built['queries'])
        self.assertFalse(sidecar['audit']['errors'])
        self.assertEqual(before,(record,native,context))
        audit=built['audit']['recovery_audit']
        self.assertEqual(audit['eligible_group_count'],4)
        self.assertEqual(audit['covered_group_count'],2)
        self.assertEqual(audit['residual_group_count'],2)

    def test_header_nested_utf8_groups_are_covered_once_without_whole_function_credit(self):
        api=self.api()
        source='pragma solidity ^0.4.26; /* café 雪 */ contract C { function f(address a,uint n) public returns(uint){if(n+(n*2)>0){a.transfer(n);}return n+9;} }'
        record,native,context=parent_fixture(source,known=False,select='n*2')
        built=api.build_neural_recovery_queries(record,native,**context)
        new=built['queries'][len(context['parent_queries']):]
        self.assertTrue(new)
        codes=[n['code'] for q in new for n in q['allowed_nodes']]
        self.assertEqual(codes,['return n+9'])
        # The existing native structural group already covers the guarded call.
        self.assertEqual(built['audit']['recovery_audit']['covered_group_count'],2)
        for q in new:
            self.assertEqual(q['code'],record['source'][q['code_start']:q['code_end']])
            self.assertLessEqual(len(q['allowed_nodes']),4)

    def test_parent_queries_sidecar_and_full_raw_signals_are_verified_independently(self):
        api=self.api();record,native,context=self.fixture
        mutations=[]
        q=copy.deepcopy(context);q['parent_queries'][0]['query_sha256']='stale';mutations.append(q)
        q=copy.deepcopy(context);side=q['parent_target_groups'];first=next(iter(side['queries']))
        obj=side['queries'][first];node=next(n for n in obj['nodes'].values() if n['eligible']);node['group_id']='fake'
        side['queries'][first]=seal_artifact(obj);q['parent_target_groups']=seal_artifact(side);mutations.append(q)
        q=copy.deepcopy(context);q['parent_signals'][0]['query_sha256']='stale';mutations.append(q)
        q=copy.deepcopy(context);q['parent_signals']=[];mutations.append(q)
        for q in mutations:
            with self.assertRaises(ValueError):api.build_neural_recovery_queries(record,native,**q)

    def test_wrong_parent_pool_and_any_atomic_geometry_mutation_fail_closed(self):
        api=self.api();record,native,context=self.fixture
        for kind in ['vote','anchor','atomic_span','atomic_count']:
            changed=copy.deepcopy(context)
            if kind=='vote':changed['parent_pool']['entries'][0]['static_swc_votes']={'SWC-107':['invented']}
            elif kind=='anchor':
                next(e for e in changed['parent_pool']['entries'] if e['neural_anchors'])['neural_anchors'][0]['start']+=1
            elif kind=='atomic_span':changed['parent_atomic']['spans'][0]['end']+=1
            else:changed['parent_atomic']['operation_origin_count']+=1
            with self.assertRaises(ValueError):api.build_neural_recovery_queries(record,native,**changed)

    def test_recovery_caps_account_for_every_residual_group(self):
        api=self.api();record,native,context=copy.deepcopy(self.fixture)
        built=api.build_neural_recovery_queries(record,native,**context,
            recovery_options={'max_targets_per_page':1,'max_pages_per_function':1})
        audit=built['audit']['recovery_audit']
        self.assertEqual(audit['new_query_count'],1)
        self.assertEqual(len(audit['omitted_groups']),1)
        self.assertEqual(audit['omitted_groups'][0]['reason'],'function_page_limit')
        self.assertEqual(set(audit['residual_group_ids']),set(audit['emitted_group_ids'])|
                         {n['group_id'] for n in audit['omitted_groups']})
        for options in [{'max_targets_per_page':5},{'max_pages_per_record':True},{'builder':lambda:None}]:
            with self.assertRaises(ValueError):api.build_neural_recovery_queries(record,native,**context,recovery_options=options)

    def test_default_four_target_pages_and_record_cap_have_complete_accounting(self):
        api=self.api()
        source='contract C { function f(uint n) public {uint a=n;uint b=a;uint c=b;uint d=c;uint e=d;} }'
        record,native,context=parent_fixture(source,known=False,select=None)
        result=api.build_neural_recovery_queries(record,native,**context)
        new=result['queries'][len(context['parent_queries']):]
        self.assertEqual([len(q['allowed_nodes']) for q in new],[4,1])
        capped=api.build_neural_recovery_queries(record,native,**context,recovery_options={'max_pages_per_record':1})
        audit=capped['audit']['recovery_audit']
        self.assertEqual(audit['residual_group_count'],5)
        self.assertEqual(len(audit['emitted_group_ids']),4)
        self.assertEqual([n['reason'] for n in audit['omitted_groups']],['record_page_limit'])

    def test_identical_source_text_in_a_different_function_is_not_parent_coverage(self):
        api=self.api()
        source='contract C { function f(uint n) public {uint a=n+1;} function g(uint n) public {uint a=n+1;} }'
        record,native,context=parent_fixture(source,known=False,select='uint a=n+1')
        result=api.build_neural_recovery_queries(record,native,**context)
        new=result['queries'][len(context['parent_queries']):]
        self.assertEqual(len(new),1)
        self.assertEqual([n['code'] for n in new[0]['allowed_nodes']],['uint a=n+1'])
        parent_function=context['parent_atomic']['spans'][0]['function_ast_id']
        self.assertNotEqual(new[0]['scope_ast_id'],parent_function)

    def test_full_raw_parent_duplicates_are_required_even_when_atomic_geometry_matches(self):
        api=self.api();record,native,context=copy.deepcopy(self.fixture)
        first=context['parent_signals'][0]
        ast=context['parent_pool']['signals'][0]['proposal']['ast_node_id']
        other=next(q for q in context['parent_queries'] if q['id']!=first['query_id'] and str(ast) in q['bindings'])
        context['parent_signals'].append(wire(other,ast,run='second'))
        context['parent_pool']=augment_candidate_pool(record,native,context['parent_signals'],paging_options={})
        baseline=augment_candidate_pool(record,native,[],paging_options={})
        context['parent_atomic']=build_pool_geometry(record,native,context['parent_pool'],baseline)['atomic']
        self.assertEqual(len(context['parent_pool']['signals']),1)
        api.build_neural_recovery_queries(record,native,**context)
        context['parent_signals'].pop()
        with self.assertRaises(ValueError):api.build_neural_recovery_queries(record,native,**context)

    def test_optional_pool_hook_rebuilds_recovery_before_unchanged_attachment(self):
        api=self.api();record,native,context=copy.deepcopy(self.fixture)
        built=api.build_neural_recovery_queries(record,native,**context)
        query=built['queries'][len(context['parent_queries'])]
        signal=wire(query,query['allowed_nodes'][0]['ast_node_id'])
        baseline=augment_candidate_pool(record,native,[],paging_options={})
        parent=augment_candidate_pool(record,native,context['parent_signals'],paging_options={})
        self.assertEqual(parent,context['parent_pool'])
        disabled=augment_candidate_pool(record,native,[signal],paging_options={})
        self.assertEqual(disabled['signals'],[])
        enabled=augment_candidate_pool(record,native,context['parent_signals']+[signal],paging_options={},recovery_context=context)
        self.assertEqual(enabled['audit']['native_static_vote_snapshot'],parent['audit']['native_static_vote_snapshot'])
        self.assertTrue(all(s['static_vote'] is False for s in enabled['signals']))
        geometry=build_pool_geometry(record,native,enabled,baseline)
        self.assertFalse(geometry['validation']['issues'])
        self.assertEqual(augment_candidate_pool(record,native,context['parent_signals'],paging_options={},recovery_context=None),parent)
        changed=copy.deepcopy(context);changed['callback']=lambda:built
        with self.assertRaises(ValueError):augment_candidate_pool(record,native,[signal],paging_options={},recovery_context=changed)

if __name__=='__main__':unittest.main()
