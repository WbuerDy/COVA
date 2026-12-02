import json
import unittest
from contract_evidence.evidence.model import cluster_audit as audit


class ClusterAuditTests(unittest.TestCase):
    def setUp(self):
        code = {1:'function run() {', 2:'require(ok);',3:'send(value);',4:'balance -= value;',5:'}',9:'unrelated();'}
        self.mat = dict(sources=[dict(file='F1',snapshot='s',compiler='0.4.0',lines={str(i):s for i,s in code.items()})],
                        cards={f:dict(family=f,definition='authorization to move balances',subtypes={},sites=[])
                               for f in ('custom','other')})
        self.anchor = dict(id='send',file='F1',line=3,end_line=3,start=30,end=41,ast_id=31,is_sink=True,
                           tool=True,eligible=True,kind='FunctionCall',path=[],code='send(value)')
        self.group = dict(id='G',scope_lines=[1,2,3,4,5], anchors=[self.anchor], uncertainties=[],
                          edges=[dict(id='edge',kind='data',**{'from':3,'to':4},from_node='send',to_node='write')])
        self.ledger = dict(sources=[dict(file='F1',snapshot='s')],
                           families={f:dict(groups=[self.group],unbound=[]) for f in self.mat['cards']})
        self.src = dict(facts=[dict(operation=3,consequence=4,observation='A transfer affects a balance.')],
                        mapping={'N1':'custom'})
        self.final = dict(retained=['custom'])
        self.answer = dict(anchor='A1', mechanism_line=3,consequence_line=4,
                           guard='NONE',guard_effect='no_bound_guard',guard_reason='',
                           why_the_claim_holds_or_fails='No authority check limits the caller at the transfer.',
                           material_effect_on_state_or_actor='The transfer changes a protected balance.',decision='supported')

    def plan(self):
        return audit.build_tasks(self.mat,self.ledger,self.src,self.final)

    def test_scope_is_per_group_and_missed_candidate_awakens_without_ranking(self):
        self.src['facts'][0]['operation']=9
        plans=self.plan()
        self.assertEqual(plans['custom']['initial'],[])
        self.assertEqual(plans['custom']['scope_events'][0]['status'],'OUT_OF_SCOPE_GROUNDING')
        self.assertEqual(plans['other']['initial'][0]['phase'],'awaken')
        jobs=audit.fallback_tasks(plans['custom'],{})
        self.assertEqual(len(jobs),1)
        self.assertEqual(jobs[0]['phase'],'reanchor')

    def test_structural_witness_and_atomic_fallback(self):
        plan=self.plan()['custom']
        first,=plan['initial']
        verified=audit.parse_audit(json.dumps(self.answer),self.mat,self.ledger,first)
        self.assertEqual(verified['status'],'SUPPORTED')
        self.assertEqual(verified['witness']['operation']['quote'],'send(value)')
        self.assertEqual(verified['witness']['consequence']['quote'],'balance -= value;')
        self.assertEqual(audit.fallback_tasks(plan,{first['id']:verified}),[])
        # Same function alone does not prove cause. Re-anchor independently on the same real tool operation.
        bad=audit.parse_audit(json.dumps(dict(self.answer,mechanism_line=1)),self.mat,self.ledger,first)
        self.assertNotEqual(bad['status'],'SUPPORTED')
        reviews={first['id']:bad}
        retry,=audit.fallback_tasks(plan,reviews)
        self.assertNotEqual(first['id'],retry['id'])
        reviews[retry['id']]=audit.parse_audit(json.dumps(self.answer),self.mat,self.ledger,retry)
        result=audit.finalize({'custom':plan},reviews)
        self.assertEqual(result['retained'],['custom'])
        self.assertEqual(len(result['candidate_ledger']['custom']['attempts']),2)

    def test_prefix_guard_is_a_verified_relationship_not_an_invented_graph_edge(self):
        self.mat['cards']['custom']['sites']=[dict(file='F1',start=30,end=41,scope_status='local_syntax',
                                                  guards=[dict(line=2,role='prefix_check',code='require(ok)')])]
        task=self.plan()['custom']['initial'][0]
        answer=audit.parse_audit(json.dumps(dict(self.answer,mechanism_line=2,guard='A1.G1',guard_effect='unrelated',
                                               guard_reason='ok checks availability and does not restrict who can send.')),self.mat,self.ledger,task)
        self.assertEqual(answer['status'],'SUPPORTED')
        self.assertIn('prefix_check',str(answer['witness']))

    def test_error_never_becomes_refutation_and_ungrounded_candidate_is_recorded(self):
        self.ledger['families']['custom']['groups']=[]
        self.ledger['families']['custom']['unbound']=['unverified_report']
        plan=self.plan()
        a=plan['other']['initial'][0]
        results={a['id']:audit.failed_audit('context_limit')}
        done=audit.finalize(plan,results)
        self.assertEqual(set(done['pending']),{'custom','other'})
        self.assertEqual(done['rejected'],[])
        self.assertEqual(done['before'],['custom'])

    def test_distinct_compiler_nodes_on_same_line_cannot_join_a_dependency_path(self):
        self.group['edges']=[
            dict(id='x',kind='data',from_node='send',to_node='earlier',**{'from':3,'to':2}),
            dict(id='y',kind='data',from_node='different',to_node='end',**{'from':2,'to':4})]
        first,=self.plan()['custom']['initial']
        answer=audit.parse_audit(json.dumps(self.answer),self.mat,self.ledger,first)
        self.assertEqual(answer['status'],'CITATION_INVALID')

    def test_cannot_combine_observation_endpoints_from_different_clusters(self):
        left=dict(self.group,id='left',scope_lines=[1,2,3])
        right=dict(self.group,id='right',scope_lines=[4,5])
        self.ledger['families']['custom']['groups']=[left,right]
        record=self.plan()['custom']
        self.assertEqual(record['initial'],[])
        self.assertEqual(record['scope_events'][0]['status'],'OUT_OF_SCOPE_GROUNDING')

    def test_existing_single_line_lead_is_only_a_lead_and_reanchors_on_other_tool_sink(self):
        second=dict(self.anchor,id='another',ast_id=33,start=44,end=50,line=4,end_line=4)
        self.group['anchors'].append(second)
        self.src.update(facts=[],mapping={},audit_citations={'custom':[dict(
            operation=3,consequence=None,origin='confirmed_rank',observation='Prior bound line.')]})
        plan=self.plan()['custom']
        first,=plan['initial']
        self.assertIsNone(first['notes'][0]['consequence'])
        # Sorting by id puts the 'send' operation second, independently of report order.
        answer=audit.parse_audit(json.dumps(dict(self.answer,anchor='A2',decision='refuted')),
                                 self.mat,self.ledger,first)
        self.assertEqual(answer['status'],'REFUTED')
        other,=audit.fallback_tasks(plan,{first['id']:answer})
        self.assertEqual(other['anchor_ids'],['another'])

    def test_unbound_countercitation_and_model_failure_cannot_refute_site(self):
        task=self.plan()['custom']['initial'][0]
        for altered in (dict(mechanism_line=9), dict(anchor='NONE')):
            answer=audit.parse_audit(json.dumps(dict(self.answer,decision='refuted',**altered)),
                                     self.mat,self.ledger,task)
            self.assertEqual(answer['status'],'INSUFFICIENT')
        with self.assertRaises(ValueError):
            audit.fallback_tasks(self.plan()['custom'],{})

    def test_intrinsic_citation_names_exact_selected_operation_on_a_shared_line(self):
        self.mat['sources'][0]['lines']['3']='send(value); unrelatedAccounting();'
        task=self.plan()['custom']['initial'][0]
        result=audit.parse_audit(json.dumps(self.answer),self.mat,self.ledger,task)
        self.assertEqual(result['witness']['mechanism']['quote'],'send(value)')

    def test_invalid_citation_consumes_only_its_explicitly_examined_operation(self):
        alias=dict(self.anchor,id='second_node_on_same_line',ast_id=99)
        self.group['anchors'].append(alias)
        plan=self.plan()['custom']
        task,=plan['initial']
        # Of the two native nodes on line 3, only 'send' (A2) was actually tested.
        result=audit.parse_audit(json.dumps(dict(self.answer,anchor='A2',decision='citation_invalid')),
                                 self.mat,self.ledger,task)
        self.assertEqual(result['status'],'CITATION_INVALID')
        retry=audit.fallback_tasks(plan,{task['id']:result})
        self.assertEqual([t['anchor_ids'] for t in retry],[['second_node_on_same_line']])

    def test_invalid_observation_on_a_different_line_preserves_the_tool_anchor_for_recheck(self):
        self.src['facts'][0].update(operation=2,consequence=2)
        self.mat['cards']['custom']['sites']=[dict(file='F1',start=30,end=41,scope_status='local_syntax',
                                                  guards=[dict(line=2,role='prefix_check',code='require(ok)')])]
        plan=self.plan()['custom']
        task,=plan['initial']
        result=audit.parse_audit(json.dumps(dict(self.answer,decision='citation_invalid')),
                                 self.mat,self.ledger,task)
        self.assertEqual(result['status'],'CITATION_INVALID')
        self.assertEqual([t['anchor_ids'] for t in audit.fallback_tasks(plan,{task['id']:result})],[['send']])
