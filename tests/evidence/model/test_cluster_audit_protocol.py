import json
import unittest

from contract_evidence.evidence.model import cluster_audit as audit
from tests.evidence.model import test_cluster_audit as fixtures


class AuditProtocolTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ClusterAuditTests()
        fixture.setUp()
        self.mat,self.ledger,self.group = fixture.mat,fixture.ledger,fixture.group
        self.anchor,self.src,self.final = fixture.anchor,fixture.src,fixture.final
        self.answer = dict(fixture.answer,guard='NONE',guard_effect='no_bound_guard',guard_reason='')

    def task(self):
        return audit.build_tasks(self.mat,self.ledger,self.src,self.final)['custom']['initial'][0]

    def answer_for(self, **changes):
        return audit.parse_audit(json.dumps(dict(self.answer,**changes)),self.mat,self.ledger,self.task())

    def add_guard(self, code='require(ok)'):
        self.mat['cards']['custom']['sites']=[dict(file='F1',start=30,end=41,scope_status='local_syntax',
                 guards=[dict(line=2,role='prefix_check',code=code)])]

    def test_nomination_contains_only_the_actual_single_or_multiple_operations(self):
        for expected in (['A1'], ['A1','A2']):
            _,schema = audit.audit_request(self.mat,self.ledger,self.task())
            self.assertEqual(schema['properties']['anchor']['enum'],expected)
            self.group['anchors'].append(dict(self.anchor,id='other',start=500,end=506,ast_id=99))

    def test_missing_operation_does_not_support_or_refute_and_unresolved_is_unconditional(self):
        for decision in ('supported','refuted','insufficient'):
            self.assertEqual(self.answer_for(anchor='NONE',decision=decision)['status'],'INSUFFICIENT')
        self.assertEqual(self.answer_for(mechanism_line=0,consequence_line=0,
                                         decision='insufficient')['status'],'INSUFFICIENT')

    def test_no_guard_preserves_intrinsic_witness(self):
        self.assertEqual(self.answer_for()['status'],'SUPPORTED')

    def test_known_guard_requires_an_assessment_of_that_operation(self):
        self.add_guard()
        for effect in ('no_bound_guard','unrelated','ineffective','unknown','effective'):
            answer = self.answer_for(guard_effect=effect,guard_reason='Authorization check.')
            self.assertEqual(answer['status'],'INSUFFICIENT')
        for effect in ('effective','unknown'):
            result=self.answer_for(guard='A1.G1',guard_effect=effect,guard_reason='ok controls send.')
            self.assertEqual(result['status'],'INSUFFICIENT')
        for reason in ('', 'Authorization check.', 'Unprotected instruction.'):
            self.assertEqual(self.answer_for(guard='A1.G1',guard_effect='ineffective',guard_reason=reason)['status'],
                             'INSUFFICIENT')

    def test_binding_an_unrelated_or_ineffective_guard_preserves_a_witness(self):
        self.add_guard()
        for effect in ('unrelated','ineffective'):
            reason='ok checks global availability. It does not establish who may execute send.'
            result=self.answer_for(guard='A1.G1',guard_effect=effect,guard_reason=reason)
            self.assertEqual(result['status'],'SUPPORTED')
            self.assertEqual(result['witness']['guard']['code'],'require(ok)')
            self.assertEqual(result['witness']['guard']['effect'],effect)

    def test_other_anchors_predicate_cannot_certify_a_witness(self):
        self.add_guard()
        self.group['anchors'].append(dict(self.anchor,id='z',start=500,end=506,ast_id=99))
        self.src['facts'][0]['consequence']=3
        result=self.answer_for(consequence_line=3,anchor='A2',guard='A1.G1',guard_effect='ineffective',guard_reason='ok permits send.')
        self.assertEqual(result['status'],'INSUFFICIENT')

    def test_an_effective_guard_can_bind_an_affirmative_refutation(self):
        self.add_guard()
        r=self.answer_for(decision='refuted',guard='A1.G1',guard_effect='effective',
                          guard_reason='ok permits send only for the authorized principal.')
        self.assertEqual(r['status'],'REFUTED')
        self.assertEqual(r['witness']['guard']['line'],2)

    def test_guard_schema_matches_each_operation_set(self):
        def enums():
            _,schema=audit.audit_request(self.mat,self.ledger,self.task())
            return tuple(schema['properties'][k]['enum'] for k in ('guard','guard_effect'))
        self.assertEqual(enums(),(['NONE'],['no_bound_guard']))
        self.add_guard()
        ids,effects=enums()
        self.assertEqual(ids,['A1.G1'])
        self.assertNotIn('no_bound_guard',effects)
        self.group['anchors'].append(dict(self.anchor,id='z',start=500,end=506,ast_id=99))
        ids,effects=enums()
        self.assertEqual(ids,['A1.G1','NONE'])
        self.assertIn('no_bound_guard',effects)
    
    def test_verbatim_operation_or_guard_is_an_excerpt_without_a_failure_explanation(self):
        self.add_guard()
        for source in ('send(value)', 'Line 3: `send(value)`.', '`L3 | send( value );`', 'require(ok)'):
            result=self.answer_for(why_the_claim_holds_or_fails=source,guard='A1.G1',guard_effect='unrelated',
                                   guard_reason='ok controls availability while send has no identity constraint.')
            self.assertEqual(result['reason'],'operation_or_predicate_repeated_without_mechanism')

    def test_bound_edge_supplies_guard_if_site_card_omits_that_sink(self):
        self.group['edges'].append(dict(id='prefix',from_node='cond',to_node='send',
                                   guard_ast_id=7,basis='prefix_check',kind='control',**{'from':2,'to':3}))
        _,schema=audit.audit_request(self.mat,self.ledger,self.task())
        self.assertEqual(schema['properties']['guard']['enum'],['A1.G1'])
        result=self.answer_for(guard='A1.G1',guard_effect='unrelated',
                               guard_reason='ok controls availability while send has no identity constraint.')
        self.assertEqual(result['witness']['guard']['code'],'require(ok);')

    def test_wire_order_and_field_guide_place_interpretations_before_coordinates(self):
        messages,schema = audit.audit_request(self.mat,self.ledger,self.task())
        fields = ['anchor','guard','guard_reason','guard_effect','why_the_claim_holds_or_fails',
                  'material_effect_on_state_or_actor','mechanism_line','consequence_line','decision']
        self.assertEqual(list(schema['properties']),fields)
        self.assertEqual(schema['required'],fields)
        prompt = '\n'.join(message['content'] for message in messages)
        for name in fields:
            self.assertIn(name,prompt)
        r=self.answer_for()
        self.assertEqual(r['witness']['mechanism']['assessment'],self.answer['why_the_claim_holds_or_fails'])
        self.assertEqual(r['witness']['consequence']['assessment'],self.answer['material_effect_on_state_or_actor'])

    def test_raw_source_or_unresolved_guard_does_not_qualify_as_counterevidence(self):
        self.add_guard()
        for line,text in ((3,'send(value)'),(2,'The available predicate leaves the result unresolved.')):
            answer=self.answer_for(decision='refuted',guard='A1.G1',guard_effect='unknown',mechanism_line=line,
                                   guard_reason='It is unclear how ok affects send.',why_the_claim_holds_or_fails=text)
            self.assertEqual(answer['status'],'INSUFFICIENT')

    def test_unconnected_counterevidence_leaves_the_review_unresolved(self):
        answer=self.answer_for(decision='refuted',mechanism_line=1)
        self.assertEqual(answer['status'],'INSUFFICIENT')
