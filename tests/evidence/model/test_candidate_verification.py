import json
import unittest

from contract_evidence.evidence.model import candidate_verification as candidate
from tests.evidence.model import test_cluster_audit as fixtures


class VerificationTests(unittest.TestCase):
    def setUp(self):
        f=fixtures.ClusterAuditTests()
        f.setUp()
        self.mat,self.ledger,self.group=f.mat,f.ledger,f.group
        self.mat['cards']['custom']['observations']=[]
        self.answer=dict(mechanism='The transfer uses a value unrestricted by the predicate.',
                         actual_impact='The recipient receives the unrestricted amount.',
                         constraints='The visible gate checks availability, leaving the amount unchanged.',
                         operation_line=3,operation_quote='send(value)',effect_line=4,effect_quote='balance -= value',
                         decision='supported')

    def verify(self,ledger=True,**changes):
        return candidate.parse(json.dumps(dict(self.answer,**changes)),self.mat,'custom',self.ledger if ledger else None)

    def test_eligible_native_operation_and_directed_effect(self):
        result=self.verify()
        self.assertEqual(result['origin'],'native_scope')
        self.assertEqual(result['witness']['native'][0]['group_id'],'G')
        self.assertEqual(result['witness']['native'][0]['effect_link']['edges'],['edge'])
        self.assertEqual(result['witness']['consequence']['quote'],'balance -= value')

    def test_full_source_may_support_without_any_native_sink(self):
        for present in (True,False):
            self.ledger['families']['custom']['groups']=[]
            result=self.verify(present)
            self.assertEqual(result['status'],'SUPPORTED')
            self.assertEqual(result['origin'],'full_source_supplement')
            self.assertFalse(result['witness']['native'])

    def test_one_known_operation_does_not_attach_an_unconnected_effect(self):
        result=self.verify(effect_line=1,effect_quote='function run()')
        self.assertEqual(result['status'],'INSUFFICIENT')
        self.assertIsNone(result['origin'])

    def test_invented_unbound_or_vacuous_quotes_and_explanations_do_not_certify(self):
        for changes in (dict(operation_quote='notInTheSource'),dict(effect_line=6),
                        dict(effect_quote=';'),dict(mechanism='send(value)'),dict(actual_impact='balance -= value')):
            self.assertEqual(self.verify(**changes)['status'],'INSUFFICIENT')

    def test_effective_guard_may_be_counterevidence_and_insufficient_needs_no_quotes(self):
        self.mat['cards']['custom']['sites']=[dict(file='F1',start=30,end=41,scope_status='local_syntax',
                    guards=[dict(line=2,role='prefix_check',code='require(ok)')])]
        answer=self.verify(decision='refuted',mechanism='The same mandatory check constrains the transfer.',
                           actual_impact='Failure of the check prevents the transfer.',
                           effect_line=2,effect_quote='require(ok)')
        self.assertEqual(answer['status'],'REFUTED')
        self.assertEqual(answer['witness']['native'][0]['effect_link']['kind'],'compiler_guard')
        unknown=self.verify(decision='insufficient',mechanism='',actual_impact='',constraints='',operation_quote='',
                            effect_quote='',operation_line=0,effect_line=0)
        self.assertEqual(unknown['status'],'INSUFFICIENT')

    def test_scope_attachment_requires_exact_disambiguation_on_a_shared_line(self):
        self.mat['sources'][0]['lines']['3']='send(value); send(value);'
        self.group['anchors'].append(dict(self.group['anchors'][0],id='other',ast_id=22,start=42,end=53))
        self.assertEqual(self.verify()['status'],'INSUFFICIENT')

    def test_prompt_includes_full_source_observation_and_guard_bound_to_operation(self):
        card=self.mat['cards']['custom']
        # Empty sites in the family card; this verified guard comes from a bound compiler edge.
        self.group['edges'].append(dict(id='prefix',from_node='check',to_node='send',basis='prefix_check',
            guard_ast_id=21,kind='control',**{'from':2,'to':3}))
        observed=[dict(operation=3,consequence=4,observation='Actual prior review.',origin='upstream')]
        messages,schema=candidate.request(self.mat,'custom',self.ledger,observed)
        self.assertIn('unrelated()',messages[1]['content'])
        self.assertIn('Actual prior review.',messages[1]['content'])
        self.assertIn('prefix_check',messages[1]['content'])
        self.assertIn('refuted',schema['properties']['decision']['enum'])
        with self.assertRaises(ValueError):
            candidate.request(self.mat,'custom',self.ledger,[dict(operation=130,observation='imagined')])
        self.ledger['sources'][0]['snapshot']='other'
        with self.assertRaises(ValueError):
            candidate.request(self.mat,'custom',self.ledger)

    def test_quoting_an_entire_statement_cannot_bypass_native_binding(self):
        self.assertEqual(self.verify(operation_quote='send(value);')['origin'],'native_scope')
        self.assertEqual(self.verify(operation_quote='send(value);',effect_line=1,effect_quote='function run()')['status'],
                         'INSUFFICIENT')

    def test_real_location_outside_candidate_anchors_has_explicit_full_source_origin(self):
        result=self.verify(operation_line=9,operation_quote='unrelated()',effect_line=9,effect_quote='unrelated()')
        self.assertEqual(result['origin'],'full_source_supplement')
