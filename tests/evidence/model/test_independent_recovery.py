import copy
import unittest

from contract_evidence.evidence.model.independent_recovery import recover_omitted


class IndependentRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.unit = dict(file='F1', snapshot='s', lines={'1':'  total += increment;', '2':'  return total;'})
        self.material = dict(sources=[self.unit], cards={'accounting': {'sites': []}, 'other': {'sites': []}})
        op = dict(file='F1', line=1, quote=self.unit['lines']['1'])
        self.finding = dict(operation=op, consequence=dict(file='F1', line=2, quote=self.unit['lines']['2']),
                            cause='The update can wrap.', effect='The counter may decrease.', comparison='Distinct update.',
                            relation='independent')
        self.views = dict(snapshots=['s'], views={'source':['accounting']}, retained=['other'])
        self.review = dict(snapshots=['s'], findings={'accounting':self.finding},
                           reviews={'accounting':dict(status='supported',witness=self.finding)})
        self.working = dict(snapshots=['s'], primary=None)
        self.factual = dict(facts=[], mapping={})
        self.cluster = dict(candidate_ledger={'accounting':dict(attempts=[]), 'other':dict(attempts=[])}, findings={})
        self.ledger = dict(sources=[dict(file='F1',snapshot='s')],families={'accounting':{'groups':[]},'other':{'groups':[]}})
        self.diagnosis = dict(lead='accounting',line=1,observation='The additions may exceed the counter width.')

    def recover(self):
        return recover_omitted(self.material,self.views,self.review,self.working,self.factual,self.cluster,self.ledger,self.diagnosis)

    def test_secondary_with_independent_source_line_retains_causal_witness(self):
        recovered = self.recover()
        self.assertEqual(set(recovered), {'accounting'})
        self.assertEqual(recovered['accounting']['witness'], self.finding)
        self.assertEqual(self.views['retained'], ['other'])

    def test_different_position_or_incomplete_causal_evidence_is_insufficient(self):
        self.diagnosis['line'] = 2
        self.assertEqual(self.recover(), {})
        self.diagnosis['line'] = 1
        self.review['findings']['accounting']['consequence']['quote'] = 'foreign source'
        self.assertEqual(self.recover(), {})

    def test_reported_candidate_and_wrong_snapshot_fail_closed(self):
        self.views['retained'].append('accounting')
        self.assertEqual(self.recover(), {})
        self.views['snapshots'] = ['different']
        with self.assertRaises(ValueError):
            self.recover()

    def test_same_line_with_separate_statements_cannot_bind_line_only(self):
        self.unit['lines']['1']='total += increment; audit();'
        self.finding['operation']['quote']=self.unit['lines']['1']
        self.assertEqual(self.recover(), {})

    def test_line_only_observations_cannot_join_independent_calls(self):
        self.diagnosis['observation'] = 'The first() operation is implicated.'
        self.finding['cause'] = 'The second() operation is implicated.'
        for statements in ('result = first() && second();', 'record(first(), second());'):
            with self.subTest(statements=statements):
                self.unit['lines']['1'] = statements
                self.finding['operation']['quote'] = statements
                self.assertEqual(self.recover(), {})

    def test_source_consequence_cannot_select_between_sibling_calls(self):
        self.unit['lines']['2'] = 'return recordAccepted() + recordRejected();'
        self.finding['consequence']['quote'] = self.unit['lines']['2']
        self.assertEqual(self.recover(), {})

    def test_single_nested_and_postfix_call_chains_still_bind(self):
        for statements in ('result = outer(inner(value));', 'result = factory().balance();'):
            with self.subTest(statements=statements):
                self.unit['lines']['1'] = statements
                self.finding['operation']['quote'] = statements
                self.assertEqual(set(self.recover()), {'accounting'})

    def test_native_branch_checks_operation_span_and_prior_refutation(self):
        self.review['findings'].clear()
        self.review['reviews'].clear()
        self.working['primary'] = dict(family='accounting', operation=1, observation='This update can wrap.')
        self.views['views']['source'] = []
        anchor=dict(id='anchor', file='F1', line=1, end_line=1, start=2, end=20, ast_id=9,
                    code='total += increment', eligible=True, is_sink=True)
        group=dict(id='group',scope_lines=[1,2],anchors=[anchor],edges=[dict(id='flow',from_node='anchor',to_node='value',**{'from':1,'to':2})])
        self.ledger['families']['accounting']['groups'].append(group)
        op=dict(anchor='anchor', file='F1',line=1,end_line=1,start=2,end=20,ast_id=9,quote=anchor['code'])
        proof=dict(status='SUPPORTED', group_id='group',anchor_ids=['anchor'],witness=dict(operation=op,
                   mechanism=dict(file='F1',line=1,quote=op['quote'],assessment='Wraps on addition.',
                                  link=dict(kind='selected_ast_operation',node='anchor')),
                   consequence=dict(file='F1',line=2,quote=self.unit['lines']['2'],assessment='The counter decreases.',
                                    link=dict(kind='compiler_path',direction='outgoing',edges=['flow']))))
        self.cluster['findings']['accounting']=[proof]
        self.assertEqual(set(self.recover()),{'accounting'})
        # The compiler picked first(); the other diagnosis only identified a line and named second().
        original_line = self.unit['lines']['1']
        original_observation = self.working['primary']['observation']
        original_op = dict(op)
        self.unit['lines']['1'] = 'result = first() && second();'
        self.working['primary']['observation'] = 'The second() call fails to update the counter.'
        op.update(quote='first()',start=9,end=16)
        anchor.update(code=op['quote'],start=op['start'],end=op['end'])
        proof['witness']['mechanism']['quote']=op['quote']
        self.assertEqual(self.recover(), {})
        self.unit['lines']['1'] = original_line
        self.working['primary']['observation'] = original_observation
        op.update(original_op)
        anchor.update(code=op['quote'],start=op['start'],end=op['end'])
        proof['witness']['mechanism']['quote']=op['quote']
        proof['witness']['operation']['start']=4
        self.assertEqual(self.recover(),{})
        proof['witness']['operation']['start']=2
        proof['witness']['consequence']['link']['edges']=['unrelated']
        self.assertEqual(self.recover(),{})
        proof['witness']['consequence']['link']['edges']=['flow']
        self.unit['lines']['1']='audit(); total += increment;'
        self.assertEqual(self.recover(),{})
        self.unit['lines']['1']='  total += increment;'
        self.review['reviews']['accounting'] = dict(status='not_established',reason='conflicting_attribution',
                                                    witness=dict(self.finding, cause='not_established',effect='not_established'))
        self.assertEqual(self.recover(),{})
        self.review['reviews']['accounting']['witness'] = self.finding
        self.assertEqual(set(self.recover()), {'accounting'})
        self.review['reviews'].clear()
        refutation=copy.deepcopy(proof)
        refutation['status']='REFUTED'
        self.cluster['candidate_ledger']['accounting']['attempts']=[refutation]
        self.assertEqual(self.recover(),{})

    def test_source_cannot_join_claim_across_functions(self):
        self.unit['lines'].update({'2': '}', '3':'function other() {','4':'return total;'})
        self.finding['consequence'].update(line=4,quote=self.unit['lines']['4'])
        self.assertEqual(self.recover(), {})

    def test_source_cannot_join_claim_across_files(self):
        self.material['sources'].append(dict(file='F2',snapshot='z',lines={'3':'return total;'}))
        for row in (self.views, self.working, self.review):
            row['snapshots'].append('z')
        self.ledger['sources'].append(dict(file='F2',snapshot='z'))
        self.finding['consequence'].update(file='F2',line=3,quote='return total;')
        self.assertEqual(self.recover(), {})

    def test_receipt_identity_cannot_cross_contracts(self):
        for row in (self.views, self.review, self.working, self.factual, self.cluster):
            row['id']='a'
        self.factual['id']='b'
        with self.assertRaises(ValueError):
            self.recover()
