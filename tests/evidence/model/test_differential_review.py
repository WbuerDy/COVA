import json
import unittest

from contract_evidence.evidence.model import differential_review as review


def entry(relation='independent', cause='A changed value reaches the old recipient.',
          effect='The former recipient receives the new value.', contrast='Recipient identity is still wrong.'):
    return dict(cause=cause,effect=effect,comparison=contrast,operation_line=2,effect_line=3,relation=relation)


class DifferentialTests(unittest.TestCase):
    def setUp(self):
        self.material=dict(sources=[dict(file='F1',snapshot='abc',compiler='v',lines={
            '1':'function settle() {','2':'read(account);','3':'pay(value);','5':'}'})],
            cards={f:dict(family=f,definition=f+' property',sites=[],subtypes={},observations=[])
                   for f in ('principal','value')})
        self.primary=dict(family='principal',operation=2,observation='The recipient identity changes.')

    def parse(self,rows,primary=True):
        return review.parse_differential(json.dumps(dict(reviews=rows)),self.material,self.primary if primary else None)

    def test_can_reverse_primary_and_return_empty(self):
        result=self.parse(dict(principal='not_established',value=entry('reclassifies_lead')))
        self.assertEqual(result['retained'],['value'])
        result=self.parse(dict(principal='not_established',value='not_established'))
        self.assertFalse(result['retained'])

    def test_all_independent_findings_can_share_source_lines(self):
        rows=dict(principal=entry('lead'),value=entry(cause='The amount uses the earlier value.',
                        effect='An earlier amount is posted.',contrast='Fixing recipient identity leaves the stale amount.'))
        result=self.parse(rows)
        self.assertEqual(set(result['retained']),set(rows))
        self.assertEqual(result['findings']['value']['operation']['quote'],'read(account);')

    def test_same_root_hypothesis_and_missing_primary(self):
        self.assertEqual(self.parse(dict(principal=entry('lead'),value='same_root'))['retained'],['principal'])
        self.assertEqual(self.parse(dict(principal='same_root',value=entry('source_finding')),False)['retained'],['value'])

    def test_missing_source_invalidates_only_its_candidate(self):
        rows=dict(principal=entry('lead'),value=dict(entry(),operation_line=4))
        self.assertEqual(self.parse(rows)['retained'],['principal'])
        rows.pop('value')
        with self.assertRaises(ValueError):
            self.parse(rows)

    def test_contradictory_or_duplicated_findings_do_not_win_by_order(self):
        for rel in ('independent','reclassifies_lead'):
            rows=dict(principal=entry('lead'),value=entry(rel))
            self.assertFalse(self.parse(rows)['retained'])
            self.assertFalse(self.parse(dict(reversed(list(rows.items()))))['retained'])

    def test_quote_alone_does_not_establish_a_second_cause(self):
        rows=dict(principal='not_established',value=entry(cause='read(account);'))
        self.assertFalse(self.parse(rows)['retained'])

    def test_status_in_a_required_assertion_does_not_suppress_another_finding(self):
        for field in ('cause', 'effect', 'comparison'):
            for marker in ('not_established', ' `SAME_ROOT`. '):
                with self.subTest(field=field, marker=marker):
                    invalid = entry('reclassifies_lead')
                    invalid[field] = marker
                    rows = dict(principal=entry('lead'), value=invalid)
                    result = self.parse(rows)
                    self.assertEqual(result['retained'], ['principal'])
                    self.assertEqual(result['reviews']['value'],
                                     dict(status='not_established', reason='status_in_assertion'))

    def test_status_token_must_be_the_whole_historical_assertion(self):
        result = self.parse(dict(principal='same_root', value=entry(
            contrast='The same_root flag records a different recipient.')))
        witness = result['findings']['value']
        self.assertFalse(review.has_status_assertion(witness))
        self.assertTrue(review.has_status_assertion(dict(witness, comparison='same_root')))

    def test_complete_source_optional_supplement_and_schema(self):
        s=dict(schema='family-supplement-v1',sources=[dict(file='F1',snapshot='abc')],families={
            'value':dict(facts=[dict(type='guard',file='F1',line=2,end_line=2,code='read(account);',basis='ast',ast_id=71000,
                    related=[dict(role='constraint',file='F1',line=1,end_line=1,ast_id=80000,code='ignored trace')])],
                         limitations=['partial argument resolution'])})
        messages,schema=review.differential_request(self.material,self.primary,supplement=s)
        self.assertIn('function settle()',messages[-1]['content'])
        self.assertIn('partial argument resolution',messages[-1]['content'])
        self.assertIn('constraint',messages[-1]['content'])
        self.assertNotIn('ignored trace',messages[-1]['content'])
        self.assertEqual(set(schema['properties']['reviews']['required']),{'principal','value'})
        s['sources'][0]['snapshot']='different'
        with self.assertRaises(ValueError):
            review.differential_request(self.material,self.primary,supplement=s)

    def test_unknown_lead_or_duplicate_family_fails(self):
        with self.assertRaises(ValueError):
            review.differential_request(self.material,'mystery')
        with self.assertRaises(ValueError):
            review.differential_request(self.material,None,families=['value','value'])
