"""Replay concrete false positives; typed mechanism relations must be coherent."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
import json
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings,validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer

REPLAY=json.loads((PROJECT_ROOT / 'tests/fixtures/reentry_claim_replay.json').read_text())
LABELS=REPLAY['labels']


def claim(packet, mechanism='ether_repeat_withdrawal'):
    c=packet['candidates'][0];bound=bindings(packet,c)
    return dict(mechanism=mechanism,loss_condition='payout_exceeds_committed_credit' if mechanism=='ether_repeat_withdrawal' else 'unestablished',
                operation_ids=bound['reported_operations'],entry_ids=bound['root_functions'],
                protection_relation='blocks_same_mechanism' if mechanism=='ether_repeat_withdrawal' else 'not_established')


def blocked(packet):
    value=answer(packet,protection='blocks',verdict='refuted');c=packet['candidates'][0]
    value['checks'][c['id']]={'reentry_claim':claim(packet),**value['checks'][c['id']]}
    value['checks'][c['id']]['protection_evidence']=bindings(packet,c)['reported_operations'][:1]
    return value


def unresolved(packet):
    c=packet['candidates'][0]
    report=next(f['id'] for f in packet['evidence'] if f['kind']=='report' and f['id'] in c['evidence_ids'])
    value=answer(packet,protection='unknown',verdict='insufficient',
                 missing=[dict(kind='reentry_mechanism',evidence_id=report,affects='protection')])
    value['checks'][c['id']]={'reentry_claim':claim(packet,'unresolved_reentry'),**value['checks'][c['id']]}
    return value


class ReentryClaimTests(unittest.TestCase):
    def packet(self,name='applied_lock'):
        return copy.deepcopy(REPLAY['cases'][name]['packet'])

    def accepts(self,p,value,want):
        schema=grounded.response_format(p,LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),want)
        wire=output_constraint(schema,'compact_grammar')
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(wire['structured_outputs']['grammar'])
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))),want)
        if want:return grounded.parse_checks(json.dumps(value),p,LABELS)
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value),p,LABELS)

    def test_actual_replayed_contradiction_is_rejected_by_semantic_validator(self):
        for name,case in REPLAY['cases'].items():
            p=copy.deepcopy(case['packet']);review=copy.deepcopy(case['assessment'])
            review['reentry_claim']=claim(p)
            # Supplying the new shape alone cannot make the old unsupported
            # enum combination acceptable. Exercise semantics independently.
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError,'reentry_claim'):
                    validate_assessment(p,p['candidates'][0],review)

    def test_blocked_repeat_claim_is_valid_and_cites_actual_checked_operation(self):
        p=self.packet();value=blocked(p)
        self.assertEqual(self.accepts(p,value,True)[1]['label'],'no_target')
        for protection,verdict in [('not_applicable','supported'),('does_not_block','supported')]:
            bad=copy.deepcopy(value);bad['checks']['C1'].update(protection_status=protection,verdict=verdict)
            self.accepts(p,bad,False)
        for ids in ([],['G1']):
            bad=copy.deepcopy(value);bad['checks']['C1']['protection_evidence']=ids
            self.accepts(p,bad,False)

    def test_unresolved_mechanism_stays_unknown_not_generic_refuted(self):
        p=self.packet();value=unresolved(p)
        self.assertIsNone(self.accepts(p,value,True)[1])
        for verdict in ('supported','refuted'):
            bad=copy.deepcopy(value);bad['checks']['C1']['verdict']=verdict
            self.accepts(p,bad,False)

    def test_wrong_operation_entry_loss_or_relation_cannot_borrow_certificate(self):
        p=self.packet()
        for field,value in [('operation_ids',['O1']),('entry_ids',['F1']),
                            ('loss_condition','unestablished'),('protection_relation','not_established')]:
            bad=blocked(p);bad['checks']['C1']['reentry_claim'][field]=value
            with self.subTest(field=field):self.accepts(p,bad,False)

    def test_deferred_context_blocks_refutation_but_has_a_legal_expansion(self):
        p=self.packet('safe_reentry');self.assertTrue(p['candidates'][0]['deferred_evidence_ids'])
        self.accepts(p,blocked(p),False)
        value=blocked(p);review=value['checks']['C1']
        review.update(protection_status='unknown',verdict='insufficient',
                      missing=[dict(kind='candidate_context',evidence_id='R1',affects='protection')])
        self.assertIsNone(self.accepts(p,value,True)[1])

    def test_unmodeled_report_scope_cannot_be_narrowed_to_repeat_withdrawal(self):
        p=self.packet();next(f for f in p['evidence'] if f['kind']=='report')['reentry_scope_hint']='unmodeled_claim'
        self.accepts(p,blocked(p),False)
        self.assertIsNone(self.accepts(p,unresolved(p),True)[1])

    def test_claim_ids_survive_group_selection_and_reasoning_cards(self):
        p=self.packet();value=blocked(p);checks,_=self.accepts(p,value,True)
        data=grounded.selection_data(p,checks,LABELS)
        self.assertEqual(data['group_checks']['C1']['assessment']['reentry_claim'],value['checks']['C1']['reentry_claim'])
        ids={f['id'] for f in data['evidence']}
        self.assertTrue(set(value['checks']['C1']['reentry_claim']['operation_ids'])<=ids)
        self.assertTrue(set(value['checks']['C1']['reentry_claim']['entry_ids'])<=ids)
        messages=grounded.render(p,LABELS,grounded.instruction(p));card=json.loads(messages[1]['content'])['reasoning_cards'][0]
        self.assertIn('reentry_claim_policy',card['constraints'])

    def test_partial_binding_cannot_activate_protocol_or_force_a_verdict(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.verification.execution.evidence_reentry_claims'))
        from contract_evidence.verification.execution.evidence_reentry_claims import policy
        p=self.packet();r=next(f for f in p['evidence'] if f['kind']=='report')
        r['direct_operation_ids']=[]
        self.assertIsNone(policy(p,p['candidates'][0]))
        value=answer(p)
        self.accepts(p,value,True)

    def test_generation_commits_to_mechanism_before_assessment_enums(self):
        p=self.packet();value=blocked(p);review=value['checks']['C1']
        value['checks']['C1']={'reentry_claim':review.pop('reentry_claim'),**review}
        self.accepts(p,value,True)

    def test_every_reported_operation_is_bound_and_reserved(self):
        p=self.packet();c=p['candidates'][0];facts={f['id']:f for f in p['evidence']}
        other=copy.deepcopy(facts['O5']);other['id']='O99';p['evidence'].append(other);c['evidence_ids'].append('O99')
        report=next(f for f in p['evidence'] if f['kind']=='report')
        report['operation_ids'].append('O99');report['direct_operation_ids'].append('O99')
        good=blocked(p);self.accepts(p,good,True)
        bad=copy.deepcopy(good);bad['checks']['C1']['reentry_claim']['operation_ids']=['O5']
        self.accepts(p,bad,False)
        # Bound structured output must fit even maximum ASCII observation text.
        for field in ('risk_observation','protection_observation','reason'):
            good['checks']['C1'][field]='X'*128
        self.assertLess(len(json.dumps(good)),grounded.output_reserve(p))

    def test_mixed_report_scope_forbids_discarding_a_second_claim(self):
        p=self.packet();c=p['candidates'][0]
        other=copy.deepcopy(next(f for f in p['evidence'] if f['kind']=='report'))
        other.update(id='R99',reentry_scope_hint='unmodeled_claim')
        p['evidence'].append(other);c['evidence_ids'].append('R99')
        self.accepts(p,blocked(p),False)
        self.accepts(p,unresolved(p),True)

    def test_multi_report_context_gap_matches_runtime_authorization(self):
        p=self.packet('safe_reentry');c=p['candidates'][0]
        other=copy.deepcopy(next(f for f in p['evidence'] if f['kind']=='report'))
        other['id']='R99';p['evidence'].append(other);c['evidence_ids'].append('R99')
        bad=blocked(p);bad['checks']['C1'].update(protection_status='unknown',verdict='insufficient',
            missing=[dict(kind='candidate_context',evidence_id='R99',affects='protection')])
        self.accepts(p,bad,False)
        with self.assertRaisesRegex(ValueError,'reentry_claim_gap'):
            validate_assessment(p,c,bad['checks']['C1'])
        # Mechanism gaps are authorized against each report, unlike the one
        # canonical candidate-context anchor.
        good=unresolved(p);good['checks']['C1']['missing'][0]['evidence_id']='R99'
        self.accepts(p,good,True)


if __name__=='__main__':unittest.main()
