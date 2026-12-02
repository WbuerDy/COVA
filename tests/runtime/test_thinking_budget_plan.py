"""Thinking reservations reduce answer group capacity, never actual usage."""
import inspect
import unittest
from contract_evidence.evidence.model.evidence_groups import plan_requests
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION
from tests.evidence.model.test_evidence_groups import record,Tokenizer,LABELS


class ThinkingBudgetPlanTests(unittest.TestCase):
    def plan(self,thinking):
        self.assertIn('thinking_token_budget',inspect.signature(plan_requests).parameters)
        packet=prepare_evidence(record(6),LABELS)['packet']
        return plan_requests(packet,Tokenizer(),LABELS,INSTRUCTION,context_window=98304,
            total_budget=100000,max_output_tokens=1024,thinking_token_budget=thinking,
            candidate_output_tokens=112,select_principal=False)

    def test_answer_capacity_excludes_reserved_thinking_but_total_charge_keeps_it(self):
        p=self.plan(512)
        self.assertEqual([len(g['candidate_ids']) for g in p['groups']],[2,2,2])
        self.assertEqual(p['candidate_ids'],['C1','C2','C3','C4','C5','C6'])
        self.assertEqual(p['required_tokens'],p['initial_input_tokens']+3*1024)
        self.assertEqual(p['thinking_token_budget'],512)
        self.assertEqual(p['answer_output_tokens'],512)

    def test_no_thinking_reserve_preserves_legacy_grouping(self):
        self.assertEqual([len(g['candidate_ids']) for g in self.plan(None)['groups']],[6])
        self.assertEqual([len(g['candidate_ids']) for g in self.plan(0)['groups']],[6])

    def test_capacity_exhaustion_and_invalid_budgets_do_not_drop_candidates(self):
        p=self.plan(900)
        self.assertEqual(p['blocked_reason'],'joint_output_capacity_exceeded')
        self.assertEqual(p['blocked_candidate_ids'],['C1','C2','C3','C4','C5','C6'])
        for value in (-1,True,1.5,1024):
            with self.subTest(value=value),self.assertRaises(ValueError):self.plan(value)


if __name__=='__main__':unittest.main()
