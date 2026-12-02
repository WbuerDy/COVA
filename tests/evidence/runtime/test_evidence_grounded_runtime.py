import copy
import json
import unittest

from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.evidence.protocol.test_evidence_reasoning import ignored, LABELS
from tests.evidence.protocol.test_evidence_grounded import answer, selection_answer


class GroundedRuntimeTests(unittest.TestCase):
    def run_case(self, item, reply, labels=LABELS, **kwargs):
        tokenizer = Tokenizer(); calls = []
        def remote(url, payload, timeout):
            calls.append(copy.deepcopy(payload))
            value = reply(json.loads(payload['messages'][1]['content']), len(calls))
            return dict(model='fixed14B', usage=dict(prompt_tokens=tokenizer.count(payload['messages']),completion_tokens=100),
                        choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row = analyze_evidence(item, tokenizer, 'fixed14B', 'http://unused/v1', labels=labels,
            execution_steps=True, reasoning_method='grounded_evidence_v2', transport=remote,
            on_progress=lambda r: validate_model_boundary(r,labels,record=item), **kwargs)
        return row, calls

    def test_correction_is_counted_and_assessment_tampering_rejected(self):
        item = ignored()
        def reply(data, n):
            p = expand_packet(data['evidence'])
            return answer(p, risk='not_met', verdict='refuted') if n == 1 else answer(p)
        row, calls = self.run_case(item, reply)
        self.assertEqual((row['protocol_version'],row['status'],row['calls']), (7,'ok',2))
        self.assertEqual(row['usage']['output_tokens'],200)
        self.assertEqual(json.loads(calls[1]['messages'][1]['content'])['protocol_feedback'], 'invalid_grounded_reasoning')
        self.assertNotIn('PRIVATE_', json.dumps(calls)); self.assertNotIn('fact_reading', json.dumps(calls))
        bad=copy.deepcopy(row);bad['checks'][0]['assessment']['reason']='Forged reasoning'
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item)

    def test_multi_category_selection_receives_full_assessments(self):
        item=ignored();item['evidence'].append(dict(item['evidence'][0],id='r2',category='SWC-107'))
        def reply(data,n):
            if 'group_checks' in data:
                self.assertIn('assessment',data['group_checks']['C1'])
                return selection_answer(data, 'C2')
            p=expand_packet(data['evidence']);checks={}
            for c in p['candidates']:checks.update(answer(select_packet(p,[c['id']]))['checks'])
            return dict(checks=checks)
        row,calls=self.run_case(item,reply)
        self.assertEqual(row['prediction']['location'],['C2']);self.assertEqual(len(calls),2)

    def test_library_expansion_and_replay_keep_source_private(self):
        from tests.evidence.runtime.test_evidence_supplement import library_record,LABELS as library_labels
        item=library_record()
        def reply(data,n):
            p=expand_packet(data['evidence']);summary=next(f for f in p['evidence'] if f['kind']=='library_summary')
            if n==1:return answer(p,protection='unknown',verdict='insufficient',missing=[dict(kind='library_body',evidence_id=summary['id'],affects='protection')])
            return answer(p)
        row,calls=self.run_case(item,reply,library_labels)
        self.assertEqual((row['status'],row['calls'],len(row['evidence_versions'])),('ok',2,2))
        self.assertNotIn(item['source'],json.dumps(calls))

    def test_no_candidates_and_budget_never_call(self):
        item=dict(ignored(),evidence=[])
        row,calls=self.run_case(item,lambda *a:self.fail('Unexpected transport'))
        self.assertEqual((row['protocol_version'],len(calls)),(7,0))
        row,calls=self.run_case(ignored(),lambda *a:self.fail('Unexpected transport'),max_output_tokens=1000)
        self.assertEqual(row['reason'],'joint_output_capacity_exceeded');self.assertEqual(len(calls),0)

    def test_deferred_context_is_revealed_by_an_audited_model_request(self):
        from tests.evidence.model.test_evidence_packet import record
        source='contract C {uint amount;function set() public {amount=1;} function withdraw() public {msg.sender.call.value(amount)("");amount=0;}}'
        item=record(source,[('SWC-107','msg.sender.call.value(amount)("")')])
        def reply(data,n):
            p=expand_packet(data['evidence']);c=p['candidates'][0]
            if n==1:
                self.assertTrue(c['deferred_evidence_ids'])
                report=next(f['id'] for f in p['evidence'] if f['kind']=='report')
                return answer(p,protection='unknown',verdict='insufficient',missing=[dict(kind='candidate_context',evidence_id=report,affects='protection')])
            self.assertFalse(c['deferred_evidence_ids'])
            return answer(p)
        row,calls=self.run_case(item,reply)
        self.assertEqual((row['status'],len(calls),len(row['evidence_versions'])),('ok',2,2))
        self.assertTrue(row['supplements'][0]['outcomes'][0]['added_evidence_ids'])
        bad=copy.deepcopy(row)
        bad['evidence_versions'][1]['packet']['candidates'][0]['deferred_evidence_ids']=['O999']
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item)


if __name__=='__main__':unittest.main()
