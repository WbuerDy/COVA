"""Version6 must run and replay through the same audited production boundary."""
import copy
import json
import unittest

from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.evidence.model.evidence_groups import expand_packet,select_packet
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.evidence.protocol.test_evidence_reasoning import ignored,response,LABELS


class ReasoningRuntimeTests(unittest.TestCase):
    def run_case(self,item,answer,labels=LABELS):
        tok=Tokenizer();calls=[]
        def remote(url,payload,timeout):
            calls.append(copy.deepcopy(payload));data=json.loads(payload['messages'][1]['content'])
            value=answer(data,len(calls))
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze_evidence(item,tok,'fixed14B','http://unused/v1',labels=labels,execution_steps=True,
            reasoning_method='staged_evidence_v1',transport=remote,
            on_progress=lambda row:validate_model_boundary(row,labels,record=item))
        return row,calls

    def test_correction_cost_and_cards_are_replayed_without_source(self):
        item=ignored()
        def answer(data,n):
            self.assertIn('reasoning_cards',data)
            p=expand_packet(data['evidence'])
            return response(p) if n>1 else response(p,risk='unknown',protection='not_applicable',
                verdict='insufficient',missing=[dict(kind='call_target',evidence_id='D1',affects='risk')])
        row,calls=self.run_case(item,answer)
        self.assertEqual((row['protocol_version'],row['status'],row['calls']),(6,'ok',2))
        self.assertEqual(row['usage']['output_tokens'],200)
        self.assertEqual(json.loads(calls[1]['messages'][1]['content'])['protocol_feedback'],'invalid_staged_reasoning')
        self.assertNotIn(item['source'],json.dumps(calls));self.assertNotIn('PRIVATE_TRUTH',json.dumps(calls))
        bad=copy.deepcopy(row);data=json.loads(bad['ledger'][0]['messages'][1]['content'])
        data['reasoning_cards'][0]['trigger']='TRUST_THIS_CANARY'
        bad['ledger'][0]['messages'][1]['content']=json.dumps(data)
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item)

    def test_supplement_rerenders_cards_and_requires_causal_history(self):
        from tests.evidence.runtime.test_evidence_supplement import library_record,LABELS as library_labels
        item=library_record()
        def answer(data,n):
            p=expand_packet(data['evidence']);summary=next(f for f in p['evidence'] if f['kind']=='library_summary')
            if n==1:return response(p,protection='unknown',verdict='insufficient',
                missing=[dict(kind='library_body',evidence_id=summary['id'],affects='protection')])
            value=response(p,protection='blocks',verdict='refuted')
            value['checks']['C1']['protection_evidence']=[summary['id']]
            return value
        row,calls=self.run_case(item,answer,library_labels)
        self.assertEqual((row['status'],row['calls'],len(row['evidence_versions'])),('ok',2,2))
        before=json.loads(calls[0]['messages'][1]['content'])['fact_reading']
        after=json.loads(calls[1]['messages'][1]['content'])['fact_reading']
        self.assertGreater(len(after),len(before))
        bad=copy.deepcopy(row);bad['supplements'][0]['requests']=[]
        with self.assertRaises(ValueError):validate_model_boundary(bad,library_labels,record=item)

    def test_multi_label_selection_copies_accepted_witness(self):
        item=ignored();item['evidence'].append(dict(item['evidence'][0],id='r2',category='SWC-107'))
        def answer(data,n):
            if 'group_checks' in data:return dict(candidate_id='C2')
            p=expand_packet(data['evidence']);checks={}
            for c in p['candidates']:checks.update(response(select_packet(p,[c['id']]))['checks'])
            return dict(checks=checks)
        row,calls=self.run_case(item,answer)
        self.assertEqual(row['prediction']['location'],['C2']);self.assertEqual(len(calls),2)
        bad=copy.deepcopy(row);bad['prediction']['location']=['C1']
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item)

    def test_explicit_mode_validation_default_and_no_candidate(self):
        args=dict(record=ignored(),tokenizer=Tokenizer(),model='fixed14B',api_base='http://unused/v1',labels=LABELS,dry_run=True)
        self.assertEqual(analyze_evidence(**args,execution_steps=True)['protocol_version'],5)
        for mode,steps in [('typo',True),('staged_evidence_v1',False)]:
            with self.assertRaises(ValueError):analyze_evidence(**args,execution_steps=steps,reasoning_method=mode)
        args['record']=dict(args['record'],evidence=[])
        row=analyze_evidence(**args,execution_steps=True,reasoning_method='staged_evidence_v1')
        self.assertEqual(row['calls'],0);self.assertIsNone(row['prediction'])

    def test_unknown_compiler_request_stays_unavailable_and_replays(self):
        from tests.evidence.model.test_evidence_packet import record
        item=record('contract C {function f(uint x,uint y) public returns(uint){return x-y;}}',[('SWC-101','x-y')])
        def answer(data,n):
            p=expand_packet(data['evidence']);oid=next(f['id'] for f in p['evidence'] if f.get('operation')=='arithmetic')
            return response(p,protection='unknown',verdict='insufficient',
                missing=[dict(kind='compiler_semantics',evidence_id=oid,affects='protection')])
        row,calls=self.run_case(item,answer)
        self.assertEqual((row['status'],row['reason'],len(calls)),('incomplete','supplement_unavailable',1))
        self.assertEqual(row['supplements'][0]['outcomes'][0]['status'],'unavailable')
        self.assertIsNone(row['prediction']);self.assertEqual(len(row['evidence_versions']),1)


if __name__=='__main__':unittest.main()
