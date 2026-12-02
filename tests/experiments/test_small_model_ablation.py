"""Controlled ablations preserve evidence, raw outputs, paired identity and costs."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning.small_model_training import parse_candidates, run_predictions
from contract_evidence.runtime.small_model_candidates import validate_prediction_artifact
from tests.runtime.test_small_model_candidates import DecodeTokenizer, artifact_for
from tests.evidence.model.test_evidence_groups import record


class FencePolicyTests(unittest.TestCase):
    def test_prospective_policy_accepts_one_fence_without_changing_raw_or_cost(self):
        raw='```json\n{"candidates": []}\n```'
        w=dict(alias='contract.sol',filename='x.sol',start_line=1,end_line=3)
        self.assertFalse(parse_candidates(raw,w)['json_valid'])
        import inspect
        self.assertIn('output_policy',inspect.signature(parse_candidates).parameters)
        self.assertTrue(parse_candidates(raw,w,output_policy='single_json_fence_v1')['json_valid'])
        r=record(2)
        a=run_predictions([r],DecodeTokenizer(),lambda ids:dict(raw_output=raw,output_token_ids=[ord(c) for c in raw]+[999]),
            artifact_for()['model'],max_input_tokens=20000,max_new_tokens=2000,output_policy='single_json_fence_v1')
        a['run_state']='completed'
        validate_prediction_artifact(r,a,DecodeTokenizer())
        c=a['records'][0]['calls'][0]
        self.assertEqual(c['raw_output'],raw)
        self.assertEqual(c['completion_tokens'],len(raw)+1)
        bad=copy.deepcopy(a);bad['settings']['output_policy']='strict_json_v1'
        with self.assertRaises(ValueError):validate_prediction_artifact(r,bad,DecodeTokenizer())

    def test_policy_does_not_repair_prose_or_incomplete_or_multiple_blocks(self):
        import inspect
        self.assertIn('output_policy',inspect.signature(parse_candidates).parameters)
        w=dict(alias='contract.sol',filename='x.sol',start_line=1,end_line=3)
        for raw in ('Here:\n```json\n{"candidates": []}\n```','```json\n{"candidates": []}',
                    '```json\n{"candidates": []}\n```\n```json\n{}\n```','```python\n{"candidates": []}\n```'):
            with self.subTest(raw=raw):self.assertFalse(parse_candidates(raw,w,output_policy='single_json_fence_v1')['json_valid'])

    def test_unknown_policy_rejected_even_without_a_generation_call(self):
        import inspect
        self.assertIn('output_policy',inspect.signature(run_predictions).parameters)
        with self.assertRaises(ValueError):run_predictions([],None,None,{},output_policy='repair_everything')


class StudyTests(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.experiments.run_small_model_ablation'), 'study runner missing')
        from scripts.experiments import run_small_model_ablation
        return run_small_model_ablation

    def test_selection_order_independent_and_inference_retains_static_confirmation_without_truth(self):
        api=self.api()
        rows=[dict(record(1),id=str(i),truth='A' if i<3 else 'B',upstream_cost={'calls':0,'usage':{'input_tokens':0,'output_tokens':0}},static_confirmation={'status':'ok'},
                   arithmetic_confirmation={'status':'ok'},reentry_confirmation={'status':'ok'}) for i in range(6)]
        selected=api.select_records(rows,2)
        self.assertEqual([r['id'] for r in selected],[r['id'] for r in api.select_records(rows[::-1],2)])
        self.assertEqual(sorted(r['truth'] for r in selected),['A','A','B','B'])
        clean=api.inference_input(selected[0]);self.assertNotIn('truth',clean)
        for k in ('source','evidence','static_confirmation','arithmetic_confirmation','reentry_confirmation'):
            self.assertEqual(clean[k],selected[0][k])
        with self.assertRaises(ValueError):api.select_records(rows+[rows[0]],2)

    def test_durable_unknown_attempt_blocks_restart_and_preserves_costs(self):
        api=self.api()
        initial=dict(id='x',usage=dict(calls_attempted=2,prompt_tokens=20,completion_tokens=5,total_tokens=25,unknown_usage_calls=0))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'x.json'
            def fail(publish):
                self.assertTrue(path.exists())
                publish(dict(initial,usage=dict(calls_attempted=3,prompt_tokens=30,completion_tokens=None,total_tokens=None,unknown_usage_calls=1)))
                raise RuntimeError('transport failed')
            with self.assertRaisesRegex(RuntimeError,'Unknown usage'):api.durable_run(path,initial,fail)
            result=json.loads(path.read_text());self.assertEqual(result['usage']['calls_attempted'],3)
            self.assertIsNone(result['usage']['total_tokens'])
            self.assertEqual(result['execution_state'],'terminal')
            with self.assertRaises(FileExistsError):api.durable_run(path,initial,lambda cb:self.fail('repeat call'))

    def fixture_row(self,cid,verdict='insufficient',rid='native-report'):
        return dict(source_material_sha256='source',evidence_packet={'candidates':[dict(id=cid,category='SWC-104')]},
            evidence_audit=dict(id_maps={'C':{cid:'K1'}},aligned={'candidates':[dict(id='K1',category='SWC-104',
                file='x.sol',anchor_ids=['anchor'],record_ids=[rid])]}),checks=[dict(candidate_id=cid,verdict=verdict)])

    def test_pairing_ignores_position_ids_and_does_not_count_missing_as_resolved(self):
        api=self.api()
        a=self.fixture_row('C1');b=self.fixture_row('C7','supported')
        result=api.pair_candidates(a,b)
        self.assertEqual(result['transitions'],{'insufficient->supported':1})
        self.assertEqual(result['common'],1)
        b=self.fixture_row('C1','supported','different report')
        result=api.pair_candidates(a,b)
        self.assertEqual(result['common'],0);self.assertEqual(result['missing_baseline'],1)
        self.assertEqual(result['new_verdicts'],{'supported':1})

    def test_unknown_or_duplicate_identity_never_silently_matches(self):
        api=self.api();a=self.fixture_row('C1');b=copy.deepcopy(a)
        b['evidence_packet']['candidates'].append(dict(id='C2',category='SWC-104'))
        b['evidence_audit']['id_maps']['C']['C2']='K1'
        result=api.pair_candidates(a,b)
        self.assertEqual(result['common'],0);self.assertEqual(result['ambiguous_keys'],1)
        result=api.pair_candidates(a,{})
        self.assertEqual(result['missing_baseline'],1)

    def test_unknown_generation_stops_before_later_windows(self):
        api=self.api()
        self.assertTrue(hasattr(api,'publish_prediction'),'missing fail-closed prediction publisher')
        r=record(0);r['source']='\n'.join(['uint x;']*100)
        attempts=[]
        def generate(ids):
            attempts.append(ids);raise RuntimeError('generation interrupted')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'pred.json'
            def analyze(publish):
                return run_predictions([r],DecodeTokenizer(),generate,artifact_for()['model'],max_input_tokens=20000,
                    on_progress=lambda artifact:api.publish_prediction(publish,artifact))
            with self.assertRaisesRegex(RuntimeError,'Unknown usage'):
                api.durable_run(path,dict(id=r['id'],usage=api.empty_usage()),analyze)
            saved=json.loads(path.read_text())
            self.assertEqual(len(attempts),1)
            self.assertEqual(saved['usage']['calls_attempted'],1)
            self.assertIsNone(saved['usage']['total_tokens'])

    def test_common_discovery_remains_additive_when_small_hypothesis_covers_same_site(self):
        api=self.api()
        self.assertTrue(hasattr(api,'common_input'),'missing shared discovery boundary')
        from contract_evidence.runtime.small_model_candidates import merge_small_candidates
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence
        from contract_evidence.common.schema import DEFAULT_LABELS
        r=record(0);r.update(source='contract C { function add(uint a) public returns(uint) { return a + 1; } }',
            upstream_cost={'calls':0,'usage':{'input_tokens':0,'output_tokens':0}})
        labels=dict(DEFAULT_LABELS,no_target='No target')
        shared,audit=api.common_input(r,labels)
        self.assertGreater(len(audit['generated_reports']),0)
        candidate=dict(category='SWC-101',file=r.get('filename','contract.sol'),start_line=1,end_line=1,question='overflow?')
        derived,_=merge_small_candidates(shared,[dict(call_id='local:0',candidates=[candidate])],'b'*64,16,labels)
        self.assertEqual(derived['evidence'][:len(shared['evidence'])],shared['evidence'])
        a=prepare_evidence(shared,labels);b=prepare_evidence(derived,labels)
        a_ids=set(a['audit']['id_maps']['C'].values());b_ids=set(b['audit']['id_maps']['C'].values())
        self.assertTrue(a_ids <= b_ids)
