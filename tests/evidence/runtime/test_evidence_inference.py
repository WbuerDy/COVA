"""Joint evidence decisions, strict wire isolation and accountable transport."""
import copy
import importlib.util
import json
import unittest
from unittest.mock import patch


LABELS = {'SWC-104': 'Unchecked external call result', 'SWC-107': 'Reentrancy',
          'no_target': 'No supported target within the reviewed evidence'}


def packet():
    return dict(source_policy='strict_no_source', candidates=[
        dict(id='C1', category='SWC-104', evidence_ids=['R1','O1','G1']),
        dict(id='C2', category='SWC-107', evidence_ids=['R2','O2'])],
        evidence=[dict(id='R1',kind='report'),dict(id='R2',kind='report'),
                  dict(id='O1',kind='operation'),dict(id='O2',kind='operation'),
                  dict(id='G1',kind='guard',applicability='not_proven')])


def answer():
    return dict(checks=dict(C1=dict(evidence=['O1'],reason='Return value is ignored',verdict='supported'),
                           C2=dict(evidence=[],reason='State ordering is unknown',verdict='insufficient')),
                prediction=dict(label='SWC-104',evidence=['O1'],location=['C1']))


class Tokenizer:
    fingerprint = 'test-tokenizer'
    def count(self,messages):
        return len(json.dumps(messages))


class Remote:
    def __init__(self,tokenizer,answers=None,mutate=None,before=None):
        self.tokenizer=tokenizer;self.answers=answers or [answer()]
        self.mutate=mutate;self.before=before;self.calls=[]
    def __call__(self,url,payload,timeout):
        if self.before:self.before(payload)
        index=len(self.calls);self.calls.append(copy.deepcopy(payload))
        value=copy.deepcopy(self.answers[min(index,len(self.answers)-1)])
        for c in value.get('checks',{}).values():
            c.setdefault('missing',[dict(kind='control_flow',evidence_id='O2')] if c.get('verdict')=='insufficient' else [])
        result=dict(model=payload['model'],usage=dict(prompt_tokens=self.tokenizer.count(payload['messages']),completion_tokens=100),
                    choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        if self.mutate:self.mutate(result)
        return result


class EvidenceInferenceTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.runtime.evidence_inference'),
                             'Joint evidence inference has not been implemented')
        from contract_evidence.evidence.runtime import evidence_inference
        self.mod=evidence_inference

    def run_case(self,remote=None,tokenizer=None,prepared=None,record=None,**kw):
        tokenizer=tokenizer or Tokenizer()
        remote=remote or Remote(tokenizer)
        prepared=prepared or dict(packet=packet(),audit={'source':'AUDIT_SOURCE_SENTINEL'})
        record=record or dict(id='sample',source='contract SOURCE_SENTINEL {}',truth='TRUTH_SENTINEL')
        # Only source-extraction boundary and network are replaced; schema,
        # joint parsing, budget and pending publication remain production code.
        with patch.object(self.mod,'prepare_evidence',return_value=prepared), \
             patch.object(self.mod,'validate_packet',return_value=None):
            result=self.mod.analyze_evidence(record,tokenizer,'fixed14B','http://unused/v1',
                labels=LABELS,transport=remote,**kw)
        return result,remote

    def test_one_joint_call_preserves_supported_finding_with_unrelated_unknown(self):
        row,remote=self.run_case()
        self.assertEqual(row['status'],'ok')
        self.assertEqual(row['prediction']['label'],'SWC-104')
        self.assertEqual(len(remote.calls),1)
        self.assertEqual(row['ledger'][0]['phase'],'joint_evidence')
        self.assertEqual(row['checks'][1]['verdict'],'insufficient')
        wire=json.dumps(remote.calls)
        for forbidden in ('SOURCE_SENTINEL','AUDIT_SOURCE_SENTINEL','TRUTH_SENTINEL','source_files'):
            self.assertNotIn(forbidden,wire)

    def test_joint_prediction_must_cite_selected_checks_actual_evidence(self):
        bad=answer();bad['prediction']['evidence']=['G1']
        with self.assertRaises(ValueError):self.mod.parse_joint(json.dumps(bad),packet(),LABELS)

    def test_missing_candidate_or_cross_candidate_reference_is_rejected(self):
        bad=answer();del bad['checks']['C2']
        with self.assertRaises(ValueError):self.mod.parse_joint(json.dumps(bad),packet(),LABELS)
        bad=answer();bad['checks']['C1']['evidence']=['O2']
        with self.assertRaises(ValueError):self.mod.parse_joint(json.dumps(bad),packet(),LABELS)

    def test_no_target_cannot_hide_unresolved_candidate(self):
        bad=answer();bad['prediction']=dict(label='no_target',evidence=['O1'],location=[])
        with self.assertRaises(ValueError):self.mod.parse_joint(json.dumps(bad),packet(),LABELS)

    def test_refutation_needs_more_than_report_or_unproven_guard(self):
        for refs in (['R1'],['G1']):
            bad=answer();bad['checks']['C1'].update(verdict='refuted',evidence=refs)
            bad['prediction']=None
            with self.assertRaises(ValueError):self.mod.parse_joint(json.dumps(bad),packet(),LABELS)

    def test_report_hypothesis_alone_cannot_support_vulnerability(self):
        bad=answer();bad['checks']['C1']['evidence']=['R1']
        bad['prediction']['evidence']=['R1']
        with self.assertRaises(ValueError):self.mod.parse_joint(json.dumps(bad),packet(),LABELS)

    def test_prediction_itself_must_cite_semantic_facts_not_only_a_report(self):
        bad=answer();bad['checks']['C1']['evidence']=['O1','R1']
        bad['prediction']['evidence']=['R1']
        with self.assertRaisesRegex(ValueError,'prediction_requires_semantic_evidence'):
            self.mod.parse_joint(json.dumps(bad),packet(),LABELS)

    def test_correction_can_revise_all_verdicts_and_never_echoes_arbitrary_text(self):
        bad=answer();bad['checks']['C1']['reason']='MODEL_SOURCE_SENTINEL '+'x'*80
        tok=Tokenizer();remote=Remote(tok,[bad,answer()])
        row,_=self.run_case(remote,tok)
        self.assertEqual(row['status'],'ok');self.assertEqual(len(remote.calls),2)
        self.assertNotIn('MODEL_SOURCE_SENTINEL',json.dumps(remote.calls[1]))
        corrected=json.loads(remote.calls[1]['messages'][1]['content'])
        self.assertEqual(corrected['protocol_feedback'],'invalid_bounded_reason')
        self.assertEqual(remote.calls[0]['response_format'],remote.calls[1]['response_format'])
        self.assertEqual(row['usage']['output_tokens'],200)

    def test_unknown_usage_and_wrong_model_never_retry(self):
        for mutate in (lambda r:r.pop('usage'),lambda r:r.update(model='another_model')):
            tok=Tokenizer();remote=Remote(tok,mutate=mutate)
            row,_=self.run_case(remote,tok)
            self.assertEqual(row['status'],'failed');self.assertEqual(len(remote.calls),1)

    def test_pending_is_durably_published_before_transport(self):
        snapshots=[];tok=Tokenizer()
        def before(payload):
            self.assertEqual(snapshots[-1]['ledger'][-1]['status'],'pending')
            self.assertIsNone(snapshots[-1]['ledger'][-1]['usage'])
            self.assertIsNone(snapshots[-1]['usage'])
            self.assertIsNone(snapshots[-1]['all_calls_total_tokens'])
        row,_=self.run_case(Remote(tok,before=before),tok,on_progress=lambda x:snapshots.append(x))
        self.assertEqual(row['status'],'ok')

    def test_correction_replaces_refuted_verdict_with_supported(self):
        bad=answer();bad['checks']['C1']['verdict']='refuted'
        snapshots=[];tok=Tokenizer()
        def before(payload):
            self.assertIsNone(snapshots[-1]['usage'])
            self.assertIsNone(snapshots[-1]['all_calls_total_tokens'])
        remote=Remote(tok,[bad,answer()],before=before)
        row,_=self.run_case(remote,tok,on_progress=lambda x:snapshots.append(x))
        self.assertEqual(row['status'],'ok')
        self.assertEqual(row['checks'][0]['verdict'],'supported')
        self.assertEqual(len(remote.calls),2)
        self.assertEqual(remote.calls[0]['response_format'],remote.calls[1]['response_format'])

    def test_declared_unknown_or_prior_model_usage_is_not_fabricated_as_zero(self):
        for upstream in (dict(calls=1,usage=dict(input_tokens=10,output_tokens=2)),dict(calls=0,usage=None)):
            with self.assertRaises(ValueError):
                self.run_case(record=dict(id='sample',source='contract A {}',upstream_cost=upstream))

    def test_no_candidates_is_explicit_zero_call_insufficiency_not_safety(self):
        empty=packet();empty['candidates']=[]
        prepared=dict(packet=empty,audit={})
        row,remote=self.run_case(prepared=prepared)
        self.assertEqual((row['status'],row['reason'],row['calls']),('incomplete','no_candidate_evidence',0))
        self.assertIsNone(row['prediction']);self.assertEqual(remote.calls,[])
        row,_=self.run_case(prepared=prepared,dry_run=True)
        self.assertEqual(row['status'],'prepared')

    def test_context_or_output_capacity_exhaustion_never_calls_model(self):
        for kw in (dict(context_window=100),dict(max_output_tokens=100)):
            row,remote=self.run_case(**kw)
            self.assertEqual(row['status'],'incomplete');self.assertEqual(remote.calls,[])

    def test_second_invalid_response_is_terminal_and_accounted(self):
        bad=answer();bad['prediction']['location']=['C2']
        tok=Tokenizer();remote=Remote(tok,[bad,bad])
        row,_=self.run_case(remote,tok)
        self.assertEqual(row['status'],'failed');self.assertEqual(len(remote.calls),2)
        self.assertEqual(row['usage']['output_tokens'],200)

    @unittest.skipUnless(importlib.util.find_spec('vllm'),'Optional deployed backend')
    def test_schema_compiles_in_installed_backend(self):
        from vllm.sampling_params import SamplingParams, StructuredOutputsParams
        from vllm.v1.structured_output.backend_xgrammar import validate_xgrammar_grammar
        schema=self.mod.response_format(packet(),LABELS)['json_schema']['schema']
        validate_xgrammar_grammar(SamplingParams(structured_outputs=StructuredOutputsParams(json=schema)))


if __name__=='__main__':unittest.main()
