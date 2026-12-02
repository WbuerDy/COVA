"""Execution observations must agree with verdicts and stay candidate scoped."""
import copy
import importlib.util
import json
import unittest
from scripts.analysis.validate_evidence_controls import controls,LABELS
from contract_evidence.evidence.model.evidence_packet import prepare_evidence

class StepProtocolTests(unittest.TestCase):
    def test_large_branch_envelope_uses_lossless_compact_layout(self):
        from contract_evidence.evidence.model.evidence_groups import encode_envelope
        data = dict(evidence=[dict(id='O'+str(i), kind='operation', operation='state_write',
            function_id='F1', control_path=[dict(guard_id='G1', branch='true_branch')],
            expression=dict(kind='literal', literal_kind='boolean', value=True)) for i in range(300)])
        wire = encode_envelope(data, readable=True)
        self.assertEqual(json.loads(wire), data)
        self.assertLess(len(wire.encode()), 98304)
        self.assertNotIn('\n', wire)
        self.assertIn('\n', encode_envelope(dict(evidence=data['evidence'][:1]), readable=True))

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.protocol.evidence_steps'))
        from contract_evidence.evidence.protocol import evidence_steps
        self.mod=evidence_steps
        self.record=controls()[0][0];self.packet=prepare_evidence(self.record,LABELS)['packet']

    def value(self):
        return dict(checks={'C1':dict(returned_symbols=['V1'],result_checks=['G1'],intervening_writes=[],
            false_return_trace='V1=false; require(V1) aborts',
            false_return_effect='revert',verdict='refuted',evidence=['O2','G1','O3'],reason='False result reverts',missing=[])})

    def test_execution_effect_is_checked_without_rewriting_verdict(self):
        checks,pred=self.mod.parse_checks(json.dumps(self.value()),self.packet,LABELS)
        self.assertEqual(checks[0]['verdict'],'refuted');self.assertEqual(pred['label'],'no_target')
        self.assertNotIn('false_return_effect',checks[0]) # Only raw ledger retains model observations.
        for updates in (dict(verdict='supported'),dict(false_return_effect='unknown'),dict(returned_symbols=['V2']),
                        dict(result_checks=['G999']),dict(intervening_writes=['O1']),dict(reason='SOURCE_CANARY_'+100*'x'),
                        dict(false_return_trace='x'*49)):
            value=self.value();value['checks']['C1'].update(updates)
            with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(value),self.packet,LABELS)

    def test_unknown_requires_specific_gap_and_cannot_produce_no_target(self):
        value=self.value();value['checks']['C1'].update(false_return_effect='unknown',verdict='insufficient',
            missing=[dict(kind='control_flow',evidence_id='G1')])
        checks,pred=self.mod.parse_checks(json.dumps(value),self.packet,LABELS)
        self.assertIsNone(pred);self.assertEqual(checks[0]['verdict'],'insufficient')
        value['checks']['C1']['missing']=[]
        with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(value),self.packet,LABELS)

    def test_identical_gap_requests_normalize_once_without_changing_verdict_or_permissions(self):
        value=self.value()
        gap=dict(kind='control_flow',evidence_id='G1')
        value['checks']['C1'].update(false_return_effect='unknown',verdict='insufficient',
                                    missing=[gap,copy.deepcopy(gap)])
        original=copy.deepcopy(value)
        checks,pred=self.mod.parse_checks(json.dumps(value),self.packet,LABELS)
        self.assertIsNone(pred)
        self.assertEqual(checks[0]['verdict'],'insufficient')
        self.assertEqual(checks[0]['missing'],[gap])
        self.assertEqual(value,original)
        for missing in ([gap,gap,gap], [dict(kind='control_flow',evidence_id='G999')]*2,
                        [dict(gap,path='SOURCE_CANARY')]*2):
            bad=copy.deepcopy(value);bad['checks']['C1']['missing']=missing
            with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(bad),self.packet,LABELS)
        bad=copy.deepcopy(value);bad['checks']['C1']['evidence']=['O2','O2']
        self.assertEqual(self.mod.parse_checks(json.dumps(bad),self.packet,LABELS)[0][0]['evidence'],['O2'])
        from contract_evidence.evidence.protocol.evidence_steps_v4 import parse_checks as legacy_parse
        with self.assertRaises(ValueError):legacy_parse(json.dumps(bad),self.packet,LABELS)

    def test_v5_inference_and_runner_replay_keep_source_out(self):
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
        class Tokenizer:
            fingerprint='test'
            def count(self,m):return len(json.dumps(m))
        tok=Tokenizer();calls=[]
        def remote(url,payload,timeout):
            calls.append(copy.deepcopy(payload))
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=90),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(self.value())))])
        row=analyze_evidence(self.record,tok,'fixed14B','http://unused/v1',labels=LABELS,
            execution_steps=True,transport=remote,on_progress=lambda row:validate_model_boundary(row,LABELS,record=self.record))
        self.assertEqual(row['protocol_version'],5);self.assertEqual(row['status'],'ok')
        self.assertEqual(row['prediction']['label'],'no_target');self.assertEqual(row['calls'],1)
        self.assertNotIn(self.record['source'],json.dumps(calls))
        bad=copy.deepcopy(row);bad['ledger'][0]['response']['choices'][0]['message']['content']=json.dumps(dict(checks={}))
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=self.record)

    def test_single_group_same_category_uses_existing_witness_without_selection(self):
        from tests.evidence.model.test_evidence_groups import record,Tokenizer
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
        item=record(2);tok=Tokenizer();calls=[]
        def remote(url,payload,timeout):
            calls.append(copy.deepcopy(payload));data=json.loads(payload['messages'][1]['content'])
            if 'group_checks' in data:
                value=dict(prediction=dict(label='SWC-104',evidence=data['group_checks']['C2']['evidence'],location=['C2']))
            else:
                p=expand_packet(data['evidence']);checks={}
                for c in p['candidates']:
                    oid=next(f['id'] for f in p['evidence'] if f['kind']=='operation' and f['id'] in c['evidence_ids'])
                    checks[c['id']]=dict(returned_symbols=[],result_checks=[],intervening_writes=[],
                        false_return_trace='MODEL_TRACE_CANARY',false_return_effect='continue',
                        verdict='supported',evidence=[oid],reason='MODEL_REASON_CANARY',missing=[])
                value=dict(checks=checks)
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze_evidence(item,tok,'fixed14B','http://unused/v1',labels=LABELS,execution_steps=True,transport=remote,
            on_progress=lambda row:validate_model_boundary(row,LABELS,record=item))
        self.assertEqual(len(row['groups']),1);self.assertEqual(row['planned_calls'],2)
        self.assertGreater(row['request_plan']['selection_reserve_tokens'],0)
        self.assertEqual(row['prediction']['location'],['C1']);self.assertEqual(row['calls'],1)
        self.assertNotIn('MODEL_REASON_CANARY',json.dumps(calls[0]))
        self.assertNotIn('MODEL_TRACE_CANARY',json.dumps(calls[0]))
        self.assertNotIn('\n',calls[-1]['messages'][1]['content'])
        for mode in ('missing','failed'):
            bad=copy.deepcopy(row)
            if mode=='missing':bad['ledger'].pop()
            else:bad['ledger'][-1]['status']='failed'
            bad['prediction']=dict(label='SWC-104',evidence=bad['checks'][0]['evidence'],location=['C1'])
            with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item)

    def test_semantic_protocol_correction_is_bounded_and_does_not_echo_text(self):
        from tests.evidence.model.test_evidence_groups import Tokenizer
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        tok=Tokenizer();calls=[]
        def remote(url,payload,timeout):
            calls.append(copy.deepcopy(payload));value=self.value()
            if len(calls)==1:value['checks']['C1']['reason']='RAW_RESPONSE_CANARY_'*10
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze_evidence(self.record,tok,'fixed14B','http://unused/v1',labels=LABELS,execution_steps=True,transport=remote)
        self.assertEqual(row['status'],'ok');self.assertEqual(row['calls'],2)
        self.assertEqual(json.loads(calls[1]['messages'][1]['content'])['protocol_feedback'],'invalid_semantic_steps')
        self.assertNotIn('RAW_RESPONSE_CANARY',json.dumps(calls[1]));self.assertEqual(row['usage']['output_tokens'],200)
        for call in calls:
            text=call['messages'][1]['content']
            self.assertNotIn('\n',text)

    def test_v4_library_supplement_rechecks_with_same_steps_and_causal_history(self):
        from tests.evidence.runtime.test_evidence_supplement import library_record
        from tests.evidence.model.test_evidence_groups import Tokenizer
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
        item=library_record();tok=Tokenizer();calls=[]
        def remote(url,payload,timeout):
            calls.append(copy.deepcopy(payload));p=expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
            s=next(f for f in p['evidence'] if f['kind']=='library_summary')
            arithmetic=[f['id'] for f in p['evidence'] if f.get('operation')=='arithmetic' and f['function_id']==s['function_id']]
            missing=not arithmetic
            check=dict(arithmetic_operations=arithmetic,operand_checks=[f['id'] for f in p['evidence'] if f['kind']=='guard'],library_summaries=[s['id']],
                risk_condition='MODEL_RISK_CANARY',guard_effect='MODEL_GUARD_CANARY',
                risk_path_outcome='unknown' if missing else 'aborts',verdict='insufficient' if missing else 'refuted',
                evidence=[s['id']],reason='Inspect checked library',missing=[dict(kind='library_body',evidence_id=s['id'])] if missing else [])
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(dict(checks={'C1':check}))))])
        row=analyze_evidence(item,tok,'fixed14B','http://unused/v1',labels=LABELS,execution_steps=True,transport=remote,
            on_progress=lambda row:validate_model_boundary(row,LABELS,record=item))
        self.assertEqual(row['status'],'ok');self.assertEqual(row['calls'],2)
        self.assertEqual(row['ledger'][1]['phase'],'supplement_evidence');self.assertEqual(len(row['evidence_versions']),2)
        self.assertEqual(row['prediction']['label'],'no_target')
        self.assertNotIn('MODEL_RISK_CANARY',json.dumps(calls[1]))
        self.assertNotIn('MODEL_GUARD_CANARY',json.dumps(calls[1]))
        self.assertNotIn('risk_condition',row['checks'][0])

    def test_execution_order_changes_presentation_without_dropping_facts_or_scope(self):
        import inspect
        from contract_evidence.evidence.model.evidence_groups import render,select_packet,expand_packet
        self.assertIn('execution_order',inspect.signature(render).parameters)
        p=select_packet(self.packet,['C1']);self.assertEqual(p['evidence'][0]['kind'],'call_relation')
        messages=render(p,LABELS,self.mod.instruction(p),execution_order=True)
        self.assertNotIn('\n',messages[1]['content'])
        wire=expand_packet(json.loads(messages[1]['content'])['evidence'])
        self.assertEqual(wire['evidence'][0]['kind'],'function')
        self.assertEqual(wire['evidence'][1]['kind'],'operation')
        self.assertEqual({f['id']:f for f in wire['evidence']},{f['id']:f for f in p['evidence']})
        self.assertEqual(wire['candidates'],p['candidates']);self.assertEqual(wire['symbol_types'],p['symbol_types'])
        self.assertEqual(p['evidence'][0]['kind'],'call_relation')

    def test_applied_modifier_trace_cannot_omit_unresolved_application(self):
        packet=prepare_evidence(controls()[0][4],LABELS)['packet']
        value=dict(checks={'C1':dict(applied_modifiers=[],authorization_checks=[],
            unauthorized_withdrawal_effect='value_exit',verdict='supported',evidence=['D1'],reason='Modifier unresolved',missing=[])})
        with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(value),packet,LABELS)
        value['checks']['C1'].update(applied_modifiers=['G1'],unauthorized_withdrawal_effect='unknown',verdict='insufficient',
            missing=[dict(kind='modifier_binding',evidence_id='G1')])
        self.assertIsNone(self.mod.parse_checks(json.dumps(value),packet,LABELS)[1])

    def test_library_trace_includes_available_summaries_and_reserves_large_observations(self):
        packet=prepare_evidence(controls()[0][5],LABELS)['packet']
        value=dict(checks={'C1':dict(arithmetic_operations=[],operand_checks=[],library_summaries=[],
            risk_condition='Risk operands need review',guard_effect='Need body',
            risk_path_outcome='unknown',verdict='insufficient',evidence=['S1'],reason='Need body',
            missing=[dict(kind='library_body',evidence_id='S1')])})
        with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(value),packet,LABELS)
        value['checks']['C1']['library_summaries']=['S1']
        with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(value),packet,LABELS)
        value['checks']['C1']['operand_checks']=['G1']
        self.assertIsNone(self.mod.parse_checks(json.dumps(value),packet,LABELS)[1])
        large=copy.deepcopy(packet)
        for i in range(100,140):
            large['evidence'].append(dict(id='O'+str(i),kind='operation',operation='arithmetic'))
            large['candidates'][0]['evidence_ids'].append('O'+str(i))
        self.assertGreater(self.mod.output_reserve(large),self.mod.output_reserve(packet))

    def test_arithmetic_path_outcome_agrees_with_verdict_and_bounds_observations(self):
        packet=prepare_evidence(controls()[0][5],LABELS)['packet']
        value=dict(checks={'C1':dict(arithmetic_operations=[],operand_checks=['G1'],library_summaries=['S1'],
            risk_condition='V4 < V5',guard_effect='G1 is false and require aborts',risk_path_outcome='aborts',
            verdict='refuted',evidence=['S1','G1'],reason='Guard prevents risk',missing=[])})
        checks,pred=self.mod.parse_checks(json.dumps(value),packet,LABELS)
        self.assertEqual(pred['label'],'no_target')
        self.assertNotIn('guard_effect',checks[0])
        for change in (dict(verdict='supported'),dict(risk_path_outcome='unknown'),
                       dict(risk_condition='x'*49),dict(guard_effect='Unsafe "quote"')):
            bad=copy.deepcopy(value);bad['checks']['C1'].update(change)
            with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(bad),packet,LABELS)
        self.assertGreaterEqual(self.mod.output_reserve(packet),352)

    def test_branch_hierarchy_is_visible_in_groups_repairs_and_selection(self):
        from contract_evidence.common.schema import source_digest
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from tests.evidence.model.test_evidence_groups import Tokenizer
        from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
        item=copy.deepcopy(self.record)
        item['source']=item['source'].replace('address a)', 'address a,bool enforce)').replace('require(ok);','if(enforce){require(ok);}')
        item['evidence'][0]['snapshot_id']=source_digest(item['source'])
        item['evidence'].append(dict(item['evidence'][0],id='r2',category='SWC-105'))
        tok=Tokenizer();calls=[]
        def remote(url,payload,timeout):
            calls.append(copy.deepcopy(payload));data=json.loads(payload['messages'][1]['content'])
            if 'group_checks' in data:
                value=dict(candidate_id='C2')
            else:
                check=dict(returned_symbols=['V1'],result_checks=['G2'],intervening_writes=[],
                    false_return_trace='V3=false skips G2',false_return_effect='continue',verdict='supported',
                    evidence=['O2','G2'],reason='Conditional handling has a bypass',missing=[])
                authorization=dict(applied_modifiers=[],authorization_checks=['G2'],
                    unauthorized_withdrawal_effect='value_exit',verdict='supported',evidence=['O2','G2'],
                    reason='Candidate protocol fixture',missing=[])
                value=dict(checks={c['id']:copy.deepcopy(check if c['category']=='SWC-104' else authorization)
                                   for c in data['evidence']['candidates']})
                if len(calls)==1:value['checks']['C1']['reason']='RAW_BRANCH_CANARY_'*10
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze_evidence(item,tok,'fixed14B','http://unused/v1',labels=LABELS,execution_steps=True,transport=remote,
            on_progress=lambda row:validate_model_boundary(row,LABELS,record=item))
        self.assertEqual(row['status'],'ok');self.assertEqual(row['calls'],3)
        self.assertEqual(row['prediction']['location'],['C2'])
        for call in calls:
            text=call['messages'][1]['content']
            self.assertEqual(text,json.dumps(json.loads(text),ensure_ascii=False,indent=2,sort_keys=True))
            self.assertNotIn('RAW_BRANCH_CANARY',text)
            self.assertNotIn(item['source'],text)

    def test_condition_calls_cannot_omit_a_scoped_predicate_dependency(self):
        from contract_evidence.common.schema import source_digest
        item=copy.deepcopy(self.record);item['source']=item['source'].replace('require(ok)','require(valid(ok))')
        item['evidence'][0]['snapshot_id']=source_digest(item['source'])
        p=prepare_evidence(item,LABELS)['packet'];value=self.value()
        value['checks']['C1'].update(condition_calls=['D2'],false_return_effect='unknown',verdict='insufficient',
            evidence=['D2','G1'],reason='Helper result unknown',missing=[dict(kind='call_target',evidence_id='D2')])
        checks,pred=self.mod.parse_checks(json.dumps(value),p,LABELS)
        self.assertIsNone(pred);self.assertNotIn('condition_calls',checks[0])
        for ids in ([],['D1']):
            bad=copy.deepcopy(value);bad['checks']['C1']['condition_calls']=ids
            with self.assertRaises(ValueError):self.mod.parse_checks(json.dumps(bad),p,LABELS)

