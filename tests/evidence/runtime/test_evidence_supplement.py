"""Typed gap requests, monotonic local facts and bounded re-verification."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence,validate_packet
from contract_evidence.common.schema import source_digest

LABELS={'SWC-101':'Arithmetic','SWC-104':'Unchecked call','no_target':'No supported target'}

def library_record(count=1):
    source='''library L {function sub(uint x,uint y) internal returns(uint){require(x>=y);uint z=x-y;return z;}}
contract C {function f(uint a,uint b) public returns(uint){return L.sub(a,b);}}'''
    return dict(id='library',source=source,filename='SOURCE_CANARY.sol',truth='TRUTH_CANARY',evidence=[
        dict(id='r'+str(i),source='fixture',category='SWC-101',snapshot_id=source_digest(source),quotes=['L.sub(a,b)']) for i in range(count)])


class GapProtocolTests(unittest.TestCase):
    def setUp(self):
        self.packet=prepare_evidence(library_record(),LABELS)['packet']
        self.c=self.packet['candidates'][0]
        self.s=next(f['id'] for f in self.packet['evidence'] if f['kind']=='library_summary')

    def value(self,verdict='insufficient'):
        evidence=[self.s]
        return dict(checks={self.c['id']:dict(verdict=verdict,evidence=evidence,reason='Need library operations',
                    missing=[dict(kind='library_body',evidence_id=self.s)] if verdict=='insufficient' else [])},
            prediction=None if verdict=='insufficient' else dict(label='SWC-101',evidence=evidence,location=[self.c['id']]))

    def test_request_is_bounded_typed_and_candidate_scoped(self):
        from contract_evidence.evidence.runtime.evidence_inference import parse_joint
        self.assertEqual(parse_joint(json.dumps(self.value()),self.packet,LABELS,request_gaps=True)[0][0]['missing'][0]['evidence_id'],self.s)
        for item in (dict(kind='library_body',evidence_id='S999'),dict(kind='../../source.sol',evidence_id=self.s),
                     dict(kind='library_body',evidence_id=self.s,path='/etc/passwd')):
            value=self.value();value['checks'][self.c['id']]['missing']=[item]
            with self.assertRaises(ValueError):parse_joint(json.dumps(value),self.packet,LABELS,request_gaps=True)
        value=self.value();value['checks'][self.c['id']]['missing']=[]
        with self.assertRaises(ValueError):parse_joint(json.dumps(value),self.packet,LABELS,request_gaps=True)
        value=self.value('supported');value['checks'][self.c['id']]['missing']=[dict(kind='library_body',evidence_id=self.s)]
        with self.assertRaises(ValueError):parse_joint(json.dumps(value),self.packet,LABELS,request_gaps=True)

    def test_schema_and_parser_reject_empty_resolved_or_prediction_references(self):
        import jsonschema
        from contract_evidence.evidence.runtime.evidence_inference import response_format,parse_joint
        schema=response_format(self.packet,LABELS,request_gaps=True)['json_schema']['schema']
        jsonschema.validate(self.value(),schema)
        jsonschema.validate(self.value('supported'),schema)
        for where in ('check','prediction'):
            value=self.value('supported')
            (value['checks'][self.c['id']] if where=='check' else value['prediction'])['evidence']=[]
            with self.assertRaises(jsonschema.ValidationError):jsonschema.validate(value,schema)
            with self.assertRaises(ValueError):parse_joint(json.dumps(value),self.packet,LABELS,request_gaps=True)

    def test_gap_schema_compiles_in_local_backend(self):
        from vllm.sampling_params import SamplingParams,StructuredOutputsParams
        from vllm.v1.structured_output.backend_xgrammar import validate_xgrammar_grammar
        from contract_evidence.evidence.runtime.evidence_inference import response_format
        validate_xgrammar_grammar(SamplingParams(structured_outputs=StructuredOutputsParams(
            json=response_format(self.packet,LABELS,request_gaps=True)['json_schema']['schema'])))

    def test_selection_schema_rejects_empty_prediction_evidence(self):
        import jsonschema
        from contract_evidence.evidence.runtime.evidence_inference import selection_format
        value=dict(prediction=dict(label='SWC-101',evidence=[],location=['C1']))
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(value,selection_format(self.packet,LABELS)['json_schema']['schema'])

    def test_compact_wire_grammar_rejects_runaway_tab_whitespace(self):
        import xgrammar as xgr
        from contract_evidence.evidence.runtime.evidence_inference import response_format,output_constraint
        schema=response_format(self.packet,LABELS,request_gaps=True)
        wire=output_constraint(schema,'compact_grammar')
        self.assertEqual(set(wire),{'structured_outputs'})
        grammar=xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar'])
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([]))
        compiled=compiler.compile_grammar(grammar)
        value=json.dumps(self.value('supported'),separators=(',',':'))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(value))
        self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(value.replace(',"evidence"',',\t\t\t"evidence"')))

    def test_report_only_candidate_can_generate_insufficient_without_impossible_resolved_branch(self):
        import jsonschema
        from contract_evidence.evidence.runtime.evidence_inference import response_format,output_constraint
        source='contract C {}'
        p=prepare_evidence(dict(source=source,evidence=[dict(id='r',source='fixture',category='SWC-104',
            snapshot_id=source_digest(source))]),LABELS)['packet']
        schema=response_format(p,LABELS,request_gaps=True)
        self.assertTrue(output_constraint(schema,'compact_grammar')['structured_outputs']['grammar'])
        cid=p['candidates'][0]['id'];rid=next(f['id'] for f in p['evidence'] if f['kind']=='report')
        value=dict(checks={cid:dict(verdict='insufficient',evidence=[],reason='Location unavailable',
              missing=[dict(kind='source_location',evidence_id=rid)])},prediction=None)
        jsonschema.validate(value,schema['json_schema']['schema'])


class LocalSupplementTests(unittest.TestCase):
    def test_bound_library_adds_operations_without_changing_old_facts_or_other_candidate_permissions(self):
        from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence
        record=library_record(2);prepared=prepare_evidence(record,LABELS);packet=prepared['packet']
        summary=next(f for f in packet['evidence'] if f['kind']=='library_summary')
        request=dict(candidate_id='C1',kind='library_body',evidence_id=summary['id'])
        result=supplement_evidence(record,LABELS,packet,prepared['audit']['id_maps'],[request])
        enriched=result['packet'];old={f['id']:f for f in packet['evidence']};new={f['id']:f for f in enriched['evidence']}
        self.assertTrue(set(new)-set(old));self.assertEqual({k:new[k] for k in old},old)
        added=[new[k] for k in set(new)-set(old)]
        self.assertTrue(any(f['kind']=='operation' and f['function_id']==summary['function_id'] for f in added))
        self.assertEqual(enriched['candidates'][1],packet['candidates'][1])
        self.assertGreater(len(enriched['candidates'][0]['evidence_ids']),len(packet['candidates'][0]['evidence_ids']))
        for sentinel in ('SOURCE_CANARY','TRUTH_CANARY','function sub','require(x'):
            self.assertNotIn(sentinel,json.dumps(enriched))
        validate_packet(enriched)
        again=supplement_evidence(record,LABELS,enriched,result['identity'],[request])
        self.assertEqual(again['packet'],enriched)
        self.assertEqual(again['outcomes'][0]['status'],'no_new_facts')

    def test_unavailable_gap_and_foreign_candidate_target_do_not_expand(self):
        from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence
        record=library_record();prepared=prepare_evidence(record,LABELS);packet=prepared['packet']
        report=next(f['id'] for f in packet['evidence'] if f['kind']=='report')
        result=supplement_evidence(record,LABELS,packet,prepared['audit']['id_maps'],[
            dict(candidate_id='C1',kind='source_location',evidence_id=report)])
        self.assertEqual(result['packet'],packet)
        self.assertEqual(result['outcomes'][0]['status'],'unavailable')
        with self.assertRaises(ValueError):supplement_evidence(record,LABELS,packet,prepared['audit']['id_maps'],[
            dict(candidate_id='C999',kind='library_body',evidence_id='S1')])


class SupplementLoopTests(unittest.TestCase):
    def run_loop(self,*,always_missing=False,unknown=False,rounds=2,bad_first=False,**kwargs):
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        from tests.evidence.model.test_evidence_groups import Tokenizer
        tok=Tokenizer();calls=[];snapshots=[]
        def remote(url,payload,timeout):
            self.assertEqual(snapshots[-1]['ledger'][-1]['status'],'pending')
            calls.append(copy.deepcopy(payload));p=expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
            c=p['candidates'][0];s=next(f for f in p['evidence'] if f['kind']=='library_summary')
            operations=[f for f in p['evidence'] if f['kind']=='operation' and f['function_id']==s['function_id']]
            missing=always_missing or not operations
            check=dict(evidence=[s['id']],reason='Inspect related library',verdict='insufficient' if missing else 'refuted',
                missing=[dict(kind='library_body',evidence_id=s['id'])] if missing else [])
            value=dict(checks={c['id']:check},prediction=None if missing else dict(label='no_target',evidence=[s['id']],location=[]))
            if bad_first and len(calls)==1:value['checks'][c['id']]['missing'][0]['kind']='SOURCE_CANARY'
            return dict(model='fixed14B',usage=None if unknown and len(calls)>1 else
                dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze_evidence(library_record(),tok,'fixed14B','http://unused/v1',labels=LABELS,
            max_supplement_rounds=rounds,transport=remote,on_progress=snapshots.append,**kwargs)
        return row,calls

    def test_insufficient_adds_local_facts_then_rechecks_to_refutation(self):
        row,calls=self.run_loop()
        self.assertEqual(row['status'],'ok');self.assertEqual(len(calls),2)
        self.assertEqual(row['prediction']['label'],'no_target')
        self.assertEqual(row['ledger'][1]['phase'],'supplement_evidence')
        self.assertEqual(row['usage']['output_tokens'],200)
        self.assertEqual(len(row['evidence_versions']),2)
        self.assertEqual(row['checks'][0]['verdict'],'refuted')
        self.assertNotIn('SOURCE_CANARY',json.dumps(calls))
        self.assertNotIn('TRUTH_CANARY',json.dumps(calls))

    def test_repeat_no_new_fact_stops_without_third_call(self):
        row,calls=self.run_loop(always_missing=True)
        self.assertEqual(row['status'],'incomplete');self.assertEqual(len(calls),2)
        self.assertEqual(row['reason'],'supplement_no_new_facts')

    def test_runtime_publishes_candidate_diagnostics_without_extra_calls(self):
        row,calls=self.run_loop(always_missing=True)
        self.assertEqual(len(calls),2)
        self.assertEqual(row['usage']['output_tokens'],200)
        diagnostics=row.get('candidate_diagnostics')
        self.assertIsNotNone(diagnostics)
        self.assertEqual(diagnostics[0]['stop_reasons'],['supplement_no_new_facts'])
        self.assertEqual(diagnostics[0]['verdict'],'insufficient')
        self.assertEqual([h['provider_status'] for h in diagnostics[0]['history']],['added','no_new_facts'])

    def test_zero_round_limit_is_explicit_and_unknown_usage_stops(self):
        row,calls=self.run_loop(rounds=0)
        self.assertEqual(row['reason'],'supplement_round_limit');self.assertEqual(len(calls),1)
        row,calls=self.run_loop(unknown=True)
        self.assertEqual(row['status'],'failed');self.assertEqual(len(calls),2)
        self.assertIsNone(row['usage']);self.assertEqual(row['checks'][0]['verdict'],'insufficient')

    def test_budget_exhaustion_preserves_initial_checks_and_never_calls_supplement(self):
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from tests.evidence.model.test_evidence_groups import Tokenizer
        dry=analyze_evidence(library_record(),Tokenizer(),'fixed14B','http://unused/v1',labels=LABELS,dry_run=True)
        row,calls=self.run_loop(total_budget=dry['request_plan']['required_tokens'])
        self.assertEqual(row['reason'],'supplement_budget_or_context_exhausted')
        self.assertEqual(len(calls),1);self.assertEqual(row['checks'][0]['verdict'],'insufficient')
        self.assertIsNone(row['prediction']);self.assertEqual(row['usage']['output_tokens'],100)

    def test_protocol_repair_is_distinct_from_supplement(self):
        row,calls=self.run_loop(bad_first=True)
        self.assertEqual(row['status'],'ok');self.assertEqual(len(calls),3)
        self.assertEqual([e['phase'] for e in row['ledger']],['joint_evidence','joint_correction','supplement_evidence'])
        self.assertEqual(len(row['supplements']),1)
        self.assertNotIn('SOURCE_CANARY',json.dumps(calls))

    def test_boundary_rejects_forged_review_status_with_recomputed_diagnostics(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        row,_=self.run_loop(always_missing=True)
        runner.validate_model_boundary(row,LABELS,record=library_record())
        self.assertEqual(row['candidate_diagnostics'][0]['reviewed_evidence_version'],1)
        row['supplements'][0]['status']='transport failed'
        row['candidate_diagnostics']=candidate_diagnostics(row)
        with self.assertRaisesRegex(ValueError,'review|status'):
            runner.validate_model_boundary(row,LABELS,record=library_record())

    def test_boundary_rederives_terminal_provider_outcomes_even_if_status_matches(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        row,_=self.run_loop(always_missing=True)
        row['supplements'][-1]['outcomes'][0]['status']='unavailable'
        row['supplements'][-1]['status']='supplement_unavailable'
        row['candidate_diagnostics']=candidate_diagnostics(row)
        with self.assertRaisesRegex(ValueError,'Supplement|supplement'):
            runner.validate_model_boundary(row,LABELS,record=library_record())

    def test_boundary_rejects_terminal_budget_relabeling_with_forged_provider_outcome(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        row,_=self.run_loop(always_missing=True)
        row['supplements'][-1]['status']='supplement_budget_or_context_exhausted'
        row['supplements'][-1]['outcomes'][0]['status']='unavailable'
        row['candidate_diagnostics']=candidate_diagnostics(row)
        with self.assertRaisesRegex(ValueError,'supplement|Supplement'):
            runner.validate_model_boundary(row,LABELS,record=library_record())

    def test_round_limit_cannot_claim_provider_observations(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        row,_=self.run_loop(rounds=0)
        row['supplements'][-1]['outcomes']=[dict(row['supplements'][-1]['requests'][0],status='unavailable',added_evidence_ids=[])]
        row['candidate_diagnostics']=candidate_diagnostics(row)
        with self.assertRaisesRegex(ValueError,'round|Round'):
            runner.validate_model_boundary(row,LABELS,record=library_record())

    def test_boundary_preserves_mixed_terminal_candidate_outcomes(self):
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        from tests.evidence.model.test_evidence_groups import Tokenizer
        from tests.experiments.test_smartbugs_evidence_runner import runner
        tok=Tokenizer();record=library_record(2)
        def remote(url,payload,timeout):
            packet=expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
            summary=next(f['id'] for f in packet['evidence'] if f['kind']=='library_summary')
            checks={}
            for i,c in enumerate(packet['candidates']):
                report=next(k for k in c['evidence_ids'] if k.startswith('R'))
                checks[c['id']]=dict(verdict='insufficient',evidence=[summary],reason='Inspect related facts',
                    missing=[dict(kind='library_body',evidence_id=summary)] if i==0 else [dict(kind='source_location',evidence_id=report)])
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(dict(checks=checks,prediction=None))))])
        row=analyze_evidence(record,tok,'fixed14B','http://unused/v1',labels=LABELS,transport=remote)
        runner.validate_model_boundary(row,LABELS,record=record)
        self.assertEqual([d['stop_reasons'] for d in row['candidate_diagnostics']],
            [['supplement_no_new_facts'],['supplement_unavailable']])
        legacy=copy.deepcopy(row);legacy.pop('candidate_diagnostics')
        runner.validate_model_boundary(legacy,LABELS,record=record)

    def test_boundary_checks_terminal_aggregate_status(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        row,_=self.run_loop(always_missing=True)
        row['supplements'][-1]['outcomes'][0]['status']='unavailable'
        row['candidate_diagnostics']=candidate_diagnostics(row)
        with self.assertRaises(ValueError):runner.validate_model_boundary(row,LABELS)

    def test_runner_checks_exact_supplement_versions_and_envelopes(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        row,_=self.run_loop()
        runner.validate_model_boundary(row,LABELS,record=library_record())
        bad=copy.deepcopy(row)
        bad['evidence_versions'][1]['packet']['evidence'][0]['visibility']='private'
        with self.assertRaises(ValueError):runner.validate_model_boundary(bad,LABELS,record=library_record())
        bad=copy.deepcopy(row);bad['ledger'][1]['evidence_version']=0
        with self.assertRaises(ValueError):runner.validate_model_boundary(bad,LABELS,record=library_record())

    def test_runner_rejects_supplement_without_actual_model_request_or_forged_final_registry(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        row,_=self.run_loop()
        bad=copy.deepcopy(row)
        first=bad['ledger'][0]['response']['choices'][0]['message']
        value=json.loads(first['content']);value['checks']['C1'].update(verdict='refuted',missing=[])
        value['prediction']=dict(label='no_target',evidence=value['checks']['C1']['evidence'],location=[])
        first['content']=json.dumps(value)
        with self.assertRaises(ValueError):runner.validate_model_boundary(bad,LABELS,record=library_record())
        bad=copy.deepcopy(row);bad['supplements']=[]
        with self.assertRaises(ValueError):runner.validate_model_boundary(bad,LABELS,record=library_record())
        bad=copy.deepcopy(row);bad['checks'][0]['verdict']='supported'
        with self.assertRaises(ValueError):runner.validate_model_boundary(bad,LABELS,record=library_record())


class SemanticControlTests(unittest.TestCase):
    def test_control_inputs_use_same_fresh_input_boundary_as_runtime(self):
        from scripts.analysis.validate_evidence_controls import controls
        from scripts.experiments.run_paired_experiment import inference_input
        records,_=controls()
        for record in records:
            self.assertEqual(inference_input(record)['source'],record['source'])

    def test_existing_citation_with_wrong_conclusion_fails_control(self):
        from scripts.analysis.validate_evidence_controls import assess_control
        row=dict(status='ok',prediction=dict(label='SWC-104',evidence=['O1'],location=['C1']),
                 checks=[dict(candidate_id='C1',verdict='supported',evidence=['O1'])])
        expected=dict(status='ok',label='no_target',verdict='refuted')
        self.assertFalse(assess_control(row,expected)['matched'])


if __name__=='__main__':unittest.main()
