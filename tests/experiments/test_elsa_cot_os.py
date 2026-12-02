from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from contract_evidence.baselines import elsa_original as elsa
from scripts.experiments import run_elsa_after as driver

ROOT = PROJECT_ROOT
THREE = ('mythril', 'slither', 'smartcheck')


class CotOsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for part in ['smartbugs_curated/LLM-assisted/CoT/GPT-3_5_turbo',
                     'ZKP_contract/LLM-assisted/CoT/GPT-3_5_turbo',
                     'smartbugs_curated/sol_process']:
            shutil.copytree(ROOT/'ELSA-main'/part, self.root/part)
        self.native = {}
        for tool in THREE:
            p=self.root/(tool+'.txt'); p.write_text('Native analysis output\n')
            self.native[tool]=dict(path=str(p),available=True,status='ok',filtered_sha256=driver.sha(p))
        p=self.root/'result/key_feature_extract/combine/c001.sol.txt';p.parent.mkdir(parents=True)
        p.write_text('FEATURE_SENTINEL: inspect arithmetic operation')
        self.feature=dict(path=str(p),sha256=driver.sha(p))
        self.record=dict(id='c001',source='// SECRET_TRUTH\ncontract Vault { function f() public {} }',
            truth='SECRET_LABEL',evidence=['SECRET_EVIDENCE'],
            compiler_ast=dict(ast=dict(nodeType='SourceUnit',nodes=[dict(name='Vault')])))
        self.requests=[]

    def run_cot(self, **kwargs):
        self.assertTrue(hasattr(elsa,'COT_OS'), 'CoT OS profile is not implemented')
        class Tokenizer:
            fingerprint='fixture'
            def count(self, messages):return 23
        args=dict(author_root=self.root,native_reports=self.native,tokenizer=Tokenizer(),
            model='fixture',api_base='http://unused',profile=elsa.COT_OS,feature_input=self.feature,
            transport=self.remote)
        args.update(kwargs)
        return elsa.analyze_original_report(self.record,**args)

    def remote(self,url,payload,timeout):
        self.requests.append(copy.deepcopy(payload))
        n=len(self.requests)
        content='STRUCTURE_SENTINEL' if n==1 else ('INSPIRATION_SENTINEL' if (n-2)%3==0 else 'SWC-107: Vulnerability line: 2')
        return dict(model=payload['model'],usage=dict(prompt_tokens=23,completion_tokens=10),
            choices=[dict(finish_reason='stop',message=dict(content=content))])

    def test_real_cot_three_stages_chained_and_all_calls_accounted(self):
        row=self.run_cot()
        self.assertEqual(row['status'],'ok')
        self.assertEqual(row['calls'],28)
        self.assertEqual(row['usage'],dict(input_tokens=644,output_tokens=280))
        self.assertEqual([f['category'] for f in row['findings']],['SWC-107'])
        self.assertEqual([len(row['tools'][t]['responses']) for t in THREE],[9]*3)
        self.assertEqual(row['wi3_winner'],'SWC-107')
        self.assertIn('FEATURE_SENTINEL',self.requests[1]['messages'][0]['content'])
        self.assertIn('INSPIRATION_SENTINEL',self.requests[2]['messages'][0]['content'])
        self.assertIn('Discovered vulnerabilities: SWC-107',self.requests[3]['messages'][0]['content'])
        self.assertEqual([x['phase'] for x in row['ledger'][1:4]],
                         ['elsa_cot_inspiration','elsa_cot_analysis','elsa_cot_simulation'])
        for secret in ['SECRET_LABEL','SECRET_EVIDENCE','SECRET_TRUTH']:
            self.assertNotIn(secret,json.dumps(self.requests))

    def test_feature_change_rejected_before_summary_call(self):
        Path(self.feature['path']).write_text('tampered')
        row=self.run_cot()
        self.assertEqual(row['status'],'failed');self.assertEqual(row['calls'],0)
        self.assertIn('feature_integrity',row['reason'])

    def test_long_source_uses_original_cot_basename(self):
        self.record['source']='contract Vault {'+' uint x; '*1600+'}'
        p=self.root/'datasets/smartbugs_curated_compress/c001.sol';p.parent.mkdir(parents=True)
        p.write_text('contract CompressedVault {}')
        row=self.run_cot()
        self.assertEqual(row['status'],'ok')
        self.assertIn('CompressedVault',json.dumps(self.requests[1]))
        self.assertIn('FEATURE_SENTINEL',json.dumps(self.requests[1]))

    def select(self,states):
        self.assertTrue(hasattr(elsa,'select_fixed_experts'),'Fixed expert selector missing')
        return elsa.select_fixed_experts(states)

    def test_family_projection_precedes_expert_selection_and_multilabel_union(self):
        result=self.select(dict(mythril=dict(status='ok',winner=['SWC-106']),
            slither=dict(status='ok',winner=['SWC-999']),smartcheck=dict(status='ok',winner=['SWC-104'])))
        self.assertEqual({x['category'] for x in result['findings']},{'SWC-106','benchmark_other','SWC-104'})
        self.assertEqual(result['unassessed_families'],[])

    def test_missing_expert_does_not_fallback_to_other_tool_winner(self):
        result=self.select(dict(mythril=dict(status='unavailable',winner=None),
            slither=dict(status='ok',winner=['SWC-101']),smartcheck=dict(status='ok',winner=['SWC-104'])))
        self.assertEqual([x['category'] for x in result['findings']],['SWC-104'])
        self.assertEqual(set(result['unassessed_families']),{'arithmetic','access_control','front_running'})

    def test_unmapped_valid_swc_is_reported_and_malformed_is_not_negative(self):
        result=self.select(dict(mythril=dict(status='ok',winner=['SWC-998']),
            slither=dict(status='ok',winner=['NOT_A_SWC']),smartcheck=dict(status='ok',winner=[])))
        self.assertEqual([x['category'] for x in result['findings']],['SWC-998'])
        self.assertTrue(result['unsupported_winners']);self.assertTrue(result['invalid_winners'])
        self.assertIn('reentrancy',result['unassessed_families'])

    def test_partial_experts_retain_findings_but_status_incomplete(self):
        self.native['mythril']['available']=False
        row=self.run_cot()
        self.assertEqual(row['status'],'incomplete')
        self.assertEqual(row['findings'][0]['category'],'SWC-107')
        self.assertEqual(row['calls'],19)
        self.assertIn('arithmetic',row['os_selection']['unassessed_families'])

    def test_author_wi3_float_rule_is_used(self):
        runtime=elsa.AuthorRuntime(self.root)
        self.assertTrue(hasattr(runtime,'winner3'),'Author WI3 boundary missing')
        self.assertEqual(runtime.winner3(dict(mythril=['SWC-101'],slither=['SWC-107'],smartcheck=['SWC-107'])),'SWC-107')

    def test_isolated_author_features_use_only_neutral_sources(self):
        self.assertTrue(hasattr(driver,'prepare_features'),'Original feature preparation missing')
        out=self.root/'experiment';out.mkdir()
        inputs=driver.prepare_features(out,ROOT/'ELSA-main',[dict(id='c001',source='pragma solidity ^0.4.24; contract Vault { uint x; }')],sys.executable)
        self.assertEqual(set(inputs),{'c001'})
        self.assertTrue(Path(inputs['c001']['path']).name=='c001.sol.txt')
        self.assertEqual(driver.sha(inputs['c001']['path']),inputs['c001']['sha256'])
        self.assertEqual(len(list((out/'feature-runtime/datasets/smartbugs_curated').glob('*.sol'))),1)

    def test_completed_predecessor_does_not_require_live_pid(self):
        self.assertTrue(hasattr(driver,'predecessor_state'),'Completed predecessor preparation missing')
        pred=self.root/'predecessor';pred.mkdir()
        driver.save(pred/'progress.json',dict(state='completed',finished=143,total=143))
        driver.save(pred/'lifecycle.json',dict(state='completed'))
        states,completed=driver.predecessor_state(pred,143)
        self.assertTrue(completed);self.assertEqual(states,{})

    def test_cot_native_stage_uses_only_three_tools(self):
        out=self.root/'native-experiment';out.mkdir()
        driver.save(out/'external-runtime.json',dict(files={}))
        called=[]
        def collect(out,config,record,tool):
            called.append(tool)
            return dict(id=record['id'],tool=tool,status='failed')
        with patch.object(driver,'collect_native',side_effect=collect),patch.object(driver.subprocess,'run'):
            reports=driver.prepare_native(out,dict(tools=list(THREE),native_workers=1,python=sys.executable,
                compiler_hashes={}),[dict(id='c001')])
        self.assertEqual(called,list(THREE));self.assertEqual(set(reports['c001']),set(THREE))

    def test_derived_wi3_and_tool_reports_keep_failed_samples_and_shared_cost(self):
        self.assertTrue(hasattr(driver,'derived_reports'),'Derived comparisons missing')
        common=dict(calls=3,usage=dict(input_tokens=23,output_tokens=10),
            upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)))
        rows=[dict(common,id='c001',status='incomplete',findings=[],wi3_winner='SWC-101',tools=dict(
            mythril=dict(status='ok',winner=['SWC-101']),slither=dict(status='unavailable',winner=None),
            smartcheck=dict(status='ok',winner=[]))),
            dict(common,id='c002',status='failed',findings=[],wi3_winner=None,tools=dict(
            mythril=dict(status='pending',winner=None),slither=dict(status='unavailable',winner=None),
            smartcheck=dict(status='pending',winner=None)))]
        records=[dict(id='c001',truth='SWC-101'),dict(id='c002',truth='SWC-101')]
        reports=driver.derived_reports(records,rows,{'SWC-101':'arithmetic'},'smartbugs-elsa-legacy-union-v1')
        self.assertEqual(set(reports),{'wi3','mythril','slither','smartcheck'})
        for arm in ('wi3','mythril'):
            self.assertEqual(reports[arm]['samples'],2)
            self.assertEqual(reports[arm]['family_metrics']['contract_metrics']['counts'],dict(TP=1,FP=0,FN=1))
        self.assertEqual(reports['slither']['family_metrics']['contract_metrics']['counts'],dict(TP=0,FP=0,FN=2))
        self.assertEqual(reports['wi3']['family_metrics']['non_ok_samples'],2)

    def test_transport_failure_keeps_completed_expert_findings(self):
        def transport(url,payload,timeout):
            if len(self.requests)==10:raise OSError('simulation connection failed')
            response=self.remote(url,payload,timeout)
            if len(self.requests)>1 and (len(self.requests)-2)%3!=0:
                response['choices'][0]['message']['content']='SWC-101: Vulnerability line: 2'
            return response
        row=self.run_cot(transport=transport)
        self.assertEqual(row['status'],'failed')
        self.assertEqual(row['calls'],11)
        self.assertIsNone(row['usage'])
        self.assertEqual([f['category'] for f in row['findings']],['SWC-101'])
        self.assertIn('reentrancy',row['os_selection']['unassessed_families'])

    def test_unicode_swc_digits_cannot_crash_final_evaluation(self):
        def unicode_response(url,payload,timeout):
            response=self.remote(url,payload,timeout)
            if len(self.requests)>1:
                response['choices'][0]['message']['content']='SWC-١٠١: Vulnerability line: 2'
            return response
        row=self.run_cot(transport=unicode_response)
        self.assertEqual(row['status'],'incomplete')
        self.assertEqual(row['findings'],[])
        self.assertIsNone(row['wi3_winner'])
        self.assertEqual(len(row['os_selection']['invalid_winners']),3)
        report=driver.score_original([dict(id='c001',truth='SWC-101')],[row],
            {'SWC-101':'arithmetic'},'smartbugs-elsa-legacy-union-v1')
        self.assertEqual(report['family_metrics']['contract_metrics']['counts'],dict(TP=0,FP=0,FN=1))

    def test_derived_reports_preserve_known_partial_token_usage(self):
        row=dict(id='c001',status='failed',calls=2,usage=None,findings=[],wi3_winner=None,
            upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)),
            ledger=[dict(usage=dict(input_tokens=20,output_tokens=10)),dict(usage=None)],
            tools={t:dict(status='pending',winner=None) for t in THREE})
        reports=driver.derived_reports([dict(id='c001',truth='SWC-101')],[row],
            {'SWC-101':'arithmetic'},'smartbugs-elsa-legacy-union-v1')
        self.assertEqual(reports['wi3']['ledger_known_partial_cost']['known_tokens'],30)
        self.assertIsNone(reports['wi3']['all_calls_total_tokens'])
