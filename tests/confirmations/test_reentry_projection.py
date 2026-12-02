from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

from contract_evidence.confirmations.reentry_confirmation import analyze_source
from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,render,instruction,parse_checks,supplement_evidence
from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.evidence.model.evidence_packet import validate_packet
from contract_evidence.confirmations.static_confirmation import seal
from tests.evidence.model.test_evidence_packet import record,LABELS
from tests.verification.execution.test_reentry_claims import blocked,unresolved

ROOT=PROJECT_ROOT
CALL='msg.sender.call.value(a)("")'
SOURCE='pragma solidity 0.4.26;contract C{mapping(address=>uint) m;function f(uint a) public{require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';}}'


class ReentryProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native=analyze_source(SOURCE,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.26')
        assert cls.native['status']=='ok',cls.native

    def item(self,artifact=None,category='SWC-107',quote=CALL):
        return record(SOURCE,[(category,quote)],reentry_confirmation=artifact or self.native,
                      upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)))

    def test_exact_protection_reaches_real_inference_entry_without_source(self):
        from scripts.experiments.run_smartbugs_evidence import call_evidence,validate_model_boundary
        from tests.evidence.model.test_evidence_groups import Tokenizer
        item=self.item();p=prepare_evidence(item,LABELS)['packet']
        rules=constraints(p,p['candidates'][0]);proof=rules.get('reentry_check_evaluations',[])
        self.assertEqual(len(proof),1);self.assertEqual(proof[0]['scope'],'ether_repeat_withdrawal')
        self.assertFalse(rules['blocking_proofs'])
        messages=render(p,LABELS,instruction(p));raw=json.dumps(messages)
        for forbidden in ('source_sha256','entry_points','start','length','witness','dependency_sha256'):
            self.assertNotIn('"'+forbidden+'"',raw)
        self.assertNotIn(SOURCE,raw)
        config=dict(model='fixed',api_base='http://unused/v1',total_budget=50000,context_window=98304,
                    max_output_tokens=4096,timeout=5,execution_steps=True,reasoning_method='grounded_evidence_v2')
        row=call_evidence(item,LABELS,Tokenizer(),config,dry_run=True)
        self.assertEqual(row['status'],'prepared');validate_model_boundary(row,LABELS,record=item)
        self.assertTrue(constraints(row['evidence_packet'],row['evidence_packet']['candidates'][0]).get('reentry_check_evaluations'))

    def test_wrong_category_guard_or_broad_snippet_does_not_borrow_proof(self):
        for item in (self.item(category='SWC-104'),self.item(quote='require(m[msg.sender]>=a)'),
                     self.item(quote='m[msg.sender]-=a;'+CALL+';')):
            p=prepare_evidence(item,LABELS)['packet']
            self.assertFalse(any(constraints(p,c).get('reentry_check_evaluations') for c in p['candidates']))

    def test_stale_shifted_duplicate_missing_witness_and_dependency_are_rejected(self):
        for mutate in [lambda a:a.update(source_sha256='0'*64),lambda a:a.update(worker_sha256='0'*64),
                       lambda a:a.update(dependency_sha256='0'*64),lambda a:a['calls'][0].update(start=0),
                       lambda a:a['calls'].extend(copy.deepcopy(a['calls'])),
                       lambda a:a['calls'][0].pop('witness',None)]:
            a=copy.deepcopy(self.native);mutate(a)
            p=prepare_evidence(self.item(artifact=seal(a)),LABELS)['packet']
            self.assertFalse(any('reentry_check' in f for f in p['evidence']))

    def test_proof_citation_and_supplement_preserve_protocol(self):
        item=self.item()
        # This case tests an unspecified positional hypothesis; the shared
        # source-leak fixture otherwise includes an unmodeled claim canary.
        item['evidence'][0].pop('description')
        prepared=prepare_evidence(item,LABELS);p=prepared['packet'];c=p['candidates'][0]
        proof=constraints(p,c).get('reentry_check_evaluations');self.assertTrue(proof)
        value=blocked(p)
        value['checks'][c['id']]['protection_evidence']=proof[0]['evidence_ids']
        self.assertEqual(parse_checks(json.dumps(value),p,LABELS)[1]['label'],'no_target')
        value['checks'][c['id']]['protection_evidence']=[]
        with self.assertRaises(ValueError):parse_checks(json.dumps(value),p,LABELS)
        self.assertEqual(supplement_evidence(item,LABELS,p,prepared['audit']['id_maps'],[])['packet'],p)

    def test_mixed_or_unbound_report_cannot_refute_whole_candidate(self):
        p=prepare_evidence(self.item(),LABELS)['packet'];c=p['candidates'][0]
        self.assertTrue(constraints(p,c).get('reentry_check_evaluations'))
        r=next(f for f in p['evidence'] if f['kind']=='report');r['direct_operation_ids']=[]
        self.assertFalse(constraints(p,c).get('reentry_check_evaluations'))
        r['direct_operation_ids']=list(r['operation_ids'])
        extra=next(f['id'] for f in p['evidence'] if f.get('operation')=='call')
        r['operation_ids'].append(extra);r['direct_operation_ids'].append(extra)
        self.assertFalse(constraints(p,c).get('reentry_check_evaluations'))

    def test_packet_rejects_unrestricted_or_falsely_typed_native_proof(self):
        p=prepare_evidence(self.item(),LABELS)['packet']
        facts=[f for f in p['evidence'] if 'reentry_check' in f];self.assertEqual(len(facts),1)
        facts[0]['reentry_check']['version'][0]=False
        with self.assertRaises(ValueError):validate_packet(p)
        facts[0]['reentry_check']['version'][0]=0;facts[0]['reentry_check']['source']=SOURCE
        with self.assertRaises(ValueError):validate_packet(p)

    def test_unknown_reentry_hypothesis_is_not_forced_to_refuted(self):
        item=self.item();item['evidence'][0]['description']='Read-only cross-contract reentrancy claim'
        item['evidence'][0]['detector']='read-only-reentrancy'
        p=prepare_evidence(item,LABELS)['packet'];c=p['candidates'][0]
        self.assertTrue(any('reentry_check' in f for f in p['evidence']))
        self.assertFalse(constraints(p,c)['blocking_proofs'])
        report=next(f for f in p['evidence'] if f['kind']=='report')
        self.assertEqual(report['reentry_scope_hint'],'unmodeled_claim')
        # Other subtypes remain unresolved rather than inheriting safety from
        # a repeat-withdrawal certificate or unsupported exploit assertions.
        self.assertIsNone(parse_checks(json.dumps(unresolved(p)),p,LABELS)[1])
        with self.assertRaises(ValueError):parse_checks(json.dumps(blocked(p)),p,LABELS)

    def test_real_runtime_mechanism_gap_stops_without_inventing_source_facts(self):
        from tests.evidence.runtime.test_evidence_grounded_runtime import GroundedRuntimeTests
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        item=self.item()
        row,calls=GroundedRuntimeTests.run_case(self,item,lambda data,n:unresolved(expand_packet(data['evidence'])),LABELS)
        self.assertEqual((row['status'],row['calls']),('incomplete',1))
        self.assertEqual(row['supplements'][0]['outcomes'][0]['status'],'unavailable')
        self.assertNotIn(SOURCE,json.dumps(calls))

    def test_scope_hint_records_extra_report_semantics_without_leaking_them(self):
        for key in ('description','detector','custom_claim'):
            item=self.item();item['evidence'][0].pop('description');item['evidence'][0][key]='PRIVATE semantic detail'
            p=prepare_evidence(item,LABELS)['packet'];report=next(f for f in p['evidence'] if f['kind']=='report')
            self.assertEqual(report['reentry_scope_hint'],'unmodeled_claim')
            self.assertNotIn('PRIVATE',json.dumps(render(p,LABELS,instruction(p))))

    def test_mechanism_gap_reveals_deferred_context_and_replays_immutably(self):
        from tests.evidence.runtime.test_evidence_grounded_runtime import GroundedRuntimeTests
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        source=json.loads((ROOT/'tests/fixtures/reentry_source_controls.json').read_text())[0]['source']
        artifact=analyze_source(source,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.26')
        item=record(source,[('SWC-107','msg.sender.call.value(_am)()')],reentry_confirmation=artifact,
                    upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)))
        item['evidence'][0].pop('description')
        def reply(data,n):
            p=expand_packet(data['evidence'])
            if n==1:
                self.assertTrue(p['candidates'][0]['deferred_evidence_ids'])
                return unresolved(p)
            self.assertFalse(p['candidates'][0]['deferred_evidence_ids'])
            return blocked(p)
        row,calls=GroundedRuntimeTests.run_case(self,item,reply,LABELS)
        self.assertEqual((row['status'],row['calls'],len(row['evidence_versions'])),('ok',2,2))
        self.assertEqual(row['prediction']['label'],'no_target')
        outcome=row['supplements'][0]['outcomes'][0]
        self.assertEqual((outcome['kind'],outcome['status']),('reentry_mechanism','added'))
        self.assertTrue(outcome['added_evidence_ids'])
        self.assertNotIn(source,json.dumps(calls))


if __name__=='__main__':unittest.main()
