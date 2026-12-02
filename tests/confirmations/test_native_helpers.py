"""Compiler-backed helper argument/return semantics and conservative escapes."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

from contract_evidence.confirmations.static_confirmation import analyze_source
from tests.evidence.model.test_evidence_packet import record,LABELS

ROOT=PROJECT_ROOT


class NativeHelperTests(unittest.TestCase):
    def analyze(self,body,helpers,*,source=None,max_steps=256):
        source=source or ('pragma solidity 0.4.24; contract C {function f(address a,bool b) public {'+body+'}'+helpers+'}')
        artifact=analyze_source(source,python=ROOT/'.venv-elsa/bin/python',
            solc=ROOT/'.local-runtime/solcx/solc-v0.4.24',max_steps=max_steps)
        self.assertEqual(artifact['status'],'ok',artifact)
        self.assertTrue(artifact['calls'])
        return source,artifact,artifact['calls'][0]

    def test_helper_results_not_arguments_determine_failure_check(self):
        body='bool ok=a.call("");require(valid(ok));'
        for implementation,expected in (
            ('return x;','all_failure_paths_revert'),
            ('return false;','all_failure_paths_revert'),
            ('return !x;','not_proven'),
            ('return true;','not_proven'),
            ('x=true;return x;','not_proven'),
        ):
            with self.subTest(implementation=implementation):
                _,_,call=self.analyze(body,'function valid(bool x) internal returns(bool){'+implementation+'}')
                self.assertEqual(call['status'],expected)

    def test_resolved_named_overloaded_and_nested_calls(self):
        cases=[
            ('require(valid({flag:ok,other:true}));','function valid(bool other,bool flag) private returns(bool){return flag;}'),
            ('require(valid(ok));','function valid(bool x) internal returns(bool){return next(x);}function next(bool y) private returns(bool){return y;}'),
            ('require(valid(ok));','function valid(uint x) internal returns(bool){return true;}function valid(bool x) internal returns(bool){return x;}'),
        ]
        for check,helpers in cases:
            with self.subTest(check=check,helpers=helpers):
                self.assertEqual(self.analyze('bool ok=a.call("");'+check,helpers)[2]['status'],'all_failure_paths_revert')

    def test_branch_returns_default_returns_and_void_abort(self):
        cases=[
            ('require(valid(ok,b));','function valid(bool x,bool b) internal returns(bool){if(b){return x;}return false;}','all_failure_paths_revert'),
            ('require(valid(ok,b));','function valid(bool x,bool b) internal returns(bool){if(b){return true;}return x;}','not_proven'),
            ('require(valid(ok));','function valid(bool x) internal returns(bool r){r=x;}','all_failure_paths_revert'),
            ('require(valid(ok));','function valid(bool x) internal returns(bool r){}','all_failure_paths_revert'),
            ('ensure(ok);','function ensure(bool x) internal {require(x);}','all_failure_paths_revert'),
            ('ensure(ok);','function ensure(bool x) internal {return;require(x);}','not_proven'),
        ]
        for check,helpers,expected in cases:
            with self.subTest(check=check,helpers=helpers):
                self.assertEqual(self.analyze('bool ok=a.call("");'+check,helpers)[2]['status'],expected)

    def test_return_resumes_caller_and_does_not_overwrite_callers_local(self):
        helpers='function valid(bool x) internal returns(bool){x=true;return x;}'
        self.assertEqual(self.analyze('bool ok=a.call("");valid(ok);require(ok);',helpers)[2]['status'],'all_failure_paths_revert')
        self.assertEqual(self.analyze('bool ok=a.call("");ok=valid(ok);require(ok);',helpers)[2]['status'],'not_proven')
        self.assertEqual(self.analyze('bool ok=a.call("");if(valid(ok)){return;}require(ok);',helpers)[2]['status'],'not_proven')

    def test_unsupported_effects_recursion_modifiers_and_dynamic_calls_stay_unknown(self):
        cases=[
            ('require(valid(ok));','function valid(bool x) internal returns(bool){return valid(x);}'),
            ('require(valid(ok));','bool flag;function valid(bool x) internal returns(bool){flag=x;return x;}'),
            ('require(valid(ok));','function valid(bool x) internal returns(bool){while(x){x=!x;}return x;}'),
            ('require(valid(ok));','modifier skip(){if(false){_;}}function valid(bool x) internal skip returns(bool){return x;}'),
            ('function(bool) internal returns(bool) fn=valid;require(fn(ok));','function valid(bool x) internal returns(bool){return x;}'),
            ('require(valid(ok,a));','function valid(bool x,address a) internal returns(bool){a.call("x");return x;}'),
        ]
        for check,helpers in cases:
            with self.subTest(check=check,helpers=helpers):
                self.assertEqual(self.analyze('bool ok=a.call("");'+check,helpers)[2]['status'],'unknown')

    def test_inheritance_dispatch_never_uses_base_helper_as_universal_proof(self):
        source='pragma solidity 0.4.24;contract B {function f(address a) public{bool ok=a.call("");require(valid(ok));}function valid(bool x) internal returns(bool){return false;}}contract C is B {function valid(bool x) internal returns(bool){return true;}}'
        self.assertEqual(self.analyze('','',source=source)[2]['status'],'unknown')

    def test_call_depth_and_shared_work_budget_stop_conservatively(self):
        helper='function valid(bool x) internal returns(bool){return x;}'
        self.assertEqual(self.analyze('bool ok=a.call("");require(valid(ok));',helper,max_steps=2)[2]['status'],'unknown')
        helpers=''.join('function h'+str(i)+'(bool x) internal returns(bool){return '+('h'+str(i+1)+'(x)' if i<10 else 'x')+';}' for i in range(11))
        self.assertEqual(self.analyze('bool ok=a.call("");require(h0(ok));',helpers)[2]['status'],'unknown')

    def test_known_helper_predicate_is_compact_and_no_longer_a_missing_callee(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,gap_options,render,instruction
        source,artifact,call=self.analyze('bool ok=a.call("");require(valid(ok));',
            'function valid(bool x) internal returns(bool){return true;}')
        p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=artifact),LABELS)['packet']
        op=next(f for f in p['evidence'] if 'failure_check' in f)
        self.assertTrue(op['failure_check'].get('predicate_values'))
        rows=op['failure_check']['predicate_values']
        self.assertEqual(rows,[dict(guard_id='G1',condition_values=[True])])
        self.assertFalse(any(g['kind']=='call_target' for g in gap_options(p,p['candidates'][0])))
        encoded=json.dumps(render(p,LABELS,instruction(p)))
        for private in ('pragma solidity','PRIVATE_','helper_calls','argument_values','predicate_observations','source_sha256'):
            self.assertNotIn(private,encoded)
        # Prefix observations from an incomplete analysis cannot erase a gap.
        op['failure_check']['status']='unknown'
        self.assertTrue(any(g['kind']=='call_target' for g in gap_options(p,p['candidates'][0])))

    def test_unknown_predicate_value_does_not_remove_decisive_gap(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,gap_options
        source,artifact,_=self.analyze('bool ok=a.call("");require(valid(ok,b));',
            'function valid(bool x,bool b) internal returns(bool){return b;}')
        p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=artifact),LABELS)['packet']
        self.assertTrue(any(g['kind']=='call_target' for g in gap_options(p,p['candidates'][0])))
        op=next(f for f in p['evidence'] if 'failure_check' in f)
        self.assertEqual(op['failure_check']['predicate_values'][0]['condition_values'],[None])

    def test_helper_observations_survive_real_context_expansion(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,supplement_evidence
        source,artifact,_=self.analyze('require(ready);bool ok=a.call("");require(valid(ok));',
            'bool ready;function set() public{ready=true;}function valid(bool x) internal returns(bool){return x;}')
        r=record(source,[('SWC-104','a.call("")')],static_confirmation=artifact)
        p=prepare_evidence(r,LABELS);packet=p['packet'];candidate=packet['candidates'][0]
        self.assertTrue(candidate['deferred_evidence_ids'])
        original=copy.deepcopy(next(f for f in packet['evidence'] if 'failure_check' in f))
        result=supplement_evidence(r,LABELS,packet,p['audit']['id_maps'],
            [dict(candidate_id=candidate['id'],kind='candidate_context',evidence_id='R1')])
        self.assertEqual(original,next(f for f in result['packet']['evidence'] if f['id']==original['id']))
        self.assertFalse(result['packet']['candidates'][0]['deferred_evidence_ids'])

    def test_malformed_predicate_coordinates_and_values_do_not_add_facts(self):
        from contract_evidence.confirmations.static_confirmation import seal
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence
        from contract_evidence.evidence.model.evidence_packet import validate_packet
        source,artifact,_=self.analyze('bool ok=a.call("");require(valid(ok));',
            'function valid(bool x) internal returns(bool){return x;}')
        shifted=copy.deepcopy(artifact);shifted['calls'][0]['predicate_observations'][0]['start']+=1
        p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=seal(shifted)),LABELS)['packet']
        self.assertFalse(next(f for f in p['evidence'] if 'failure_check' in f)['failure_check'].get('predicate_values'))
        p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=artifact),LABELS)['packet']
        op=next(f for f in p['evidence'] if 'failure_check' in f)
        op['failure_check']['predicate_values']=[dict(guard_id='O1',condition_values=[True])]
        with self.assertRaises(ValueError):validate_packet(p)
        op['failure_check']['predicate_values']=[dict(guard_id='G1',condition_values=[1])]
        with self.assertRaises(ValueError):validate_packet(p)

    def test_real_experiment_entry_preserves_native_artifact_without_metadata_leak(self):
        from scripts.experiments.run_smartbugs_evidence import call_evidence,validate_model_boundary
        from tests.experiments.test_smartbugs_evidence_runner import CountingTokenizer,configuration
        source,artifact,_=self.analyze('bool ok=a.call("");require(valid(ok));',
            'function valid(bool x) internal returns(bool){return false;}')
        r=record(source,[('SWC-104','a.call("")')],static_confirmation=artifact,
            upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)),
            truth='PRIVATE_TRUTH',prediction={'label':'PRIVATE_PREDICTION'})
        original=copy.deepcopy(r)
        config=configuration();config.update(execution_steps=True,reasoning_method='grounded_evidence_v2')
        row=call_evidence(r,LABELS,CountingTokenizer(),config,dry_run=True)
        validate_model_boundary(row,LABELS,record=r)
        self.assertEqual(row['calls'],0)
        self.assertTrue(any(f.get('failure_check',{}).get('status')=='all_failure_paths_revert'
                            for f in row['evidence_packet']['evidence']))
        self.assertNotIn('PRIVATE_',json.dumps(row['messages']))
        self.assertEqual(r,original)

    def test_empty_proofs_do_not_emit_an_authoritative_proof_field_or_instruction(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,render,instruction
        source,artifact,_=self.analyze('bool ok=a.call("");require(valid(ok));',
            'function valid(bool x) internal returns(bool){return true;}')
        p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=artifact),LABELS)['packet']
        messages=render(p,LABELS,instruction(p));cards=json.loads(messages[1]['content'])['reasoning_cards']
        self.assertNotIn('blocking_proofs',cards[0]['constraints'])
        self.assertNotIn('When present, protection_status is blocks',messages[0]['content'])
        self.assertNotIn('blocking_proofs',instruction(p))

    def test_non_target_candidates_are_identical_with_or_without_artifact(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,render,instruction
        source,artifact,_=self.analyze('bool ok=a.call("");require(ok);','')
        for category in ('SWC-107','SWC-101'):
            r=record(source,[(category,'a.call("")')]);plain=prepare_evidence(r,LABELS)['packet']
            enriched=prepare_evidence(dict(r,static_confirmation=artifact),LABELS)['packet']
            self.assertEqual(enriched,plain)
            self.assertEqual(render(enriched,LABELS,instruction(enriched)),render(plain,LABELS,instruction(plain)))
            self.assertNotIn('blocking_proofs',instruction(enriched))

    def test_nonempty_proof_guidance_is_scoped_to_its_candidate(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,render,instruction
        source,artifact,_=self.analyze('bool ok=a.call("");require(valid(ok));',
            'function valid(bool x) internal returns(bool){return false;}')
        p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=artifact),LABELS)['packet']
        cards=json.loads(render(p,LABELS,instruction(p))[1]['content'])['reasoning_cards']
        self.assertTrue(cards[0]['constraints']['blocking_proofs'])
        self.assertIn('nonempty blocking_proofs',instruction(p))


if __name__=='__main__':unittest.main()
