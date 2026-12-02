"""Real compiler/Slither checks and the source-free artifact boundary."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

ROOT = PROJECT_ROOT
from tests.evidence.model.test_evidence_packet import record, LABELS


class NativeConfirmationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from contract_evidence.confirmations.static_confirmation import analyze_source
        cls.analyze = staticmethod(analyze_source)

    def run_body(self, body, extra='', version='0.4.24', **kwargs):
        source = 'pragma solidity '+version+'; contract C {function f(address a, bool b) public {'+body+'}'+extra+'}'
        result = self.analyze(source, python=ROOT/'.venv-elsa/bin/python',
                              solc=ROOT/'.local-runtime/solcx'/('solc-v'+version), **kwargs)
        self.assertEqual(result['status'], 'ok', result)
        calls = result['calls']
        self.assertTrue(calls)
        return source, result, calls[0]

    def test_actual_cfg_blocks_false_call_in_both_failure_check_forms(self):
        for body in ('bool ok=a.call(""); require(ok);',
                     'bool ok=a.call(""); if(!ok){revert();}',
                     'bool ok=a.call(""); assert(ok);',
                     'bool ok=a.call(""); if(b){require(ok);}else{revert();}'):
            with self.subTest(body=body):
                _,_,call = self.run_body(body)
                self.assertEqual(call['status'], 'all_failure_paths_revert')
                self.assertTrue(call['abort_nodes'])

    def test_wrong_overwritten_optional_and_early_checks_never_prove_safety(self):
        for body in ('bool ok=a.call(""); require(!ok);',
                     'bool ok=a.call(""); ok=true; require(ok);',
                     'bool ok=a.call(""); if(b){require(ok);}',
                     'bool ok=a.call(""); if(b){return;}require(ok);',
                     'bool ok=a.call(""); return; require(ok);',
                     'bool ok=a.call(""); if(b){ok=true;} require(ok);',
                     'a.call("");',
                     'bool ok=a.call(""); require(b);'):
            with self.subTest(body=body):
                self.assertNotEqual(self.run_body(body)[2]['status'], 'all_failure_paths_revert')

    def test_loop_dynamic_helper_assembly_and_state_result_are_unknown(self):
        for body,extra in [
            ('bool ok=a.call(""); while(b){b=!b;} require(ok);',''),
            ('bool ok=a.call(""); require(valid(ok));','function valid(bool x) internal returns(bool){return valid(x);}'),
            ('bool ok=a.call(""); assembly { stop() } require(ok);',''),
            ('stored=a.call(""); require(stored);','bool stored;'),
        ]:
            with self.subTest(body=body):
                self.assertEqual(self.run_body(body,extra)[2]['status'], 'unknown')

    def test_tuple_result_and_negated_failure_path(self):
        self.assertEqual(self.run_body('(bool ok,)=a.call(""); if(!ok){revert();}', version='0.5.17')[2]['status'], 'all_failure_paths_revert')

    def test_budget_and_compilation_failure_are_explicit(self):
        self.assertEqual(self.run_body('bool ok=a.call(""); require(ok);', max_steps=0)[2]['status'], 'unknown')
        result=self.analyze('not solidity',python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.24')
        self.assertEqual(result['status'],'failed')
        self.assertEqual(result['calls'],[])

    def test_source_and_exact_operation_bindings_and_no_source_leak(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,render,instruction
        from contract_evidence.verification.core.evidence_grounding import constraints
        source,artifact,_=self.run_body('bool ok=a.call(""); require(ok);')
        value=record(source,[('SWC-104','a.call("")')],static_confirmation=artifact)
        prepared=prepare_evidence(value,LABELS);p=prepared['packet']
        proofs=constraints(p,p['candidates'][0])['blocking_proofs']
        self.assertEqual(len(proofs),1)
        encoded=json.dumps(render(p,LABELS,instruction(p)))
        for private in ('pragma solidity','PRIVATE_','solc-v','source_sha256','abort_nodes'):
            self.assertNotIn(private,encoded)
        changed=copy.deepcopy(value);changed['source']+=' '
        changed['evidence']=record(changed['source'],[('SWC-104','a.call("")')])['evidence']
        p=prepare_evidence(changed,LABELS)['packet']
        self.assertFalse(constraints(p,p['candidates'][0])['blocking_proofs'])

    def test_resealed_stale_duplicate_malformed_artifacts_are_rejected(self):
        from contract_evidence.confirmations.static_confirmation import seal
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence
        source,artifact,_=self.run_body('bool ok=a.call(""); require(ok);')
        variants=[]
        stale=copy.deepcopy(artifact);stale['worker_sha256']='0'*64;variants.append(stale)
        duplicate=copy.deepcopy(artifact);duplicate['calls']*=2;variants.append(duplicate)
        missing=copy.deepcopy(artifact);missing['calls'][0]['abort_nodes']=[];variants.append(missing)
        shifted=copy.deepcopy(artifact);shifted['calls'][0]['start']+=1;variants.append(shifted)
        for artifact in variants:
            p=prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=seal(artifact)),LABELS)['packet']
            self.assertFalse(any('failure_check' in f for f in p['evidence']))

    def test_native_proofs_survive_context_supplement_and_unicode_offsets(self):
        from contract_evidence.confirmations.static_confirmation import analyze_source
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,supplement_evidence
        from contract_evidence.verification.core.evidence_grounding import constraints
        source='pragma solidity 0.4.24; /* 中文 */ contract C {function f(address a) public{bool ok=a.call("");require(ok);} function other(address a) public{a.call("");}}'
        artifact=analyze_source(source,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.24')
        value=record(source,[('SWC-104','bool ok=a.call("")')],static_confirmation=artifact)
        p=prepare_evidence(value,LABELS)
        self.assertTrue(constraints(p['packet'],p['packet']['candidates'][0])['blocking_proofs'])
        # Baseline reconstruction must agree with the original attached facts.
        changed=supplement_evidence(value,LABELS,p['packet'],p['audit']['id_maps'],[])
        self.assertEqual(p['packet'],changed['packet'])

    def test_new_native_worker_is_frozen_with_inference_code(self):
        from scripts.experiments.run_smartbugs_evidence import code_hashes
        self.assertIn('scripts/workers/slither_failure_worker.py',code_hashes())

    def test_fallback_report_to_different_call_cannot_inherit_its_proof(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence,response_format
        from contract_evidence.verification.core.evidence_grounding import constraints
        source='pragma solidity 0.4.24; contract C {function f(address a) public{unchecked(a);bool ok=a.call("");require(ok);}function unchecked(address a) internal{a.send(1);}}'
        artifact=self.analyze(source,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.24')
        for quote in ('unchecked(a)','require(ok)','unchecked(a);bool ok=a.call("");require(ok);'):
            value=record(source,[('SWC-104',quote)],static_confirmation=artifact)
            value['evidence'][0]['detector']='unchecked-lowlevel'
            p=prepare_evidence(value,LABELS)['packet']
            self.assertFalse(constraints(p,p['candidates'][0])['blocking_proofs'],quote)
            schema=response_format(p,LABELS)['json_schema']['schema']
            self.assertIn('supported',json.dumps(schema))
        value=record(source,[('SWC-104','a.call("")')],static_confirmation=artifact)
        value['evidence'][0].pop('quotes')
        value['evidence'][0]['function']='f'
        p=prepare_evidence(value,LABELS)['packet']
        self.assertFalse(any(constraints(p,c)['blocking_proofs'] for c in p['candidates']))


if __name__=='__main__':unittest.main()
