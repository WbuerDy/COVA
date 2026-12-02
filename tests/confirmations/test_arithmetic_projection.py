from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

from contract_evidence.confirmations.arithmetic_confirmation import analyze_source
from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence, render, instruction, parse_checks, supplement_evidence
from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.evidence.model.evidence_packet import validate_packet
from contract_evidence.confirmations.static_confirmation import seal
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_packet import record, LABELS

ROOT = PROJECT_ROOT
SAFE = 'pragma solidity 0.4.26; contract C {function f(uint x,uint y) public returns(uint){require(x>=y);return x-y;}}'
LIBRARY = 'pragma solidity 0.4.26; library L {function sub(uint x,uint y) internal returns(uint){require(x>=y);return x-y;}}contract C {function f(uint a,uint b) public returns(uint){return L.sub(a,b);}}'


class ArithmeticProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = {}
        for source in (SAFE, LIBRARY, LIBRARY.replace('require(x>=y);','')):
            artifact = analyze_source(source, python=ROOT/'.venv-elsa/bin/python', solc=ROOT/'.local-runtime/solcx/solc-v0.4.26')
            assert artifact['status']=='ok', artifact
            cls.artifacts[source] = artifact

    def item(self, source=SAFE, quote='x-y', artifact=None, category='SWC-101'):
        return record(source, [(category, quote)], arithmetic_confirmation=artifact or self.artifacts[source],
                      upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)))

    def test_exact_arithmetic_proof_is_anonymous_and_survives_real_runtime_entry(self):
        from scripts.experiments.run_smartbugs_evidence import call_evidence, validate_model_boundary
        from tests.evidence.model.test_evidence_groups import Tokenizer
        item=self.item();prepared=prepare_evidence(item,LABELS);p=prepared['packet']
        proofs=constraints(p,p['candidates'][0])['blocking_proofs']
        self.assertEqual(len(proofs),1)
        self.assertEqual(proofs[0]['rule'],'reported_arithmetic_in_range')
        messages=render(p,LABELS,instruction(p));encoded=json.dumps(messages)
        for private in ('pragma solidity','source_sha256','compiler_sha256','worker_sha256','queries','start','length'):
            self.assertNotIn('"'+private+'"',encoded)
        self.assertNotIn(SAFE,encoded)
        tok=Tokenizer();config=dict(model='fixed',api_base='http://unused/v1',total_budget=50000,context_window=98304,
            max_output_tokens=4096,timeout=5,execution_steps=True,reasoning_method='grounded_evidence_v2')
        row=call_evidence(item,LABELS,tok,config,dry_run=True)
        self.assertEqual(row['status'],'prepared')
        self.assertTrue(constraints(row['evidence_packet'],row['evidence_packet']['candidates'][0])['blocking_proofs'])
        validate_model_boundary(row,LABELS,record=item)

    def test_library_binding_is_exact_and_independent_of_proof_status(self):
        for source, count in [(LIBRARY,1),(LIBRARY.replace('require(x>=y);',''),0)]:
            item=self.item(source,'L.sub(a,b)')
            plain=copy.deepcopy(item);plain.pop('arithmetic_confirmation')
            original=prepare_evidence(plain,LABELS)['packet']
            self.assertFalse(next(f for f in original['evidence'] if f['kind']=='report')['operation_ids'])
            p=prepare_evidence(item,LABELS)['packet']
            report=next(f for f in p['evidence'] if f['kind']=='report')
            self.assertTrue(report['operation_ids'])
            self.assertEqual(report['operation_ids'],report['direct_operation_ids'])
            self.assertEqual(len(constraints(p,p['candidates'][0])['blocking_proofs']),count)

    def test_guard_quote_wrong_category_or_stale_artifact_cannot_inherit_proof(self):
        for item in [self.item(quote='require(x>=y)'),self.item(category='SWC-107'),
                     self.item(artifact=seal(dict(self.artifacts[SAFE],worker_sha256='0'*64))),
                     self.item(artifact=seal(dict(self.artifacts[SAFE],source_sha256='0'*64)))]:
            p=prepare_evidence(item,LABELS)['packet']
            self.assertFalse(any(constraints(p,c)['blocking_proofs'] for c in p['candidates']))
            self.assertFalse(any('arithmetic_check' in f for f in p['evidence']))

    def test_resealed_duplicate_shifted_and_unwitnessed_proofs_are_rejected(self):
        original=self.artifacts[SAFE]
        variants=[]
        a=copy.deepcopy(original);a['findings']*=2;variants.append(a)
        a=copy.deepcopy(original);a['findings'][0]['start']+=1;variants.append(a)
        a=copy.deepcopy(original);a['findings'][0]['queries']=0;variants.append(a)
        for artifact in variants:
            p=prepare_evidence(self.item(artifact=seal(artifact)),LABELS)['packet']
            self.assertFalse(any('arithmetic_check' in f for f in p['evidence']))

    def test_model_proof_citation_and_supplement_do_not_relax_existing_protocol(self):
        item=self.item();prepared=prepare_evidence(item,LABELS);p=prepared['packet'];c=p['candidates'][0]
        proof=constraints(p,c)['blocking_proofs']
        self.assertTrue(proof)
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks'][c['id']]['protection_evidence']=proof[0]['evidence_ids']
        self.assertEqual(parse_checks(json.dumps(value),p,LABELS)[1]['label'],'no_target')
        value['checks'][c['id']]['protection_evidence']=[]
        with self.assertRaises(ValueError):parse_checks(json.dumps(value),p,LABELS)
        new=supplement_evidence(item,LABELS,p,prepared['audit']['id_maps'],[])['packet']
        self.assertEqual(p,new)
        bad=copy.deepcopy(p);op=next(f for f in bad['evidence'] if 'arithmetic_check' in f)
        op['arithmetic_check']['raw_source']=SAFE
        with self.assertRaises(ValueError):validate_packet(bad)

    def test_existing_different_operation_binding_is_never_replaced_by_safe_call(self):
        # One report must not use proof for an unrelated site merely because
        # both sites are in the same source/function or share SWC101.
        item=self.item(quote='require(x>=y);return x-y;')
        p=prepare_evidence(item,LABELS)['packet']
        self.assertFalse(any(constraints(p,c)['blocking_proofs'] for c in p['candidates']))

    def test_safe_outer_operation_cannot_hide_unsafe_inner_arithmetic(self):
        source='pragma solidity 0.4.26;contract C{function f(uint x,uint y) public returns(uint){return (x-y)-0;}}'
        artifact=analyze_source(source,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.26')
        self.assertEqual(artifact['status'],'ok')
        self.assertIn('not_proven',[r['status'] for r in artifact['findings']])
        item=record(source,[('SWC-101','(x-y)-0')],arithmetic_confirmation=artifact)
        p=prepare_evidence(item,LABELS)['packet']
        self.assertFalse(any(constraints(p,c)['blocking_proofs'] for c in p['candidates']))

    def test_partial_and_unbound_candidates_cannot_use_an_operation_proof(self):
        p=prepare_evidence(self.item(),LABELS)['packet'];candidate=p['candidates'][0]
        self.assertTrue(constraints(p,candidate)['blocking_proofs'])
        report=next(f for f in p['evidence'] if f['kind']=='report')
        report['direct_operation_ids']=[]
        self.assertFalse(constraints(p,candidate)['blocking_proofs'])
        report['direct_operation_ids']=list(report['operation_ids'])
        other=next(f['id'] for f in p['evidence'] if f.get('operation')=='call')
        report['operation_ids'].append(other);report['direct_operation_ids'].append(other)
        self.assertFalse(constraints(p,candidate)['blocking_proofs'])

    def test_boolean_backend_version_is_not_a_typed_integer_version(self):
        p=prepare_evidence(self.item(),LABELS)['packet']
        fact=next(f for f in p['evidence'] if 'arithmetic_check' in f)
        fact['arithmetic_check']['version'][0]=False
        with self.assertRaises(ValueError):validate_packet(p)

    def test_short_circuit_assignment_cannot_project_a_safety_proof(self):
        for operator in ('&&', '||'):
            source='pragma solidity 0.4.26;contract C{function f(uint x,bool b) public returns(uint){bool ok=b '+operator+' ((x=0)==0);return x+1;}}'
            artifact=analyze_source(source,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.26')
            self.assertEqual(artifact['status'],'ok')
            item=record(source,[('SWC-101','x+1')],arithmetic_confirmation=artifact)
            p=prepare_evidence(item,LABELS)['packet']
            self.assertFalse(any(constraints(p,c)['blocking_proofs'] for c in p['candidates']))


if __name__=='__main__':unittest.main()
