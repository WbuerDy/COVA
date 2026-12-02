"""Only verified, exact native confirmations may constrain model judgments."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import unittest
import tempfile

from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence
from contract_evidence.verification.core.evidence_semantics import failure_checks
from tests.evidence.model.test_evidence_packet import record,LABELS

ROOT=PROJECT_ROOT


def failure_packet(body,helpers='',artifact=None):
    source='pragma solidity 0.4.24; contract C {function f(address a,bool enforce,bool ready) public {'+body+'}'+helpers+'}'
    return prepare_evidence(record(source,[('SWC-104','a.call("")')],static_confirmation=artifact),LABELS)['packet']


class EvidenceSemanticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from contract_evidence.confirmations.static_confirmation import analyze_source
        cls.body='bool ok=a.call("");require(ok);'
        source='pragma solidity 0.4.24; contract C {function f(address a,bool enforce,bool ready) public {'+cls.body+'}}'
        cls.artifact=analyze_source(source,python=ROOT/'.venv-elsa/bin/python',solc=ROOT/'.local-runtime/solcx/solc-v0.4.24')
        assert cls.artifact['status']=='ok',cls.artifact

    def packet(self):return failure_packet(self.body,artifact=self.artifact)

    def test_lexical_protection_does_not_gain_native_proof_authority(self):
        p=failure_packet(self.body)
        self.assertFalse(failure_checks(p,p['candidates'][0])['blocking_proofs'])

    def test_analysis_is_immutable_and_native_proof_is_operation_bound(self):
        p=self.packet();before=copy.deepcopy(p)
        proof=failure_checks(p,p['candidates'][0])['blocking_proofs']
        self.assertEqual(len(proof),1)
        self.assertEqual(p,before)
        operation=next(f for f in p['evidence'] if 'failure_check' in f)
        self.assertEqual(proof[0]['evidence_ids'],[operation['id']])

    def test_unknown_and_not_proven_cannot_force_either_verdict(self):
        p=self.packet()
        operation=next(f for f in p['evidence'] if 'failure_check' in f)
        for status in ('unknown','not_proven'):
            operation['failure_check']['status']=status
            self.assertFalse(failure_checks(p,p['candidates'][0])['blocking_proofs'])

    def test_grounded_verdict_cannot_contradict_native_abort_proof(self):
        from contract_evidence.evidence.protocol import evidence_grounded as grounded
        from tests.evidence.protocol.test_evidence_grounded import answer
        p=self.packet()
        with self.assertRaisesRegex(ValueError,'grounded_protection_contradiction|invalid_grounded_reasoning'):
            grounded.parse_checks(json.dumps(answer(p)),p,LABELS)
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks']['C1']['protection_evidence']=failure_checks(p,p['candidates'][0])['blocking_proofs'][0]['evidence_ids']
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[1]['label'],'no_target')

    def test_schema_excludes_native_contradiction_but_context_can_be_expanded(self):
        import jsonschema
        from contract_evidence.evidence.protocol import evidence_grounded as grounded
        from tests.evidence.protocol.test_evidence_grounded import answer
        p=self.packet()
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(answer(p),grounded.response_format(p,LABELS)['json_schema']['schema'])
        p['candidates'][0]['deferred_evidence_ids']=['O999']
        value=answer(p,protection='unknown',verdict='insufficient',missing=[dict(kind='candidate_context',evidence_id='R1',affects='protection')])
        self.assertIsNone(grounded.parse_checks(json.dumps(value),p,LABELS)[1])


class ExactReturnPathTests(unittest.TestCase):
    def packet(self,body,extra='',category='SWC-104',compile_source=True):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        source='pragma solidity 0.4.26;contract C {uint paid;function f(address a,bool ready) public {'+body+'}'+extra+'}'
        item=record(source,[(category,'a.call("")')])
        if compile_source:
            with tempfile.TemporaryDirectory() as tmp:
                item=prepare_record(item,ROOT/'.local-runtime/solcx',Path(tmp)/'ast')
            self.assertEqual(item['compiler_ast']['status'],'ok')
        return prepare_evidence(item,LABELS)['packet']

    def proofs(self,p):return failure_checks(p,p['candidates'][0])['blocking_proofs']

    def test_actual_success_branch_skips_all_effects_when_this_call_fails(self):
        for body in ['if(a.call("")){paid+=1;}', 'if(ready){if(a.call("")){paid+=1;}}']:
            p=self.packet(body)
            with self.subTest(body=body):
                self.assertTrue(self.proofs(p))
                self.assertEqual(self.proofs(p)[0]['rule'],'reported_failure_skips_effects')
        self.assertEqual(self.proofs(self.packet('a.call("");paid+=1;')),[])

    def test_if_check_is_not_proof_when_other_effects_can_survive_failure(self):
        cases=['paid+=1;if(a.call("")){paid+=1;}',
               'if(a.call("")){paid+=1;}paid+=1;',
               'if(a.call("")){paid+=1;}else{paid+=2;}',
               'if(a.call("")){paid+=1;}a.call("");',
               'if(ready){a.call("");}else{paid+=1;}',
               'if(helper()){if(a.call("")){paid+=1;}}',
               'if((paid+=1)>0){if(a.call("")){paid+=1;}}',
               'if(a.call("")){paid+=1;}assembly{sstore(0,1)}',
               'bool ok=a.call("");if(ok){paid+=1;}']
        for body in cases:
            p=self.packet(body,'function helper() internal returns(bool){paid+=1;return true;}')
            with self.subTest(body=body):self.assertEqual(self.proofs(p),[])

    def test_missing_metadata_or_context_cannot_become_a_safety_certificate(self):
        for mutation in ['body','modifier','inventory','lexical','call_instance','branch','unknown_expression']:
            p=self.packet('if(a.call("")){paid+=1;}');c=p['candidates'][0]
            entry=next(f for f in p['evidence'] if f['kind']=='function')
            op=next(f for f in p['evidence'] if f.get('operation')=='external_call')
            guard=next(f for f in p['evidence'] if f['kind']=='guard')
            if mutation=='body':entry.pop('body_shape',None)
            if mutation=='modifier':entry['modifier_count']=1
            if mutation=='inventory':c['operation_inventory']=[]
            if mutation=='lexical':op['indexing_mode']='lexical_fallback'
            if mutation=='call_instance':guard['operation_relations']=[]
            if mutation=='branch':
                for f in p['evidence']:
                    if f.get('operation')=='state_write':f['control_path'][0]['branch']='false_branch'
            if mutation=='unknown_expression':guard['condition']=dict(kind='unknown')
            with self.subTest(mutation=mutation):self.assertEqual(self.proofs(p),[])
        self.assertEqual(self.proofs(self.packet('if(a.call("")){paid+=1;}',compile_source=False)),[])
        self.assertEqual(self.proofs(self.packet('if(a.call("")){paid+=1;}',category='SWC-107')),[])

    def test_complete_entry_with_deferred_neighbor_requires_expansion_before_refutation(self):
        from contract_evidence.evidence.protocol import evidence_grounded as g
        from tests.evidence.protocol.test_evidence_grounded import answer
        p=self.packet('if(a.call("")){paid+=1;}',
            'function other(address b) public {paid=2;b.call("");paid=3;}')
        self.assertTrue(p['candidates'][0]['deferred_evidence_ids'])
        self.assertTrue(self.proofs(p))
        value=answer(p,protection='unknown',verdict='insufficient',missing=[dict(
            kind='candidate_context',evidence_id='R1',affects='protection')])
        g.parse_checks(json.dumps(value),p,LABELS)
        value=answer(p,protection='does_not_block',verdict='supported')
        value['checks']['C1']['protection_evidence']=['G1']
        with self.assertRaises(ValueError):g.parse_checks(json.dumps(value),p,LABELS)

    def test_schema_grammar_and_parser_reject_checked_call_false_positive(self):
        import jsonschema
        import xgrammar as xgr
        from contract_evidence.evidence.protocol import evidence_grounded as g
        from contract_evidence.evidence.runtime.evidence_inference import output_constraint
        from tests.evidence.protocol.test_evidence_grounded import answer
        p=self.packet('if(a.call("")){paid+=1;}')
        guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='if')
        bad=answer(p,protection='does_not_block',verdict='supported')
        bad['checks']['C1']['protection_evidence']=[guard]
        good=copy.deepcopy(bad);good['checks']['C1'].update(protection_status='blocks',verdict='refuted')
        fmt=g.response_format(p,LABELS)
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(output_constraint(fmt,'compact_grammar')['structured_outputs']['grammar'])
        for value,accepted in [(bad,False),(good,True)]:
            self.assertEqual(jsonschema.Draft202012Validator(fmt['json_schema']['schema']).is_valid(value),accepted)
            self.assertEqual(xgr.GrammarMatcher(compiler).accept_string(json.dumps(value,separators=(',',':'))),accepted)
            if accepted:g.parse_checks(json.dumps(value),p,LABELS)
            else:
                with self.assertRaises(ValueError):g.parse_checks(json.dumps(value),p,LABELS)


if __name__=='__main__':unittest.main()
