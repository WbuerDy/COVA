"""Deployment facts must distinguish inputs without inventing entry-state values."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

import jsonschema
import xgrammar as xgr

from tests.verification.execution.test_operation_protection_bindings import compiled, LABELS
from contract_evidence.evidence.model.evidence_packet import validate_packet
from contract_evidence.evidence.protocol.evidence_grounded import render, instruction
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_packet import record
from scripts.analysis.prepare_compiler_ast import prepare_record
from contract_evidence.compiler.compiler_ast import seal
from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _ast_walk


class StateInitializationTests(unittest.TestCase):
    def packet(self, declaration='uint total;', extra='', body='require(total<=1);n=total-1;'):
        return compiled('contract C{'+declaration+'uint n;'+extra+
                        'function f()public{'+body+'}}', 'SWC-101', 'total-1')

    def lifecycle(self, packet):
        op=next(f for f in packet['evidence'] if f.get('operation')=='arithmetic')
        symbol=op['expression']['operands'][0]['id']
        relation=next(f for f in packet['evidence'] if f.get('state_id')==symbol)
        return relation['state_lifecycle']

    def test_initialization_only_pair_differs_on_actual_model_wire(self):
        zero,one=self.packet(),self.packet('uint total=1;')
        self.assertNotEqual(render(zero,LABELS,instruction(zero)),render(one,LABELS,instruction(one)))
        for p,v in [(zero,0),(one,1)]:
            life=self.lifecycle(p)
            self.assertEqual(life['value_status'],'invariant')
            self.assertEqual(life['value'],v)
            self.assertEqual(life['initialization']['expression']['value'],v)
            validate_packet(p)

    def test_constructor_assignment_overrides_declaration_only_after_construction(self):
        for declaration,assignment,expected in [('uint total=1;','total=0;',0),('uint total;','total=1;',1)]:
            p=self.packet(declaration,'constructor()public{'+assignment+'}')
            life=self.lifecycle(p)
            self.assertEqual(life['value'],expected)
            self.assertEqual(life['value_status'],'invariant')
            self.assertEqual(life['writes'][0]['phase'],'construction')

    def test_legacy_constructor_is_not_a_runtime_setter(self):
        life=self.lifecycle(self.packet(extra='function C()public{total=1;}'))
        self.assertEqual(life['value_status'],'invariant')
        self.assertEqual(life['value'],1)

    def test_runtime_setter_or_same_entry_write_prevents_invariant(self):
        for extra,body in [('function set(uint x)public{total=x;}','require(total<=1);n=total-1;'),
                           ('','total=1;require(total<=1);n=total-1;')]:
            life=self.lifecycle(self.packet(extra=extra,body=body))
            self.assertEqual(life['value_status'],'unknown')
            self.assertTrue(any(w['phase']=='runtime' for w in life['writes']))

    def test_complex_construction_and_calls_remain_unknown(self):
        for extra in ['constructor(uint x)public{total=x;}',
                      'constructor(bool b)public{if(b){total=1;}}',
                      'function g(address a)public{a.delegatecall("");}',
                      'function g()public{assembly{sstore(0,1)}}',
                      'function g()internal returns(uint){return 1;}']:
            declaration='uint total=g();' if 'returns' in extra else 'uint total;'
            life=self.lifecycle(self.packet(declaration,extra))
            self.assertEqual(life['value_status'],'unknown',extra)

    def test_inherited_or_multiple_contract_scope_is_not_complete(self):
        for source in ['contract B{uint total=1;}contract C is B{uint n;function f()public{n=total-1;}}',
                       'contract B{}contract C{uint total=1;uint n;function f()public{n=total-1;}}']:
            p=compiled(source,'SWC-101','total-1')
            self.assertEqual(self.lifecycle(p)['value_status'],'unknown')

    def test_lifecycle_validation_rejects_arbitrary_text_or_inconsistent_value(self):
        p=self.packet('uint total=1;')
        for key,value in [('value','secret source name'),('value_status','supported'),('value',True)]:
            changed=copy.deepcopy(p);self.lifecycle(changed)[key]=value
            with self.assertRaises(ValueError):validate_packet(changed)

    def test_new_fields_do_not_add_names_source_or_candidate_identities(self):
        p=self.packet('uint total=1;')
        life=self.lifecycle(p)
        self.assertNotIn('total',json.dumps(life))
        self.assertNotIn('contract C',json.dumps(life))
        self.assertEqual([c['id'] for c in p['candidates']],['C1'])

    def proofs(self,p):
        return [r for r in constraints(p,p['candidates'][0])['blocking_proofs']
                if r['rule']=='invariant_state_arithmetic_in_range']

    def test_only_invariant_in_range_operands_produce_proofs(self):
        self.assertTrue(self.proofs(self.packet('uint total=1;')))
        self.assertFalse(self.proofs(self.packet()))
        self.assertTrue(self.proofs(self.packet(extra='constructor()public{total=1;}')))
        self.assertFalse(self.proofs(self.packet('uint total=1;','constructor()public{total=0;}')))
        self.assertFalse(self.proofs(self.packet('uint total=1;','function set(uint x)public{total=x;}')))

    def test_missing_lifecycle_or_unknown_solver_removes_proof(self):
        p=self.packet('uint total=1;');self.assertTrue(self.proofs(p))
        with patch('contract_evidence.verification.core.evidence_semantics._state_guard_query',return_value=False):
            self.assertFalse(self.proofs(p))
        for f in p['evidence']:f.pop('state_lifecycle',None)
        self.assertFalse(self.proofs(p))

    def test_four_transports_accept_fixed_operand_refutation_reject_supported(self):
        p=self.packet('uint total=1;');proof=self.proofs(p)[0]
        for valid in (True,False):
            value=answer(p,protection='blocks' if valid else 'does_not_block',verdict='refuted' if valid else 'supported')
            value['checks']['C1']['protection_evidence']=[proof['evidence_ids'][-1]]
            schema=grounded.response_format(p,LABELS)
            self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),valid)
            grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
            matcher=xgr.GrammarMatcher(xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar))
            self.assertEqual(matcher.accept_string(json.dumps(value,separators=(',',':'))),valid)
            if valid:
                validate_assessment(p,p['candidates'][0],value['checks']['C1'])
                grounded.parse_checks(json.dumps(value),p,LABELS)
            else:
                with self.assertRaises(ValueError):validate_assessment(p,p['candidates'][0],value['checks']['C1'])
                with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value),p,LABELS)

    def test_nested_constructor_effects_and_storage_aliases_are_not_simple(self):
        for extra in ['constructor()public{n=(total=1);}',
                      'uint[] items;function g()public{uint[] storage a=items;a.push(1);}',
                      'constructor()public{total=1;total=0;}function set()internal{total++;}']:
            life=self.lifecycle(self.packet(extra=extra))
            self.assertEqual(life['value_status'],'unknown')

    def test_unresolved_conflicting_or_omitted_write_ast_cannot_certify_invariant(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        root=PROJECT_ROOT
        source='pragma solidity 0.4.26;contract C{uint total=1;uint n;function f()public{n=total-1;}function set()public{total=0;}}'
        with tempfile.TemporaryDirectory() as t:
            item=prepare_record(record(source,[('SWC-101','total-1')]),root/'.local-runtime/solcx',
                Path(t)/'compile',compiler=root/'.local-runtime/solcx/solc-v0.4.26')
        for change in ('missing','unresolved','conflicting','omitted','initializer'):
            changed=copy.deepcopy(item)
            for entry in changed['compiler_ast']['files'].values():
                tree=entry['ast'];nodes=[n for n,_ in _ast_walk(tree)]
                other=next(n['id'] for n in nodes if n.get('nodeType')=='VariableDeclaration' and n.get('name')=='n')
                for n in nodes:
                    if change=='initializer' and n.get('nodeType')=='VariableDeclaration' and n.get('name')=='total':
                        n.pop('value')
                    if n.get('nodeType')=='Assignment' and n.get('leftHandSide',{}).get('name')=='total':
                        lhs=n['leftHandSide']
                        if change=='missing':lhs.pop('referencedDeclaration')
                        elif change=='unresolved':lhs['referencedDeclaration']=999999
                        elif change=='conflicting':lhs['referencedDeclaration']=other
                    if change=='omitted' and n.get('nodeType')=='FunctionDefinition' and n.get('name')=='set':
                        n['body']['statements']=[]
                entry['ast_sha256']=digest(tree)
            changed['compiler_ast']=seal(changed['compiler_ast'])
            with self.subTest(change=change):
                p=prepare_evidence(changed,LABELS)['packet']
                self.assertFalse(self.proofs(p))
                self.assertEqual(self.lifecycle(p)['value_status'],'unknown')

    def test_omitted_initializer_is_not_an_implicit_zero(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        root=PROJECT_ROOT
        source='pragma solidity 0.4.26;contract C{uint8 total=255;uint8 n;function f()public{n=total+1;}}'
        with tempfile.TemporaryDirectory() as t:
            item=prepare_record(record(source,[('SWC-101','total+1')]),root/'.local-runtime/solcx',
                Path(t)/'compile',compiler=root/'.local-runtime/solcx/solc-v0.4.26')
        for mode in ('missing','null'):
            changed=copy.deepcopy(item)
            for entry in changed['compiler_ast']['files'].values():
                for n,_ in _ast_walk(entry['ast']):
                    if n.get('nodeType')=='VariableDeclaration' and n.get('name')=='total':
                        if mode=='missing':n.pop('value')
                        else:n['value']=None
                entry['ast_sha256']=digest(entry['ast'])
            changed['compiler_ast']=seal(changed['compiler_ast'])
            p=prepare_evidence(changed,LABELS)['packet']
            self.assertFalse(self.proofs(p))
            self.assertEqual(self.lifecycle(p)['value_status'],'unknown')

    def test_omitted_other_state_initializer_cannot_hide_its_side_effect(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        root=PROJECT_ROOT
        source='pragma solidity 0.4.26;contract C{uint total=1;uint n=(total=0);function f()public{n=total-1;}}'
        with tempfile.TemporaryDirectory() as t:
            item=prepare_record(record(source,[('SWC-101','total-1')]),root/'.local-runtime/solcx',
                Path(t)/'compile',compiler=root/'.local-runtime/solcx/solc-v0.4.26')
        for entry in item['compiler_ast']['files'].values():
            for n,_ in _ast_walk(entry['ast']):
                if n.get('nodeType')=='VariableDeclaration' and n.get('name')=='n':n['value']=None
            entry['ast_sha256']=digest(entry['ast'])
        item['compiler_ast']=seal(item['compiler_ast'])
        p=prepare_evidence(item,LABELS)['packet']
        self.assertFalse(self.proofs(p))
        self.assertEqual(self.lifecycle(p)['value_status'],'unknown')


if __name__=='__main__':unittest.main()
