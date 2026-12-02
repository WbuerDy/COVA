"""Exact typed arithmetic rollback, including the real c004 SafeMath helper."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
import json
import subprocess
import unittest

ROOT = PROJECT_ROOT


def symbol(identifier, role='parameter'):
    return dict(kind='symbol', id=identifier, role=role)


def binary(operator, left, right, family='boolean'):
    value = dict(kind='binary', operator=operator, operands=[left, right], type_family=family)
    if family == 'unsigned_integer':
        value['bits'] = 256
    return value


def fixture(operator='*', condition=None):
    """Complete hand-checked anonymous packet for c=a op b;assert(check);return c."""
    a, b, c = symbol('V1'), symbol('V2'), symbol('V3', 'local')
    result = binary(operator, a, b, 'unsigned_integer')
    if condition is None:
        condition = binary('||', binary('==', a, dict(kind='literal', literal_kind='integer', value=0)),
                           binary('==', binary('/', c, a, 'unsigned_integer'), b))
    facts = [dict(id='F1', kind='function', function_kind='function', visibility='internal',
                  body_shape='arithmetic_postcondition_body', modifier_count=0, branch_count=0)]
    facts += [dict(id='O1', kind='operation', operation='write', function_id='F1', order=0,
                   indexing_mode='ast', control_path=[], expression=dict(kind='assignment', operator='=', operands=[c, result])),
              dict(id='O2', kind='operation', operation='arithmetic', function_id='F1', order=1,
                   indexing_mode='ast', control_path=[], expression=result),
              dict(id='O3', kind='operation', operation='call', function_id='F1', order=2,
                   indexing_mode='ast', control_path=[], expression=dict(kind='call',
                       callee=dict(kind='builtin', role='assert'), arguments=[condition])),
              dict(id='G1', kind='guard', guard_kind='assert', function_id='F1', order=2,
                   control_path=[], rollback_check='compiler_builtin', condition=condition,
                   operation_relations=[dict(operation_id='O2', source_order='after')]),
              dict(id='G2', kind='control_transfer', effect='function_return', function_id='F1',
                   order=5, control_path=[], expression=c),
              dict(id='R1', kind='report', category='SWC-101', alignment='aligned',
                   operation_ids=['O2'], direct_operation_ids=['O2'])]
    def guard_arithmetic(value):
        if not isinstance(value,dict): return []
        nested=[node for item in value.get('operands',[]) for node in guard_arithmetic(item)]
        return ([value] if value.get('kind')=='binary' and value.get('operator')=='/' else [])+nested
    for i,expression in enumerate(guard_arithmetic(condition)):
        facts.append(dict(id=f'O{i+4}',kind='operation',operation='arithmetic',function_id='F1',
                          order=i+3,indexing_mode='ast',control_path=[],expression=expression))
    next(f for f in facts if f['id']=='G2')['order']=5+len(guard_arithmetic(condition))
    packet = dict(compiler=dict(status='known', version=[0, 4, 26]), evidence=facts,
                  symbol_types=[dict(id=f'V{i}', type_family='unsigned_integer', bits=256,
                                     type_basis='compiler_ast') for i in range(1, 4)])
    candidate = dict(id='C1', category='SWC-101', evidence_ids=[f['id'] for f in facts],
                     operation_inventory=[dict(function_id='F1', indexed_operation_count=sum(f['kind']=='operation' for f in facts))], deferred_evidence_ids=[])
    return packet, candidate


class ArithmeticPostconditionsTests(unittest.TestCase):
    def proofs(self, packet, candidate):
        # A missing implementation is an assertion failure in the RED run.
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.verification.arithmetic.evidence_postconditions'),
                             'Exact arithmetic postcondition analysis is missing')
        from contract_evidence.verification.arithmetic.evidence_postconditions import arithmetic_postconditions
        return arithmetic_postconditions(packet, candidate)

    def test_exact_product_inverse_proves_rollback_for_reported_operation(self):
        packet, candidate = fixture()
        before = copy.deepcopy((packet, candidate))
        proofs = self.proofs(packet, candidate)
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0]['rule'], 'reported_arithmetic_rollback')
        self.assertEqual(proofs[0]['operation_id'], 'O2')
        self.assertIn('G1', proofs[0]['evidence_ids'])
        self.assertEqual((packet, candidate), before)

    def test_boolean_composition_must_force_false_under_overflow(self):
        a,b,c = symbol('V1'), symbol('V2'), symbol('V3', 'local')
        zero = dict(kind='literal', literal_kind='integer', value=0)
        inverse = binary('==', binary('/', c, a, 'unsigned_integer'), b)
        for condition, safe in [
            (binary('||', binary('==', a, zero), inverse), True),
            (binary('||', binary('!=', a, zero), inverse), False),
            (binary('||', binary('==', a, zero), binary('!=', binary('/', c, a, 'unsigned_integer'), b)), False),
            (binary('&&', binary('!=', a, zero), inverse), True),
            (binary('||', inverse, binary('==', b, b)), False),
            (dict(kind='unary', operator='!', operand=inverse), False),
        ]:
            with self.subTest(condition=condition):
                self.assertEqual(bool(self.proofs(*fixture(condition=condition))), safe)

    def test_changed_result_or_operand_cannot_borrow_inverse_check(self):
        for target in ('V1', 'V2', 'V3'):
            packet, candidate = fixture()
            extra = dict(id='O9', kind='operation', operation='write', function_id='F1',
                         order=1, indexing_mode='ast', control_path=[], expression=dict(kind='assignment',
                             operator='=', operands=[symbol(target, 'local'), dict(kind='literal', literal_kind='integer', value=0)]))
            packet['evidence'].append(extra); candidate['evidence_ids'].append('O9')
            candidate['operation_inventory'][0]['indexed_operation_count'] += 1
            self.assertEqual(self.proofs(packet, candidate), [])

    def test_wrong_variable_in_division_or_comparison_retains_risk(self):
        a,b,c = symbol('V1'), symbol('V2'), symbol('V3', 'local')
        for condition in [binary('==', binary('/', b, a, 'unsigned_integer'), b),
                          binary('==', binary('/', c, a, 'unsigned_integer'), a),
                          binary('==', binary('/', c, c, 'unsigned_integer'), b)]:
            with self.subTest(condition=condition):
                self.assertEqual(self.proofs(*fixture(condition=condition)), [])

    def test_optional_or_earlier_check_does_not_certify(self):
        for mutation in ('optional', 'early', 'early_return'):
            packet, candidate = fixture(); facts = {f['id']: f for f in packet['evidence']}
            if mutation == 'optional':
                facts['G1']['control_path'] = [dict(guard_id='G9', branch='true_branch')]
            elif mutation == 'early':
                facts['G1']['order'] = facts['O3']['order'] = -1
            else:
                facts['G2']['order'] = 1
            self.assertEqual(self.proofs(packet, candidate), [])

    def test_absent_ast_types_structure_or_full_inventory_never_certifies(self):
        for mutation in ('shape','modifiers','branches','inventory','lexical','type','missing','deferred','compiler'):
            packet, candidate = fixture(); facts = {f['id']: f for f in packet['evidence']}
            if mutation == 'shape': facts['F1'].pop('body_shape')
            elif mutation == 'modifiers': facts['F1']['modifier_count'] = 1
            elif mutation == 'branches': facts['F1']['branch_count'] = 1
            elif mutation == 'inventory': candidate['operation_inventory'][0]['indexed_operation_count'] += 1
            elif mutation == 'lexical': facts['O2']['indexing_mode'] = 'lexical_fallback'
            elif mutation == 'type': packet['symbol_types'][0]['type_basis'] = 'lexical_declaration'
            elif mutation == 'missing':
                packet['evidence'].append(dict(id='M1', kind='missing_fact')); candidate['evidence_ids'].append('M1')
            elif mutation == 'deferred': candidate['deferred_evidence_ids'] = ['O9']
            else: packet['compiler']['status'] = 'unknown'
            with self.subTest(mutation=mutation): self.assertEqual(self.proofs(packet, candidate), [])

    def test_custom_assert_requires_compiler_bound_revert_certificate(self):
        packet, candidate = fixture(); facts = {f['id']: f for f in packet['evidence']}
        facts['O3']['expression']['callee'] = symbol('V9', 'referenced_symbol')
        facts['G1'].pop('rollback_check')
        self.assertEqual(self.proofs(packet, candidate), [])
        facts['G1']['rollback_check'] = 'compiler_local_boolean_revert'
        self.assertTrue(self.proofs(packet, candidate))

    def test_foreign_or_unresolved_call_never_certifies(self):
        packet, candidate = fixture()
        packet['evidence'].append(dict(id='O9', kind='operation', operation='external_call', function_id='F1',
            order=4, indexing_mode='ast', control_path=[], expression=dict(kind='call', callee=symbol('V9'), arguments=[])))
        candidate['evidence_ids'].append('O9'); candidate['operation_inventory'][0]['indexed_operation_count'] += 1
        self.assertEqual(self.proofs(packet, candidate), [])

    def test_partial_multi_operation_reports_cannot_get_candidate_proof(self):
        for mutation in ('call', 'arithmetic', 'direct'):
            packet,candidate = fixture(); facts={f['id']: f for f in packet['evidence']}
            if mutation == 'direct': facts['R1']['direct_operation_ids'] = []
            elif mutation == 'arithmetic':
                extra=copy.deepcopy(facts['O2']);extra['id']='O9';extra['expression']['operator']='+'
                packet['evidence'].append(extra);candidate['evidence_ids'].append('O9')
                candidate['operation_inventory'][0]['indexed_operation_count'] += 1
                facts['R1']['operation_ids'].append('O9');facts['R1']['direct_operation_ids'].append('O9')
            else:
                # Reporting the assert call along with multiplication must not be
                # discharged by the multiplication proof alone.
                facts['R1']['operation_ids'].append('O3'); facts['R1']['direct_operation_ids'].append('O3')
            self.assertEqual(self.proofs(packet,candidate), [])

    def test_addition_and_subtraction_postconditions_have_correct_polarity(self):
        a,b,c = symbol('V1'),symbol('V2'),symbol('V3','local')
        for operator,condition,safe in [
            ('+',binary('>=',c,a),True), ('+',binary('<',c,a),False),
            ('-',binary('<=',c,a),True), ('-',binary('>=',c,a),False),
            ('*',binary('>=',c,a),False),
        ]:
            with self.subTest(operator=operator,condition=condition):
                self.assertEqual(bool(self.proofs(*fixture(operator,condition))),safe)

    def test_small_width_exhaustive_semantics_distinguish_correct_and_mutated_product_guard(self):
        # Independent finite check of the inverse-product theorem used by the
        # analyzer. Mutated disjunction has concrete persistent wrapped values.
        self.assertTrue(self.proofs(*fixture()))
        a,b,c = symbol('V1'), symbol('V2'), symbol('V3','local')
        mutated = binary('||', binary('!=', a, dict(kind='literal', literal_kind='integer', value=0)),
                         binary('==', binary('/',c,a,'unsigned_integer'),b))
        self.assertFalse(self.proofs(*fixture(condition=mutated)))
        unsafe = []
        for a in range(256):
            for b in range(256):
                product=a*b; c=product%256
                if product<256: continue
                self.assertFalse(a==0 or c//a==b)
                if a!=0 or c//a==b: unsafe.append((a,b,c))
        self.assertIn((2,128,0),unsafe)


class CompilerPostconditionTests(unittest.TestCase):
    """Integration fixtures use the same snapshot-bound compiler path as inputs."""
    proofs = ArithmeticPostconditionsTests.proofs

    def compiled_packet(self, body, *, custom_assert='', quote='a*b', legacy=False):
        from tests.evidence.model.test_evidence_packet import record, LABELS
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        source='pragma solidity 0.4.26; contract C { function f(uint a,uint b) internal returns(uint) {'+body+'}'+custom_assert+'}'
        if legacy:
            result=subprocess.run([str(ROOT/'.local-runtime/solcx/solc-v0.4.26'),'--combined-json','ast','-'],
                                  input=source,text=True,capture_output=True,check=True)
            ast=json.loads(result.stdout)['sources']['<stdin>']['AST']
        else:
            request=dict(language='Solidity',sources={'Control.sol':dict(content=source)},
                         settings={'outputSelection':{'*':{'':['ast']}}})
            result=subprocess.run([str(ROOT/'.local-runtime/solcx/solc-v0.4.26'),'--standard-json'],
                                  input=json.dumps(request),text=True,capture_output=True,check=True)
            ast=json.loads(result.stdout)['sources']['Control.sol']['ast']
        item=record(source,[('SWC-101',quote)],compiler_ast={'ast':ast})
        item['compiler_ast']['provenance']['compiler']={'version':'0.4.26'}
        packet=prepare_evidence(item,LABELS)['packet']
        return packet,packet['candidates'][0]

    def test_real_compiler_builtin_and_local_assert_positive_and_vulnerable_controls(self):
        safe='uint c=a*b; assert(a==0 || c/a==b); return c;'
        helper='function assert(bool ok) internal {if(!ok) {throw;}}'
        for custom in ('',helper):
            with self.subTest(custom=bool(custom)):
                self.assertTrue(self.proofs(*self.compiled_packet(safe,custom_assert=custom)))
                self.assertEqual(self.proofs(*self.compiled_packet(safe.replace('a==0','a!=0'),custom_assert=custom)),[])
        self.assertEqual(self.proofs(*self.compiled_packet(safe,custom_assert=helper.replace('if(!ok)','if(ok)'))),[])
        self.assertEqual(self.proofs(*self.compiled_packet(safe,custom_assert='function assert(bool ok) internal {}')),[])

    def test_real_compiler_optional_check_overwritten_operand_and_callback_retains_risk(self):
        for body in ('uint c=a*b; if(a>1) assert(a==0 || c/a==b); return c;',
                     'uint c=a*b; a=0; assert(a==0 || c/a==b); return c;',
                     'uint c=a*b; this.call(); assert(a==0 || c/a==b); return c;'):
            with self.subTest(body=body): self.assertEqual(self.proofs(*self.compiled_packet(body)),[])

    def test_legacy_missing_builtin_identity_does_not_certify_from_name(self):
        self.assertEqual(self.proofs(*self.compiled_packet(
            'uint c=a*b;assert(a==0 || c/a==b);return c;',legacy=True)),[])

    def test_actual_c004_safemath_operation_gets_exact_rollback_proof(self):
        from contract_evidence.collection.candidate_discovery import discover_candidates
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        records=json.loads((ROOT/'experiment_results/ours-current143-temp1-20261106-v2/inputs/SmartBugs-curated/records.json').read_text())
        labels={'SWC-101':'Arithmetic','SWC-104':'Unchecked return','no_target':'No target'}
        value,_=discover_candidates(records[3],labels)
        packet=prepare_evidence(value,labels)['packet'];facts={f['id']:f for f in packet['evidence']}
        candidates=[c for c in packet['candidates'] if c['category']=='SWC-101' and any(
            facts[o].get('expression',{}).get('operator')=='*' for key in c['evidence_ids']
            if facts[key]['kind']=='report' for o in facts[key]['operation_ids'])]
        self.assertEqual(len(candidates),1)
        proofs=self.proofs(packet,candidates[0]);self.assertEqual(len(proofs),1)
        self.assertEqual(facts[proofs[0]['operation_id']]['expression']['operator'],'*')


if __name__=='__main__':unittest.main()
