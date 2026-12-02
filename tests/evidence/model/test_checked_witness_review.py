import unittest
from hashlib import sha256

from tests.collection.test_semantic_alignment import compiled
from contract_evidence.evidence.model.checked_witness_review import refute, suggest


def sample(body='unchecked { require(b <= a); return a - b; }', call='difference(a, b)',extra=''):
    source = ('pragma solidity ^0.8.0;\ncontract Arithmetic {\n'
              ' function difference(uint a, uint b) internal pure returns (uint) {\n'
              '  '+body+'\n }\n function compute(uint a, uint b) public pure returns (uint) {\n'
              '  return '+call+';\n }\n'+extra+'\n}\n')
    raw = compiled(source, version='0.8.33', id='example')
    ss = sha256(source.encode()).hexdigest()
    lines = {str(i):line for i,line in enumerate(source.splitlines(),1)}
    material = dict(sources=[dict(file='F1',snapshot=ss,offset=0,lines=lines)])
    decl = dict(file='F1',line=3,quote=lines['3'])
    w = dict(operation=decl,consequence=decl,cause='The helper prevents unsigned underflow.',
             effect='This prevents arithmetic from underflowing.')
    f = dict(basis='corroborated_causal_witness', independent_witness=w,
             admissible_witnesses=[dict(origin='differential',witness=w)],native_cluster_status='PENDING',
             targeted_assessment=dict(status='INSUFFICIENT',witness=None),citations=[
                 dict(file='F1',snapshot=ss,line=7,quote=lines['7'],origin='source_diagnosis')])
    return raw, material, dict(id='example',retained=['arithmetic'],findings=dict(arithmetic=f),snapshots=[ss])


class CheckedWitnessTests(unittest.TestCase):
    def test_guarded_unsigned_subtraction_and_exact_call(self):
        raw,m,r = sample()
        self.assertTrue(suggest(r))
        self.assertIn('arithmetic',refute(raw,m,r))

    def test_incorrect_precondition_and_other_operation_do_not_justify_withdrawal(self):
        for body, call in [('unchecked { require(a <= b); return a - b; }','difference(a,b)'),
                           ('unchecked { require(b <= a); return a - b; }','difference(a,b) - b')]:
            with self.subTest(body=body,call=call):
                self.assertFalse(refute(*sample(body,call)))

    def test_relevant_second_witness_or_mixed_polarity_is_preserved(self):
        raw,m,r = sample()
        f = r['findings']['arithmetic']
        f['admissible_witnesses'].append(dict(origin='native_cluster',witness={}))
        self.assertFalse(suggest(r))
        f['admissible_witnesses'].pop()
        f['independent_witness']['cause'] = 'It prevents underflow but another path may overflow.'
        self.assertFalse(suggest(r))

    def test_other_resolved_function_and_multiline_sibling_operation_are_preserved(self):
        for call in ('other(a,b)', 'difference(a,b)\n   - b'):
            with self.subTest(call=call):
                if call.startswith('other'):
                    call = 'difference(a,b,a)'
                    source = (' function difference(uint a,uint b,uint c) internal pure returns (uint) { return a-b-c; }')
                    raw,m,r = sample(call=call,extra=source)
                else:
                    raw,m,r = sample(call=call)
                self.assertFalse(refute(raw,m,r))

    def test_checked_addition_and_negated_guard_language(self):
        raw,m,r = sample(body='return a + b;')
        self.assertIn('arithmetic',refute(raw,m,r))
        for text in ("This doesn't prevent underflow.", "It prevents underflow yet corrupts the balance.",
                     "This does not prevent arithmetic from underflowing."):
            with self.subTest(effect=text):
                r['findings']['arithmetic']['independent_witness']['effect']=text
                self.assertFalse(suggest(r))
