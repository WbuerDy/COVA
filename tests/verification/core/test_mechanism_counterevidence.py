"""Compiler-bound benign operations cannot become confirmed vulnerabilities."""
import json
import unittest

import jsonschema

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from tests.collection.test_candidate_discovery_randomness import compiler_record
from tests.evidence.protocol.test_evidence_grounded import answer

LABELS = {'SWC-124': 'Arbitrary storage overwrite', 'SWC-115': 'Origin authorization',
          'SWC-101': 'Integer overflow',
          'no_target': 'No retained target'}


def packet(source, category, quote):
    item = compiler_record('pragma solidity ^0.4.24;' + source, reports=[(category, quote)])
    return prepare_evidence(item, LABELS)['packet']


class MechanismCounterevidenceTests(unittest.TestCase):
    def proofs(self, data):
        return grounded.constraints(data, data['candidates'][0]).get('mechanism_absence_proofs', [])

    def test_native_append_has_refutation_and_rejects_supported_schema_and_parser(self):
        data = packet('contract C{uint[] a;function add(uint x)public{a.push(x);}}',
                      'SWC-124', 'a.push(x)')
        self.assertTrue(self.proofs(data), 'Bounded native append needs a checked mechanism counterexample')
        schema = grounded.response_format(data, LABELS)['json_schema']['schema']
        bad = answer(data)
        self.assertFalse(jsonschema.Draft202012Validator(schema).is_valid(bad))
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(bad), data, LABELS)
        good = answer(data, risk='not_met', verdict='refuted')
        self.assertTrue(jsonschema.Draft202012Validator(schema).is_valid(good))
        checks, _ = grounded.parse_checks(json.dumps(good), data, LABELS)
        self.assertEqual(checks[0]['verdict'], 'refuted')

    def test_attacker_length_write_and_delegatecall_do_not_get_append_certificate(self):
        for extra in ('function corrupt(uint n)public{a.length=n;}',
                      'function corrupt(address t,bytes d)public{t.delegatecall(d);}'):
            with self.subTest(extra=extra):
                data = packet('contract C{uint[] a;function add(uint x)public{a.push(x);}' + extra + '}',
                              'SWC-124', 'a.push(x)')
                self.assertEqual(self.proofs(data), [])

    def test_unresolved_writer_and_deferred_context_do_not_become_safety(self):
        data = packet('contract C{uint[] a;function add(uint x)public{a.push(x);}}',
                      'SWC-124', 'a.push(x)')
        for fact in data['evidence']:
            if fact['kind'] == 'state_relation':
                fact['writers'][0]['accesses'][0]['binding_basis'] = 'lexical'
        self.assertEqual(self.proofs(data), [])

    def test_exact_origin_sender_equality_is_not_origin_impersonation(self):
        data = packet('contract C{address owner;function f()public{if(tx.origin==msg.sender){owner=msg.sender;}}}',
                      'SWC-115', 'tx.origin')
        self.assertTrue(self.proofs(data), 'Origin equality needs a mechanism-specific refutation')
        bad = answer(data)
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(bad), data, LABELS)
        good = answer(data, risk='not_met', verdict='refuted')
        grounded.parse_checks(json.dumps(good), data, LABELS)

    def test_origin_owner_authorization_or_disjunction_stays_unproved(self):
        for condition in ('tx.origin==owner', 'tx.origin==msg.sender || tx.origin==owner',
                          'tx.origin!=msg.sender'):
            data = packet('contract C{address owner;function f()public{if(' + condition + '){msg.sender.transfer(1);}}}',
                          'SWC-115', 'tx.origin')
            self.assertEqual(self.proofs(data), [])

    def test_other_origin_use_cannot_borrow_equality_witness(self):
        data = packet('contract C{address owner;function f()public{require(tx.origin==msg.sender);owner=tx.origin;}}',
                      'SWC-115', 'owner=tx.origin')
        self.assertEqual(self.proofs(data), [])

    def test_derived_contract_cannot_inherit_an_append_only_certificate(self):
        for body in ('assembly{sstore(0,n)}', 't.delegatecall(d);'):
            source = ('contract B{uint[] a;function add(uint x)public{a.push(x);}}'
                      'contract C is B{function corrupt(uint n,address t,bytes d)public{' + body + '}}')
            with self.subTest(body=body):
                self.assertEqual(self.proofs(packet(source, 'SWC-124', 'a.push(x)')), [])

    def test_omitted_ast_body_cannot_hide_a_source_effect(self):
        record = compiler_record('pragma solidity ^0.4.24;contract C{uint[] a;'
            'function add(uint x)public{a.push(x);}function corrupt(address t,bytes d)public{t.delegatecall(d);}}',
            reports=[('SWC-124', 'a.push(x)')])
        def remove_body(value):
            if isinstance(value, dict):
                if value.get('nodeType') == 'FunctionDefinition' and value.get('name') == 'corrupt':
                    value['body']['statements'] = []
                else:
                    for child in value.values(): remove_body(child)
            elif isinstance(value, list):
                for child in value: remove_body(child)
        remove_body(record['compiler_ast']['ast'])
        self.assertEqual(self.proofs(prepare_evidence(record, LABELS)['packet']), [])

    def test_counterevidence_is_present_in_model_visible_cards(self):
        data = packet('contract C{uint[] a;function add(uint x)public{a.push(x);}}',
                      'SWC-124', 'a.push(x)')
        visible = json.loads(grounded.render(data, LABELS, '')[1]['content'])
        self.assertTrue(visible['reasoning_cards'][0]['constraints'].get('mechanism_absence_proofs'))

    def test_conditional_arithmetic_wrap_does_not_force_reachable_risk(self):
        data = packet('contract C{uint credit;function f(uint x)public returns(uint){return credit-x;}}',
                      'SWC-101', 'credit-x')
        candidate = data['candidates'][0]
        reports = [f['id'] for f in data['evidence'] if f['kind'] == 'report']
        gap = dict(kind='risk_relation', evidence_id=reports[0])
        self.assertIn(gap, grounded.gap_options(data, candidate))
        value = answer(data, risk='unknown', verdict='insufficient', missing=[dict(gap, affects='risk')])
        grounded.parse_checks(json.dumps(value), data, LABELS)

