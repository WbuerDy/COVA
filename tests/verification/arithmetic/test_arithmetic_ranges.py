"""Compiler-bound arithmetic ranges without assuming a reachable storage value."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, constraints, validate_assessment
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record
from tests.evidence.protocol.test_evidence_grounded import answer

ROOT = PROJECT_ROOT
LABELS = ['SWC-101', 'no_target']


def compiled_record(body, quotes, params='uint x,uint d', declarations='uint n;', exact=True):
    source = 'pragma solidity 0.4.26;contract C{' + declarations + 'function f(' + params + ')public{' + body + '}}'
    item = record(source, [('SWC-101', q) for q in quotes])
    if exact:
        for report, quote in zip(item['evidence'], quotes):
            start = source.index(quote)
            report['location_range'] = dict(start=start, end=start+len(quote), quote=quote)
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(item, ROOT / '.local-runtime/solcx', Path(tmp) / 'compile',
                              compiler=ROOT / '.local-runtime/solcx/solc-v0.4.26')
    if item['compiler_ast']['status'] != 'ok':raise AssertionError(item['compiler_ast'])
    return item


def packet(item):
    return grounded.prepare_evidence(item, LABELS)['packet']


class ExactArithmeticRangeBindingTests(unittest.TestCase):
    def test_nested_exact_ranges_bind_distinct_reported_operations(self):
        p = packet(compiled_record('n=x%d+1;', ['x%d', 'x%d+1']))
        facts = {f['id']: f for f in p['evidence']}
        reports = [f for f in p['evidence'] if f['kind'] == 'report']
        self.assertEqual(len(reports), 2)
        self.assertEqual([len(r['operation_ids']) for r in reports], [1, 1])
        self.assertEqual({facts[r['operation_ids'][0]]['expression']['operator'] for r in reports}, {'%', '+'})
        for report in reports:self.assertEqual(report['operation_ids'], report['direct_operation_ids'])

    def test_precise_offsets_disambiguate_same_line_duplicate_text(self):
        item = compiled_record('n=x%d+1;n=x%d+1;', ['x%d+1'])
        p = packet(item)
        report = next(f for f in p['evidence'] if f['kind'] == 'report')
        self.assertEqual(len(report['operation_ids']), 1)
        self.assertEqual(report['operation_ids'], report['direct_operation_ids'])
        del item['evidence'][0]['location_range']
        unlocated = packet(item)
        r = next(f for f in unlocated['evidence'] if f['kind'] == 'report')
        self.assertGreater(len(r['operation_ids']), 1)
        self.assertFalse(r.get('direct_operation_ids'))

    def test_contradictory_exact_offsets_and_multisite_quotes_do_not_narrow(self):
        item = compiled_record('n=x%d+1;n=x-d;', ['x%d+1'])
        item['evidence'][0]['location_range']['start'] += 1
        p = packet(item)
        self.assertFalse(any(f.get('direct_operation_ids') for f in p['evidence'] if f['kind'] == 'report'))
        item = compiled_record('n=x%d+1;n=x-d;', ['x%d+1'])
        item['evidence'][0]['quotes'].append('x-d')
        p = packet(item)
        r = next(f for f in p['evidence'] if f['kind'] == 'report')
        self.assertFalse(r.get('direct_operation_ids'))
        facts = {f['id']: f for f in p['evidence']}
        self.assertEqual({facts[oid]['expression']['operator'] for oid in r['operation_ids']}, {'%', '+', '-'})


class ArithmeticRangeProofTests(unittest.TestCase):
    def proofs(self, p):
        return constraints(p, p['candidates'][0])['blocking_proofs']

    def test_modulo_bounds_outer_addition_but_does_not_prove_nonzero_divisor(self):
        p = packet(compiled_record('n=x%d+1;', ['x%d+1']))
        proofs = self.proofs(p)
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0]['result_bounds'], [1, 2**256-1])
        self.assertTrue(proofs[0]['premises'])
        self.assertFalse(grounded.gap_options(p, p['candidates'][0]))
        modulo = packet(compiled_record('n=x%d+1;', ['x%d']))
        self.assertFalse(self.proofs(modulo))
        self.assertTrue(grounded.gap_options(modulo, modulo['candidates'][0]))

    def test_range_arithmetic_widths_and_widening(self):
        for expr, params, expected in (
            ('x%16+1', 'uint8 x,uint8 d', [1, 16]),
            ('(x%16)*16', 'uint8 x,uint8 d', [0, 240]),
            ('uint16(x)+d', 'uint8 x,uint8 d', [0, 510]),
            ('uint16(x)+1', 'uint8 x,uint8 d', [1, 256]),
            ('(x%16+16)-(d%16)', 'uint8 x,uint8 d', [1, 31]),
        ):
            with self.subTest(expr=expr):
                proofs = self.proofs(packet(compiled_record('n='+expr+';', [expr], params=params)))
                self.assertEqual(len(proofs), 1)
                self.assertEqual(proofs[0]['result_bounds'], expected)

    def test_unsafe_nested_arithmetic_narrowing_and_signed_inputs_stay_open(self):
        for expr, params in (
            ('x%d+2', 'uint x,uint d'),
            ('(x+1)%16+1', 'uint x,uint d'),
            ('(x%17)*16', 'uint8 x,uint8 d'),
            ('uint8(x)+1', 'uint x,uint d'),
            ('uint(int(x)+1)', 'uint x,uint d'),
            ('x/d', 'uint x,uint d'),
            ('x%d', 'uint x,uint d'),
        ):
            with self.subTest(expr=expr):
                self.assertFalse(self.proofs(packet(compiled_record('n='+expr+';', [expr], params=params))))

    def test_hash_and_state_reads_supply_ranges_not_reachable_values(self):
        expr = 'uint256(keccak256(abi.encodePacked(x)))%d+1'
        p = packet(compiled_record('n='+expr+';', [expr], params='uint x', declarations='uint n;uint d;'))
        proofs = self.proofs(p)
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0]['result_bounds'], [1, 2**256-1])
        self.assertFalse(constraints(p,p['candidates'][0]).get('arithmetic_execution_witnesses'))
        dangerous = 'uint256(keccak256(abi.encodePacked(x+1)))%d+1'
        self.assertFalse(self.proofs(packet(compiled_record('n='+dangerous+';', [dangerous],
            params='uint x', declarations='uint n;uint d;'))))

    def test_unknown_or_incomplete_certificate_inputs_are_rejected(self):
        original = packet(compiled_record('n=x%d+1;', ['x%d+1']))
        for mutation in ('compiler', 'type', 'lexical', 'deferred', 'direct', 'unknown_expression'):
            with self.subTest(mutation=mutation):
                p = copy.deepcopy(original); c = p['candidates'][0]
                oid = bindings(p,c)['reported_operations'][0]
                op = next(f for f in p['evidence'] if f['id']==oid)
                if mutation=='compiler':p['compiler']={'status':'unknown'}
                if mutation=='type':op['expression'].pop('bits')
                if mutation=='lexical':op['indexing_mode']='lexical'
                if mutation=='deferred':c['deferred_evidence_ids']=['not_supplied']
                if mutation=='direct':
                    for f in p['evidence']:
                        if f['kind']=='report':f.pop('direct_operation_ids',None)
                if mutation=='unknown_expression':op['expression']['operands'][0]={'kind':'unknown_expression'}
                self.assertFalse(self.proofs(p))

    def test_every_reported_site_must_be_in_range(self):
        for second, expected in [('d-0', 2), ('d-x', 0)]:
            item = compiled_record('n=x-0;n='+second+';', ['x-0'], exact=False)
            item['evidence'][0]['quotes'].append(second)
            self.assertEqual(len(self.proofs(packet(item))), expected)

    def test_missing_report_operation_cannot_be_treated_as_complete_coverage(self):
        from contract_evidence.evidence.model.evidence_packet import validate_packet
        item = compiled_record('n=x-0;n=d-x;', ['x-0'], exact=False)
        item['evidence'][0]['quotes'].append('d-x')
        p = packet(item); c = p['candidates'][0]
        reported = bindings(p,c)['reported_operations']
        self.assertEqual(len(reported), 2)
        c['evidence_ids'].remove(reported[-1])
        validate_packet(p)
        self.assertFalse(self.proofs(p))
        self.assertTrue(grounded.gap_options(p,c))

    def test_certificate_controls_parser_and_requires_its_operation_citation(self):
        p = packet(compiled_record('n=x%d+1;', ['x%d+1']))
        c = p['candidates'][0]; oid = bindings(p,c)['reported_operations'][0]
        valid = answer(p, protection='blocks', verdict='refuted')
        review = valid['checks'][c['id']]; review['protection_evidence']=[oid]
        checks, _ = grounded.parse_checks(json.dumps(valid),p,LABELS)
        self.assertEqual(checks[0]['verdict'],'refuted')
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(answer(p)),p,LABELS)
        wrong=copy.deepcopy(review); wrong['protection_evidence']=[]
        with self.assertRaises(ValueError):validate_assessment(p,c,wrong)


if __name__ == '__main__':
    unittest.main()
