import unittest

from contract_evidence.common.schema import source_digest
from tests.collection.test_no_effect_declaration_review import compiled
from contract_evidence.evidence.model.no_effect_recall import review_report


def sample(body, helper='require(n > 0); return n;', declarations=''):
    src = ('pragma solidity 0.8.12;\ncontract Test {\n' + declarations +
           ' function validate(uint n) private pure returns (uint) { ' + helper + ' }\n'
           ' function run(uint x, uint y) public pure returns (uint) {\n' + body + '\n }\n}\n')
    raw = dict(compiled(src), id='sample')
    s = source_digest(src)
    material = dict(sources=[dict(file='F1', offset=0, compiler='0.8.12', snapshot=s,
                 lines={str(i):line for i,line in enumerate(src.splitlines(),1) if line.strip()})])
    report = dict(id='sample', snapshots=[s], retained=[], unconfirmed=[], findings={}, pending={})
    return raw, material, dict(id='sample', categories=[]), report


class RedundantPureResultTests(unittest.TestCase):
    def test_local_scalar_inputs_and_all_checks_are_repeated_in_a_consumed_call(self):
        raw, m, c, r = sample('  validate(x);\n  return validate(x);')
        candidate, report = review_report(raw, m, c, r, ['SWC-135'])
        self.assertEqual(report['retained'], ['SWC-135'])
        self.assertEqual(report['unconfirmed'], [])
        proof, = report['findings']['SWC-135']['admissible_witnesses']
        w = proof['witness']
        self.assertEqual(w['discarded']['quote'].strip(), 'validate(x);')
        self.assertEqual(w['consumed']['quote'].strip(), 'return validate(x);')
        self.assertNotEqual(w['discarded']['ast_id'], w['consumed']['ast_id'])
        self.assertEqual(w['compilation_id'], raw['compiler_ast']['integrity_sha256'])
        self.assertEqual(candidate['categories'][0]['family'], 'SWC-135')
        self.assertEqual(review_report(raw, m, candidate, report, ['SWC-135']), (candidate, report))
        self.assertFalse(r['retained'])
        self.assertFalse(c['categories'])

    def test_conditional_different_arguments_intervening_operation_or_discarded_twice(self):
        for body in ('  validate(x);\n  return y == 0 ? validate(x) : y;',
                     '  validate(x);\n  return validate(y);',
                     '  validate(x);\n  x = y;\n  return validate(x);',
                     '  validate(x);\n  validate(x);\n  return y;'):
            with self.subTest(body=body):
                raw, m, c, r = sample(body)
                self.assertEqual(review_report(raw, m, c, r, ['SWC-135'])[1]['retained'], [])

    def test_unknown_assembly_call_and_mutable_arguments_are_preserved_as_candidates_only(self):
        for body, helper in [('  validate(x);\n  return validate(x);', 'assembly { n := add(n, 1) } return n;'),
                             ('  validate(x++);\n  return validate(x++);', 'return n;')]:
            with self.subTest(helper=helper):
                raw, m, c, r = sample(body, helper)
                self.assertEqual(review_report(raw, m, c, r, ['SWC-135'])[1]['retained'], [])

    def test_scope_and_foreign_source_cannot_create_reports(self):
        raw, m, c, r = sample('  validate(x);\n  return validate(x);')
        self.assertEqual(review_report(raw, m, c, r, []), (c, r))
        r['snapshots'] = ['different']
        with self.assertRaises(ValueError):
            review_report(raw, m, c, r, ['SWC-135'])

    def test_reference_typed_helper_is_outside_scalar_certificate(self):
        body = '  validate(x);\n  return validate(x);'
        raw, m, c, r = sample(body, 'return size(abi.encode(n));',
            ' function size(bytes memory) private pure returns (uint) { return 7; }\n')
        self.assertEqual(review_report(raw, m, c, r, ['SWC-135'])[1]['retained'], [])
