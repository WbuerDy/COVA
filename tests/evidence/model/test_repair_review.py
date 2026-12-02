import json
import unittest

from contract_evidence.evidence.model import repair_review, repair_corroboration


class RepairReviewTests(unittest.TestCase):
    def setUp(self):
        self.material = dict(sources=[dict(file='F1', offset=0, snapshot='snapshot', compiler='0.5.17',
            lines={'1': 'function entry() public {', '2': '  effect();', '3': '}'})],
            cards={family: dict(definition=family, subtypes=[], sites=[]) for family in ('alpha', 'beta')})

    def witness(self, name):
        return dict(family=name, operation=2, consequence=2, violated_property='A promised property is broken.',
                    correction='Checking the operation result would enforce the property.')

    def test_preserves_two_independent_witnesses(self):
        text = json.dumps(dict(findings=[self.witness(f) for f in ('alpha', 'beta')]))
        parsed = repair_review.parse(text, self.material)
        self.assertEqual(set(parsed), {'alpha', 'beta'})
        self.assertEqual(parsed['alpha']['operation']['snapshot'], 'snapshot')
        self.assertEqual(parsed['alpha']['consequence']['quote'], '  effect();')

    def test_foreign_lines_cannot_supply_a_witness(self):
        with self.assertRaises(ValueError):
            repair_review.parse(json.dumps(dict(findings=[dict(self.witness('alpha'), operation=4)])), self.material)
        with self.assertRaises(ValueError):
            repair_review.parse(json.dumps(dict(findings=[self.witness('other')])), self.material)

    def test_empty_report_is_valid(self):
        self.assertEqual(repair_review.parse('{"findings":[]}', self.material), {})

    def repair_candidates(self, op, status=None):
        result = repair_review.parse(json.dumps(dict(findings=[self.witness('alpha')])), self.material)
        report = dict(snapshots=['snapshot'], findings=result, error=None)
        direct = dict(findings={'alpha': dict(operation=dict(file='F1', line=op, quote=self.material['sources'][0]['lines'][str(op)]),
                                            consequence=result['alpha']['consequence'])})
        attestation = {} if status is None else {'alpha': dict(status=status, witness=result['alpha'])}
        return repair_corroboration.corroborate(self.material, report, direct, attestation, {}, None)

    def test_requires_bound_operation_in_another_review(self):
        self.assertEqual(set(self.repair_candidates(2)), {'alpha'})
        self.assertEqual(self.repair_candidates(1), {})

    def test_refuted_same_operation_does_not_reopen_via_repair(self):
        self.assertEqual(self.repair_candidates(2, 'REFUTED'), {})
