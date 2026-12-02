import copy
import unittest

from contract_evidence.common.schema import source_digest
from tests.collection.test_no_effect_declaration_review import compiled


SOURCE = """pragma solidity 0.8.12;
interface I {
    function transfer(address, uint) external returns (bool);
    function transferFrom(address, address, uint) external returns (bool);
    function transfer(uint) external returns (bool);
    function balanceOf(address) external view returns(uint);
    function transfer(address, bytes memory) external;
}
contract Test {
    bool enabled;
    function record(I x, address payable a) external {
        x.transfer(a, 1);
        require(x.transferFrom(a, a, 1));
        x.transfer(1);
        x.transfer(a, bytes(""));
        a.send(0);
        (bool ok,) = a.call("");
        require(ok);
        require(enabled = true);
        require(enabled == true);
        enabled = false;
        if (enabled = false) { enabled = true; }
    }
}
"""


class OperationRecallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = dict(compiled(SOURCE), id='unit')
        cls.material = dict(sources=[dict(file='F1', offset=0, snapshot=source_digest(SOURCE), compiler='0.8.12',
            lines={str(n): text for n, text in enumerate(SOURCE.splitlines(), 1) if text.strip()})])

    def review(self, raw=None, scope=('SWC-104', 'SWC-129')):
        from contract_evidence.evidence.model import operation_recall as review
        raw = self.raw if raw is None else raw
        candidate = dict(id='unit', categories=[])
        report = dict(id='unit', snapshots=[source_digest(SOURCE)], findings={}, retained=[], unconfirmed=[], pending={})
        return review.add_witnesses(raw, self.material, candidate, report, review.collect(raw, scope))

    def test_callee_signature_and_unused_status_are_both_required(self):
        _, report = self.review()
        hits = report['findings']['unchecked_low_level_calls']['citations']
        self.assertEqual({x['quote'].strip() for x in hits}, {'x.transfer(a, 1);', 'a.send(0);'})
        self.assertEqual([p['witness']['category'] for p in report['findings']['unchecked_low_level_calls']['admissible_witnesses']], ['SWC-104']*2)

    def test_plain_assignment_only_when_used_directly_as_a_guard(self):
        _, report = self.review()
        self.assertEqual({x['quote'].strip() for x in report['findings']['SWC-129']['citations']},
                         {'require(enabled = true);', 'if (enabled = false) { enabled = true; }'})

    def test_scope_failed_build_and_repeat_review(self):
        from contract_evidence.evidence.model import operation_recall as review
        self.assertEqual(self.review(scope=[])[1]['retained'], [])
        self.assertEqual(self.review(dict(self.raw, compiler_ast={}))[1]['retained'], [])
        cand, report = self.review(scope=['SWC-104'])
        self.assertEqual(report['retained'], ['unchecked_low_level_calls'])
        self.assertEqual(review.add_witnesses(self.raw, self.material, cand, report,
            review.collect(self.raw,['SWC-104'])), (cand, report))
        bad = copy.deepcopy(self.material)
        bad['sources'][0]['snapshot'] = '0' * 64
        with self.assertRaises(ValueError):
            review.add_witnesses(self.raw, bad, cand, report, review.collect(self.raw,['SWC-104']))

    def test_advisory_is_retained_with_source_and_never_published_as_a_build_error(self):
        from contract_evidence.evidence.model import operation_recall as review
        cand, report = self.review(scope=[])
        advisory = dict(review.collect(self.raw, ['SWC-129'])[0], category='SWC-111', basis='solc:builtin_now_migration')
        result = review.add_witnesses(self.raw, self.material, cand, report, [advisory])
        self.assertEqual(result[0]['categories'][0]['family'], 'SWC-111')
        self.assertEqual(result[1]['unconfirmed'], ['SWC-111'])
        self.assertEqual(result[1]['retained'], [])
        self.assertEqual(result[1]['migration_notes'][0]['witness'], advisory)
        self.assertEqual(review.add_witnesses(self.raw, self.material, *result, [advisory]), result)

    def test_complete_compiler_diagnostic_includes_unqualified_state_declaration(self):
        from contract_evidence.evidence.model import operation_recall as review
        cand, report = self.review(scope=[])
        witnesses = review.build_diagnostics(self.raw, ['SWC-108'])
        result = review.add_witnesses(self.raw, self.material, cand, report, witnesses)[1]
        self.assertEqual(result['retained'], ['SWC-108'])
        self.assertEqual([c['quote'].strip() for c in result['findings']['SWC-108']['citations']], ['bool enabled;'])
        self.assertEqual(review.build_diagnostics(self.raw, []), [])
