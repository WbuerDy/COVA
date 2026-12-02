import copy
import unittest

from contract_evidence.common.schema import source_digest
from tests.collection.test_no_effect_declaration_review import compiled


SOURCE = """pragma solidity 0.8.12;
contract Example {
    uint private counter;
    function positive(uint n) internal pure returns (uint) { require(n > 0); return n; }
    function touch() private returns (uint) { return ++counter; }
    function check(uint n) public returns (uint) {
        positive(n);
        touch();
        return positive(n);
    }
}
"""


class UnusedResultCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = dict(compiled(SOURCE), id='example')
        cls.material = dict(sources=[dict(file='F1', offset=0, compiler='0.8.12', snapshot=source_digest(SOURCE),
            lines={str(n): text for n, text in enumerate(SOURCE.splitlines(), 1) if text.strip()})])

    def setUp(self):
        self.candidate = dict(id='example', categories=[{'family': 'untouched'}])
        self.audit = dict(sites={}, confirmed={})

    def expand(self, *, raw=None, material=None, candidate=None, audit=None, scope=('SWC-135',)):
        from contract_evidence.evidence.model.unused_result_candidates import expand
        return expand(raw or self.raw, material or self.material, candidate or self.candidate, audit or self.audit, scope)

    def test_only_standalone_compiler_resolved_pure_result_becomes_a_candidate(self):
        candidate, audit = self.expand()
        card = candidate['categories'][1]
        self.assertEqual(card['family'], 'SWC-135')
        self.assertEqual([s['lines'] for s in card['source_sites']], [[7]])
        site, = audit['sites']['SWC-135']
        self.assertEqual(card['entry_ids'], [site['site_id']])
        self.assertEqual(card['source_sites'][0]['signal_id'], site['site_id'])
        self.assertEqual(audit['confirmed'], {})
        witness, = site['native']
        self.assertEqual(witness['callee_name'], 'positive')
        self.assertEqual(witness['return_types'], ['uint256'])
        self.assertEqual(witness['callee_file'], 'T.sol')
        self.assertIn('positive(uint n)', witness['callee_signature'])
        self.assertIn('revert', witness['observation'])
        self.assertEqual(self.candidate['categories'], [{'family': 'untouched'}])
        self.assertEqual(self.audit, {'sites': {}, 'confirmed': {}})

    def test_replay_preserves_prior_sites_and_reviews_without_duplicates(self):
        candidate, audit = self.expand()
        audit['sites']['SWC-135'][0]['source_model'].append({'reason': 'earlier assessment'})
        audit['confirmed']['SWC-135'] = [{'site_id': 'another-prior-site'}]
        updated = self.expand(candidate=candidate, audit=audit)
        self.assertEqual(updated, (candidate, audit))

    def test_mismatched_site_identities_cannot_replace_prior_evidence(self):
        candidate, audit = self.expand()
        candidate['categories'][1]['source_sites'][0]['start'] += 1
        with self.assertRaises(ValueError):
            self.expand(candidate=candidate, audit=audit)

    def test_scope_compiler_and_source_inputs_must_match(self):
        self.assertEqual(self.expand(scope=['SWC-103']), (self.candidate, self.audit))
        wrong = copy.deepcopy(self.raw)
        wrong['compiler_ast']['integrity_sha256'] = 'different-build'
        self.assertEqual(self.expand(raw=wrong), (self.candidate, self.audit))
        with self.assertRaises(ValueError):
            self.expand(candidate=dict(id='another', categories=[]))
        wrong_material = copy.deepcopy(self.material)
        wrong_material['sources'][0]['lines']['7'] = '        touch();'
        with self.assertRaises(ValueError):
            self.expand(material=wrong_material)
