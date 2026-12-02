import copy
import unittest

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.declaration_witnesses import collect_declaration_witnesses
from contract_evidence.evidence.model import diagnostic_publication
from contract_evidence.learning.small_model_schema import strip_comments
from tests.collection.test_declaration_witnesses import record


class PragmaReviewTests(unittest.TestCase):
    def setUp(self):
        self.raw = record(['^0.8.0', '>=0.8.2'])
        self.raw['id'] = 'example'
        self.scope = ['SWC-103']
        _, files = _source_files(self.raw)
        file = files['Main.sol']
        lines = strip_comments(file['source']).split('\n')
        snapshot = file['snapshot_id']
        self.material = dict(sources=[dict(file='F1', offset=0, compiler='0.8.4', snapshot=snapshot,
            lines={str(n): line for n, line in enumerate(lines, 1) if line.strip()})])
        original = dict(id='example', snapshots=[snapshot], retained=['other'], findings={'other': {'basis': 'prior'}},
                        unconfirmed=[], pending={'SWC-103': {'status': 'pending'}})
        native = collect_declaration_witnesses(self.raw, self.scope)
        sites = diagnostic_publication.assemble(self.raw, self.material, native, [])
        self.candidate, self.report = diagnostic_publication.publish(
            dict(id='example', categories=[{'family': 'other'}]), original, sites, {})
        self.audit = dict(sites=sites, confirmed={'SWC-103': [
            dict(site_id=s['site_id'], quote=s['native'][0]['source_excerpt'],
                 reason='The effective constraints allow multiple compiler releases.') for s in sites['SWC-103']]})

    def apply(self, *, report=None, scope=None):
        from contract_evidence.evidence.model.pragma_review import review
        return review(self.raw, self.material, self.candidate, self.report if report is None else report,
                      self.audit, self.scope if scope is None else scope)

    def test_publishes_all_independently_confirmed_build_ranges(self):
        original = copy.deepcopy(self.report)
        result = self.apply()
        self.assertEqual(result['retained'], ['other', 'SWC-103'])
        self.assertEqual(result['unconfirmed'], [])
        self.assertEqual(result['pending'], {})
        self.assertEqual(result['findings']['other'], original['findings']['other'])
        self.assertEqual(self.report, original)
        finding = result['findings']['SWC-103']
        self.assertEqual([c['line'] for c in finding['citations']], [2, 3])
        self.assertEqual([w['witness']['native'][0]['version_constraint']
                          for w in finding['admissible_witnesses']], ['^0.8.0', '>=0.8.2'])

    def test_extends_existing_citations_and_deduplicates_repeated_reviews(self):
        second = self.audit['confirmed']['SWC-103'].pop()
        prior = self.apply()
        self.audit['confirmed']['SWC-103'].extend([second, second])
        updated = self.apply(report=prior)
        self.assertEqual([c['line'] for c in updated['findings']['SWC-103']['citations']], [2, 3])
        self.assertEqual(self.apply(report=updated), updated)

    def test_scope_keeps_other_checks_unchanged(self):
        self.assertEqual(self.apply(scope=['SWC-102', 'SWC-108', 'SWC-111']), self.report)

    def test_archived_witness_and_target_do_not_replace_a_valid_current_build(self):
        self.raw['compiler_ast']['integrity_sha256'] = 'different-build'
        self.assertEqual(self.apply(), self.report)

    def test_stale_audit_or_candidate_cannot_supply_corroboration(self):
        self.audit['sites']['SWC-103'][0]['native'][0]['compilation_id'] = 'other-build'
        self.candidate['categories'][1]['source_sites'][1]['snapshot_id'] = 'other-site'
        self.assertEqual(self.apply(), self.report)

    def test_rejects_different_site_or_unbound_text(self):
        self.audit['confirmed']['SWC-103'][0]['quote'] = 'pragma solidity >=0.8.2;'
        self.audit['confirmed']['SWC-103'][1]['site_id'] = 'different-site'
        self.assertEqual(self.apply(), self.report)

    def test_verbatim_quote_must_exist_in_both_display_and_original_source(self):
        self.audit['confirmed']['SWC-103'] = [self.audit['confirmed']['SWC-103'][0]]
        # The displayed line masks the trailing source comment with spaces.
        self.audit['confirmed']['SWC-103'][0]['quote'] = 'pragma solidity ^0.8.0;    '
        self.assertEqual(self.apply(), self.report)

    def test_refuses_mixed_report_raw_and_judgment_source(self):
        self.report['id'] = 'different'
        with self.assertRaises(ValueError):
            self.apply()
        self.report['id'] = self.raw['id']
        for field, value in [('snapshot', 'not-this-source'), ('compiler', '0.8.20'), ('lines', {})]:
            with self.subTest(field):
                old = self.material['sources'][0][field]
                self.material['sources'][0][field] = value
                with self.assertRaises(ValueError):
                    self.apply()
                self.material['sources'][0][field] = old
