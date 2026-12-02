"""An opt-in shortlist resolves a model's value statement to auditable operations."""
import unittest
from argparse import ArgumentParser

from contract_evidence.collection.category_candidates import build_category_candidates
from tests.collection.test_candidate_discovery_randomness import compiler_record
from tests.collection import test_category_candidates as fixtures


class CandidateReviewProfileTests(unittest.TestCase):
    model_pool = fixtures.CategoryCandidateTests.model_pool
    review = 'evidence-review-v2'

    def sample(self, initializer, *, legacy=False):
        source = ('pragma solidity ^0.4.24; contract C {'
                  'function join(uint a,uint b) internal pure returns(uint){return a;}'
                  'function sample(uint x,uint y) public pure returns(uint){\n'
                  'uint amount = ' + initializer + ';\nreturn amount;}}')
        record = compiler_record(source, legacy=legacy)
        return self.model_pool(record, [('model', 'uint amount = ' + initializer, 'SWC-101')])

    def test_model_initializer_locations_keep_proposal_provenance(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                aligned, pool = self.sample('join(\nx + 1,\ny * 2)', legacy=legacy)
                self.assertEqual(build_category_candidates(aligned, pool, shortlist=True), [])
                rows = build_category_candidates(aligned, pool, shortlist=True, profile=self.review)
                row, = rows
                self.assertEqual(row['family'], 'arithmetic')
                points = row['neural_sites']
                self.assertEqual([s['quote'] for s in points], ['x + 1', 'y * 2'])
                self.assertEqual([s['lines'] for s in points], [[3], [4]])
                for s in points:
                    self.assertEqual(s['proposed_ast_id'], pool['signals'][0]['proposal']['ast_node_id'])
                    self.assertNotEqual(s['proposed_ast_id'], s['ast_id'])
                    self.assertEqual(s['signal_id'], 'model')
                    self.assertFalse(s['static_vote'])

    def test_tampered_owner_and_excess_argument_branches_abstain(self):
        for expr, change in [('join(x + 1, y * 2)', True), ('join(x + 1, join(y * 2, x - 3))', False),
                             ('join(x, y)', False)]:
            with self.subTest(expr=expr):
                aligned, pool = self.sample(expr)
                if change:
                    pool['signals'][0]['binding']['function_ast_id'] += 1
                self.assertEqual(build_category_candidates(aligned, pool, shortlist=True, profile=self.review), [])

    def test_review_requires_explicit_shortlist(self):
        with self.assertRaisesRegex(ValueError, 'shortlist'):
            build_category_candidates({}, profile=self.review)
        with self.assertRaisesRegex(ValueError, 'profile'):
            build_category_candidates({}, shortlist=True, profile='typo')

    def test_inspect_can_select_the_evidence_profile(self):
        from contract_evidence.runtime.joint_cli import add_commands
        parser = ArgumentParser()
        add_commands(parser.add_subparsers())
        args = parser.parse_args(['inspect', '--records', 'in.json', '--output', 'out.json',
                                  '--candidate-profile', self.review])
        self.assertEqual(args.candidate_profile, self.review)

    def test_inspect_records_the_selected_review_profile_in_its_output(self):
        from contract_evidence.runtime.joint_cli import add_commands, run_command
        parser = ArgumentParser()
        add_commands(parser.add_subparsers(dest='command'))
        args = parser.parse_args(['inspect', '--records', 'in', '--output', 'out',
                                  '--candidate-profile', 'evidence-review-v3', '--judgment-cards'])
        record = compiler_record('pragma solidity ^0.4.24; contract C {}')
        stored = []
        run_command(args, lambda _: [record], lambda _, rows: stored.extend(rows))
        self.assertEqual(stored[0]['candidate_profile'], 'evidence-review-v3')

    def test_review_card_preserves_the_roles_and_linked_operations(self):
        from contract_evidence.evidence.model.family_judgment import build_judgment_material
        aligned, pool = self.sample('join(\nx + 1,\ny * 2)')
        path, file = next(iter(aligned['files'].items()))
        from contract_evidence.source.alignment_scopes import verified_ast_context
        from contract_evidence.collection.review_evidence import bound_site
        ctx = verified_ast_context(file['index'])
        def locate(expr):
            anchor = next(a for a in file['index']['anchors'] if a['text'] == expr)
            return bound_site(anchor, ctx, path, file['source'])
        first = dict(locate('x + 1'), category='arithmetic', rule='fixture',
                     evidence_role='review_hypothesis', rationale='Check how the two inputs are combined.',
                     related_evidence=[dict(locate('y * 2'), role='other_input')])
        card, = build_judgment_material(aligned, [
            dict(family='arithmetic', categories=['arithmetic'], source_sites=[first])])['cards'].values()
        self.assertEqual([s['line'] for s in card['sites']], [3, 4])
        observation, = card['observations']
        self.assertEqual(observation['related_evidence'], [dict(role='other_input', file='F1', line=4)])
        self.assertEqual(observation['rationale'], first['rationale'])
