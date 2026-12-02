"""Operation-first retrieval and bounded, reproducible within-family ranking."""
from argparse import ArgumentParser
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.category_candidates import build_category_candidates
from tests.collection.test_semantic_alignment import compiled


class OperationShortlistTests(unittest.TestCase):
    def test_mutable_account_record_consumed_by_other_routine(self):
        code = """pragma solidity 0.8.28; contract Meter {
        mapping(address=>uint256) units;
        function decrease(address who, uint n) external {units[who] -= n;}
        function mine() external view returns(uint){return units[msg.sender];}
        }"""
        for profile in ('evidence-operations-v4', 'evidence-review-v4'):
            sample = align_candidates(compiled(code,version='0.8.28'))
            rows = build_category_candidates(sample, shortlist=True, profile=profile)
            sites = [s for r in rows for s in r['source_sites'] if s.get('rule') == 'external_account_storage_effect']
            site, = sites
            self.assertEqual(site['quote'], 'units[who] -= n')
            self.assertEqual({s['role'] for s in site['related_evidence']},
                             {'entry_account', 'caller_indexed_record'})
        for change in [code.replace('units[msg.sender]', 'units[address(17)]'),
                       code.replace('units[who] -= n;', 'require(who == msg.sender); units[who] -= n;')]:
            rows = build_category_candidates(align_candidates(compiled(change, version='0.8.28')),
                                             shortlist=True, profile='evidence-review-v4')
            self.assertFalse(any(s.get('rule')=='external_account_storage_effect' for r in rows for s in r['source_sites']))

    def test_old_profile_and_default_budget(self):
        from contract_evidence.runtime.joint_cli import add_commands
        p = ArgumentParser()
        add_commands(p.add_subparsers())
        for version in ('evidence-review-v4','evidence-operations-v4'):
            self.assertEqual(p.parse_args(['inspect','--records','in','--output','out','--candidate-profile',version]).candidate_profile,version)
        self.assertEqual(p.parse_args(['inspect','--records','in','--output','out']).candidate_profile,'v1')

    def test_budget_preserves_related_nodes_and_deduplicates_primary_operations(self):
        from contract_evidence.collection.operation_ranking import top_operations
        def site(i, **extras):
            return dict(file='C.sol', snapshot_id='compiled', ast_id=i, **extras)
        primary = site(3, evidence_role='review_hypothesis', related_evidence=[{'ast_id':6}])
        row = dict(source_sites=[site(3),site(1),primary,site(2)], neural_sites=[site(4)])
        selected = top_operations(row)
        self.assertEqual([s['ast_id'] for s in selected], [3,1,2])
        self.assertEqual(selected[0]['related_evidence'], [{'ast_id':6}])

    def test_features_disregard_comments_strings_and_identifier_names(self):
        from contract_evidence.collection.operation_ranking import operation_features
        self.assertEqual(operation_features('counter += size'),operation_features('x += y /* transferFrom */'))
        self.assertNotIn('asset_operation', operation_features('revert("safeTransferFrom")'))
        self.assertIn('asset_operation', operation_features('token.safeTransferFrom(sender,to,value)'))
        self.assertIn('ordered_comparison', operation_features('offset < entries.length'))
