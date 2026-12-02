"""Review questions distinguish callers, mutable progress conditions and their effects."""
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.alignment_scopes import verified_ast_context
from tests.collection.test_semantic_alignment import compiled


def rules(src):
    from contract_evidence.collection.policy_review import policy_sites
    record = compiled('pragma solidity 0.8.28; ' + src, version='0.8.28')
    file, = align_candidates(record)['files'].values()
    index = file['index']
    return [(s['family'], s['rule'], s['anchor']['text'], {k:a['text'] for k,a in s['related']})
            for s in policy_sites(index, verified_ast_context(index))]


class PolicyTests(unittest.TestCase):
    def test_identity_check_is_paired_with_failure(self):
        src = '''contract C {error Rejected(); uint n;
        function set(address account,uint v) external {if(msg.sender != account) revert Rejected(); n=v;} }'''
        row, = rules(src)
        self.assertEqual(row[:3], ('access_control','principal_rejection_condition','msg.sender != account'))
        self.assertEqual(row[3]['rejection'], 'revert Rejected()')
        self.assertEqual(rules(src.replace('msg.sender != account', 'address(7) != account')), [])
        balance = src.replace('uint n;', 'uint n; mapping(address=>uint) balance;').replace(
            'msg.sender != account', 'balance[msg.sender] < v')
        self.assertEqual(rules(balance), [])

    def test_mutable_bound_requires_distinct_real_writer(self):
        src = '''contract C {uint limit; uint count; error Rejected();
        function set(uint n) external {limit=n;}
        function record(uint n) external {if(n > limit) revert Rejected(); count=n;} }'''
        row, = rules(src)
        self.assertEqual(row[:3], ('denial_of_service','mutable_state_rejection_condition','n > limit'))
        self.assertEqual(row[3]['other_storage_write'], 'limit=n')
        self.assertEqual(rules(src.replace('limit=n;', 'count=n;')), [])

    def test_loop_requires_storage_sized_bound_and_indexed_work(self):
        src = '''contract C {uint[] data; mapping(uint=>uint) records;
        function sync() external {for(uint i=0; i<data.length; ++i) {records[i]=data[i];}} }'''
        row, = rules(src)
        self.assertEqual(row[:3], ('denial_of_service','storage_sized_iteration_with_effect','i<data.length'))
        self.assertEqual(row[3]['per_iteration_effect'],'records[i]=data[i]')
        self.assertEqual(rules(src.replace('data.length', '4')), [])

    def test_state_update_after_completed_typed_call(self):
        src = '''interface Peer{function record(uint n) external;} contract C {uint count; Peer peer;
        function sync(uint n) external {peer.record(n); count=n;} }'''
        row, = rules(src)
        self.assertEqual(row[:3],('reentrancy','external_call_before_storage_commit','peer.record(n)'))
        self.assertEqual(row[3]['subsequent_storage_write'], 'count=n')
        self.assertEqual(rules(src.replace('peer.record(n); count=n;', 'count=n; peer.record(n);')), [])
