import copy
import unittest

from contract_evidence.source.alignment_scopes import verified_ast_context
from tests.collection import test_report_locations as fixtures


def bound(source):
    _, primary, files = fixtures.ReportLocationTests().prepared('pragma solidity 0.8.28;\n' + source, '0.8.28')
    index = files[primary]['index']
    return index, verified_ast_context(index)


def sites(index, ctx):
    from contract_evidence.collection.authorization_review import authorization_sites
    return list(authorization_sites(index, ctx))


SOLO = """
contract Registry {
    address controller;
    mapping(address => bool) members;
    mapping(address => uint) units;
    uint number;
    event DelegateChanged(address account);
    modifier admitted() { require(members[msg.sender]); _; }
    function select(address next) external { controller = next; emit DelegateChanged(next); }
    function enable(address who) external { members[who] = true; }
    function adjust(uint n) external { require(msg.sender == controller); number = n; }
    function enter() external admitted { number++; }
    function gated(address who) external admitted { members[who] = false; }
    function guarded(address next) external { require(msg.sender == controller); controller = next; }
    function ordinary(address who, uint n) external { units[who] = n; }
}
"""


class AuthorizationReviewTests(unittest.TestCase):
    def test_authority_slot_links_exact_write_and_independently_used_guard(self):
        index, ctx = bound(SOLO)
        output = sites(index, ctx)
        pairs = {(s['anchor']['text'], role, a['text']) for s in output for role, a in s['related']}
        self.assertIn(('controller = next', 'caller_guard', 'require(msg.sender == controller)'), pairs)
        self.assertIn(('members[who] = true', 'caller_guard', 'require(members[msg.sender])'), pairs)
        self.assertEqual({s['anchor']['text'] for s in output}, {'controller = next', 'members[who] = true', 'members[who] = false'})
        self.assertTrue(all(s['family'] == 'access_control' and isinstance(s['rank'], int) and
                            s['rationale'] and s['rule'] for s in output))

    def test_subject_checked_and_account_debited_are_two_source_bound_parameters(self):
        index, ctx = bound("""
        contract Meter {
            mapping(address => uint) units;
            function difference(address checked, address charged, uint n) external {
                require(msg.sender == checked);
                units[charged] -= n;
            }
            function same(address charged, uint n) external {
                require(msg.sender == charged);
                units[charged] -= n;
            }
            function linked(address checked, address charged, uint n) external {
                require(msg.sender == checked); require(charged == checked);
                units[charged] -= n;
            }
            function credit(address checked, address charged, uint n) external {
                require(msg.sender == checked); units[charged] += n;
            }
        }""")
        out = sites(index, ctx)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]['anchor']['text'], 'units[charged] -= n')
        self.assertEqual([(k, v['text']) for k,v in out[0]['related']],
                         [('caller_guard', 'require(msg.sender == checked)')])

    def test_enabled_role_and_affected_account_can_form_a_review_pair(self):
        index, ctx = bound("""
        interface I { function transferFrom(address from, address to, uint256 n) external returns(bool); }
        contract Gate {
            mapping(address => bool) admitted;
            mapping(address => uint) points;
            I token;
            modifier member() { require(admitted[msg.sender]); _; }
            function adjust(address account, uint n) external member { points[account] -= n; }
            function move(address account, address to, uint n) external {
                require(admitted[msg.sender]); token.transferFrom(account,to,n);
            }
            function own(uint n) external member { points[msg.sender] -= n; }
            function later(address account, uint n) external {
                points[account] -= n; require(admitted[msg.sender]);
            }
        }""")
        out = sites(index, ctx)
        self.assertEqual({s['anchor']['text'] for s in out},
                         {'points[account] -= n', 'token.transferFrom(account,to,n)'})
        self.assertTrue(all(s['related'][0][1]['text'] == 'require(admitted[msg.sender])' for s in out))

    def test_local_pairs_inside_larger_function_and_custom_error_guard(self):
        index, ctx = bound("""
        contract Registry {
            error Unavailable(); address manager; mapping(address => bool) ok;
            mapping(address => uint) data; uint tick;
            function update(address a, uint n) external {
                tick++;
                if (n != 0) {
                    if (msg.sender != manager) { revert Unavailable(); }
                    uint x = n;
                    data[a] = x;
                    tick++;
                }
                if (!ok[msg.sender]) revert Unavailable();
                data[a] -= n;
            }
            function opposite(address a) external {
                if (msg.sender == manager) revert Unavailable();
                data[a] = 0;
            }
            function noJoin(address a, bool branch) external {
                if (branch) { require(msg.sender == manager); }
                data[a] = 0;
            }
        }""")
        out = sites(index, ctx)
        self.assertEqual({s['anchor']['text'] for s in out}, {'data[a] = x', 'data[a] -= n'})
        self.assertTrue(all(s['related'][0][0] == 'caller_guard_revert' for s in out))

    def test_verified_signer_and_separately_supplied_authority_replacement(self):
        index, ctx = bound("""
        contract Delegate {
            address principal; uint value;
            function use(uint n) external { require(msg.sender == principal); value = n; }
            function update(bytes32 digest, uint8 v, bytes32 r, bytes32 s, address next) external {
                require(ecrecover(digest, v, r, s) == principal); principal = next;
            }
            function boundToNext(uint8 v, bytes32 r, bytes32 s, address next) external {
                require(ecrecover(keccak256(abi.encode(next)),v,r,s) == principal); principal = next;
            }
        }""")
        out = sites(index, ctx)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]['anchor']['text'], 'principal = next')
        self.assertEqual({role for role, _ in out[0]['related']}, {'signature_guard','caller_guard'})

    def test_shadowed_state_unused_modifier_read_only_checks_and_unrelated_state_abstain(self):
        index, ctx = bound("""
        contract Notes {
            address holder;
            modifier unused() { require(msg.sender == holder); _; }
            function read() external view returns(uint) { require(msg.sender == holder); return 1; }
            function write(address who) external { holder=who; }
        }
        contract Other {
            address holder; uint n;
            function set(uint x) external { require(msg.sender == holder); n = x; }
            function temp(address holder, address next) external pure returns(address) {
                holder = next; return holder;
            }
        }""")
        self.assertEqual(sites(index, ctx), [])

    def test_foreign_snapshot_lexical_or_displaced_anchors_do_not_join(self):
        index, ctx = bound(SOLO)
        self.assertEqual(sites(index, dict(ctx, snapshot_id='different')), [])
        changed = copy.deepcopy(index)
        for a in changed['anchors']:
            if a['text'] in ('controller = next', 'members[who] = true', 'members[who] = false'):
                a['indexing_mode'] = 'lexical' if 'members' in a['text'] else 'ast'
                if a['indexing_mode'] == 'ast':
                    a['start'] += 1
        self.assertEqual(sites(changed, ctx), [])
