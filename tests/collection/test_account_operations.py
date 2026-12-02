import unittest

from contract_evidence.source.alignment_scopes import verified_ast_context
from tests.collection import test_report_locations as fixtures


TOKEN = """
interface Unit {
    function transferFrom(address from, address to, uint256 n) external returns(bool);
    function balanceOf(address x) external view returns(uint256);
}
"""


def candidates(body, prelude=TOKEN):
    from contract_evidence.collection.account_operations import account_sites
    source = 'pragma solidity 0.8.28;\n' + prelude + '\ncontract Desk { Unit t; ' + body + '}'
    _, primary, files = fixtures.ReportLocationTests().prepared(source, '0.8.28')
    index = files[primary]['index']
    ctx = verified_ast_context(index)
    return [(s['rule'], s['anchor']['text'], {r:a['text'] for r,a in s['related']})
            for s in account_sites(index, ctx)]


class AccountOperationsTests(unittest.TestCase):
    def test_source_operand_uses_verified_standard_argument_position(self):
        source = """
        function choose(address a, address dest, uint n) external { t.transferFrom(a, dest, n); }
        function own(address dest, uint n) external { t.transferFrom(msg.sender, dest, n); }
        function linked(address a, address dest, uint n) external {
            require(msg.sender == a); t.transferFrom(a, dest, n);
        }
        function noChange(address a, uint n) external { t.transferFrom(a, a, n); }
        """
        row, = candidates(source)
        self.assertEqual(row[1], 't.transferFrom(a, dest, n)')
        self.assertEqual(row[2]['source_account'], 'a')
        self.assertEqual(row[2]['entry_parameter'], 'address a')

    def test_extension_receiver_is_implicit_and_typed(self):
        prelude = TOKEN + """
        library Lib {
            function safeTransferFrom(Unit t,address a,address b,uint n) internal {
                require(t.transferFrom(a,b,n));
            }
        }"""
        row, = candidates("""using Lib for Unit;
        function reserve(address a,uint n) external {t.safeTransferFrom(a,address(this),n);}""", prelude)
        self.assertEqual(row[1], 't.safeTransferFrom(a,address(this),n)')
        self.assertEqual(row[2]['source_account'], 'a')

    def test_named_forwarding_tracks_formal_and_does_not_mix_call_sites(self):
        source = """
        function pay(uint n,address person) private {t.transferFrom(person,address(this),n);}
        function settle(address a,uint n) external {pay({person:a,n:n});}
        function mine(uint n) external {pay(n,msg.sender);}
        """
        row, = candidates(source)
        self.assertEqual(row[1], 't.transferFrom(person,address(this),n)')
        self.assertEqual(row[2]['forwarded_account'], 'a')
        self.assertEqual(row[2]['source_account'], 'person')
        self.assertEqual(row[2]['entry_parameter'], 'address a')

    def test_named_token_argument_and_method_signature_controls(self):
        src = 'function f(address a,address dest,uint n) external {t.transferFrom({n:n,to:dest,from:a});}'
        self.assertEqual(candidates(src)[0][2]['source_account'], 'a')
        wrong = TOKEN.replace('address from, address to', 'uint256 from, address to')
        self.assertFalse(candidates('function f(address a) external {t.transferFrom(7,a,9);}', wrong))
        unrelated = TOKEN.replace('function balanceOf', 'function observationOf')
        self.assertFalse(candidates(src, unrelated))

    def test_local_guard_reassignment_and_helper_context_preserve_abstention(self):
        source = """
        function choose(address a, uint n) external { a=msg.sender; t.transferFrom(a,address(this),n); }
        function pay(address p,uint n) private {t.transferFrom(p,address(this),n);}
        function use(address who,uint n) external {if(who != msg.sender) revert(); pay(who,n);}
        function uncalled(address a,uint n) private {t.transferFrom(a,address(this),n);}
        """
        self.assertFalse(candidates(source))

    def test_guarded_modifier_is_resolved_for_this_subject_only(self):
        source = """
        modifier bound(address subject) { require(msg.sender == subject); _; }
        function same(address a,uint n) external bound(a) {t.transferFrom(a,address(this),n);}
        function different(address a,address b,uint n) external bound(b) {t.transferFrom(a,address(this),n);}
        """
        row, = candidates(source)
        self.assertEqual(row[2]['entry_parameter'], 'address a')

    def test_false_branch_guard_and_unrelated_or_noop_extension_do_not_invent_provenance(self):
        cases = """
        function mine(address a,uint n) external { if(msg.sender == a) {t.transferFrom(a,address(this),n);} }
        function other(address a,uint n) external { if(msg.sender != a) {t.transferFrom(a,address(this),n);} }
        """
        self.assertEqual(len(candidates(cases)), 1)
        prelude = TOKEN + """
        library Lib {
            function safeTransferFrom(Unit, address, address, uint) internal {}
        }"""
        self.assertFalse(candidates("""using Lib for Unit;
        function f(address from, uint n) external {t.safeTransferFrom(from,address(this),n);}""", prelude))
