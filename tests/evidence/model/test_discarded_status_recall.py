import unittest

from contract_evidence.evidence.model.operation_recall import collect
from tests.collection.test_semantic_alignment import compiled


class DiscardedStatusRecallTests(unittest.TestCase):
    def test_inherited_token_methods_and_typed_public_getter_corroborate_receiver(self):
        src = '''pragma solidity 0.8.12;
abstract contract Transfers {
  function transfer(address a,uint v) external virtual returns(bool);
  function transferFrom(address a,address b,uint v) external virtual returns(bool);
}
abstract contract Token is Transfers { mapping(address => uint) public balanceOf; }
contract Consumer {
  function move(Token t,address a) external {
    (t.transfer(a,1));
    require(t.transferFrom(a,a,1));
  }
}'''
        w, = collect(compiled(src, version='0.8.12'), ['SWC-104'])
        self.assertEqual(w['basis'], 'solc:discarded_token_status')
        self.assertEqual(set(w['matched_erc20_abi']), {'transfer', 'transferFrom', 'balanceOf'})

    def test_minimal_interface_wrong_view_signature_and_self_call_remain_candidates(self):
        src = '''pragma solidity 0.8.12;
interface App { function approve(address,uint) external returns(bool); }
interface Mixed {
  function transfer(address,uint) external returns(bool);
  function transferFrom(address,address,uint) external returns(bool);
  function balanceOf(address) external view returns (bytes32);
}
contract Consumer {
  mapping(address => uint) public balanceOf;
  function transfer(address,uint) external returns(bool) { return true; }
  function transferFrom(address,address,uint) external returns(bool) { return true; }
  function move(App app, Mixed mixed,address a) external {
    app.approve(a, 1);
    mixed.transfer(a, 2);
    this.transfer(a, 3);
    Mixed(address(this)).transfer(a, 4);
  }
}'''
        hits = collect(compiled(src, version='0.8.12'), ['SWC-104'])
        self.assertEqual(len(hits), 4)
        self.assertEqual({w['basis'] for w in hits}, {'solc:discarded_token_signature_only'})

    def test_legacy_options_and_parentheses_keep_discarded_and_checked_calls_distinct(self):
        src = '''pragma solidity 0.4.26;
contract Peer {}
contract Calls {
 function record(address a, Peer peer) public {
  (a.send(0));
  a.call.value(0).gas(5000)();
  require(a.call.gas(5000)());
  a.call.value(0);
  peer.call();
 }
}'''
        hits = collect(compiled(src, version='0.4.26'), ['SWC-104'])
        self.assertEqual([w['quote'].strip() for w in hits],
                         ['(a.send(0));', 'a.call.value(0).gas(5000)();', 'peer.call();'])
