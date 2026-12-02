import copy
import unittest

from tests.collection.test_semantic_alignment import compiled


class ShadowRecallTests(unittest.TestCase):
    def test_only_distinct_private_storage_on_the_inheritance_path(self):
        from contract_evidence.collection.shadow_recall import collect
        source = """pragma solidity 0.8.33;
contract Base { uint private credit; }
contract Other { uint private credit; }
contract Child is Base { uint private credit; function update() public { credit = 1; } }
contract Grandchild is Child { function unrelated(uint credit) public pure returns(uint) {return credit;} }
"""
        raw = compiled(source, version='0.8.33')
        witnesses = collect(raw, ['SWC-119'])
        self.assertEqual([(w['category'], w['line']) for w in witnesses], [('SWC-119', 4)])
        proof = witnesses[0]
        self.assertNotEqual(proof['declaration_ast_id'], proof['ancestor_declaration_ast_id'])
        self.assertEqual(proof['compilation_id'], raw['compiler_ast']['integrity_sha256'])
        self.assertEqual(collect(raw, []), [])
        stale = copy.deepcopy(raw)
        stale['source'] += '\n'
        self.assertEqual(collect(stale, ['SWC-119']), [])

    def test_legacy_now_collects_only_the_builtin_and_records_migration(self):
        from contract_evidence.collection.shadow_recall import collect
        source = """pragma solidity 0.5.17;
contract Clock { function first() public view returns(uint) { return now; } }
contract Other { function second(uint now) public pure returns(uint) { return now; } }
"""
        raw = compiled(source, version='0.5.17')
        got = collect(raw, ['SWC-111', 'SWC-119'])
        self.assertEqual([(w['category'], w['line'], w['basis']) for w in got],
                         [('SWC-111', 2, 'solc:builtin_now_migration')])
        self.assertIn('0.5.17', got[0]['observation'])
        self.assertIn('0.7', got[0]['observation'])
        self.assertFalse(any('now' in w.get('message','') and 'deprecated' in w['message']
                             for w in raw['compiler_ast']['diagnostics']))

    def test_named_compiler_warning_is_bound_to_its_builtin_operation(self):
        from contract_evidence.collection.shadow_recall import collect
        source = """pragma solidity 0.8.33;
contract Box { function transfer(uint amount) public {} }
contract Demo {
 function run(address payable recipient, Box box) public {
     recipient.transfer(0);
     box.transfer(0);
 }
}
"""
        raw = compiled(source, version='0.8.33')
        got = collect(raw, ['SWC-111'])
        self.assertEqual([(w['line'], w['basis']) for w in got], [(5, 'solc:diagnostic')])
        span = got[0]['source_byte_range']
        self.assertEqual(source.encode()[span['start']:span['start'] + span['length']], b'recipient.transfer')
