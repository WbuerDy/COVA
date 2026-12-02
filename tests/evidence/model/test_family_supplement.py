import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.evidence.model.family_supplement import build_family_supplement
from tests.collection.test_candidate_discovery_randomness import compiler_record


class FamilySupplementTests(unittest.TestCase):
    def test_solidity_call_result_discard_and_consumption_are_distinct(self):
        src = '''pragma solidity ^0.4.24;
contract Notes {
 function pay(address target) public { target.call(); } // PRIVATE_LABEL_CANARY
 function ok(address target) public { require(target.call()); }
}'''
        row = dict(family='unchecked_low_level_calls', categories=['SWC-104'])
        for legacy in (False, True):
            aligned = align_candidates(compiler_record(src, legacy=legacy))
            result = build_family_supplement(aligned, [row])
            self.assertEqual(set(result['families']), {row['family']})
            facts = result['families'][row['family']]['facts']
            self.assertIn(('native_result_discarded', 3), {(f['type'], f['line']) for f in facts})
            self.assertIn(('native_result_consumed', 4), {(f['type'], f['line']) for f in facts})
            self.assertNotIn('PRIVATE_LABEL_CANARY', json.dumps(result))
            self.assertNotIn('PRIVATE_FILE_CANARY', json.dumps(result))

    def test_uninitialized_local_and_assignment_refer_to_the_same_declaration(self):
        src = '''pragma solidity ^0.4.24;
contract Store {
 struct Entry { uint amount; } Entry current;
 function set(uint v) public { Entry s; s.amount = v; }
 function good(uint v) public { Entry storage t = current; t.amount = v; }
}'''
        aligned = align_candidates(compiler_record(src))
        fam = build_family_supplement(aligned, [dict(family='uninitialized_storage',
                                 categories=['SWC-109'])])['families']['uninitialized_storage']
        rows = [f for f in fam['facts'] if f['type'] == 'local_storage_reference_write']
        self.assertEqual({(f['line'], f['metadata']['initializer']) for f in rows},
                         {(4, 'absent'), (5, 'present')})
        self.assertTrue(all(f['related'][0]['role']=='declaration' for f in rows))

    def test_no_ast_remains_uncertain_and_an_unknown_family_has_no_invented_feature(self):
        aligned = align_candidates(dict(filename='secret.sol', source='contract A {}'))
        result = build_family_supplement(aligned, [dict(family='custom', categories=['CUSTOM'])])
        self.assertEqual(result['families']['custom']['facts'], [])
        self.assertIn('compiler_evidence_unavailable', result['families']['custom']['limitations'])

    def test_clock_derived_condition_and_branch_payment_have_exact_ast_locations(self):
        src = '''pragma solidity ^0.4.24;
contract Clock {
 function pay(address who) public {
   if (block.timestamp % 13 == 0) {
     who.transfer(1);
   }
 }
}'''
        aligned=align_candidates(compiler_record(src))
        candidates=[dict(family='clock',categories=['SWC-116']),dict(family='entropy',categories=['SWC-120'])]
        result=build_family_supplement(aligned,candidates)
        for entry in result['families'].values():
            fact, = [f for f in entry['facts'] if f['type']=='environment_in_outcome_expression']
            self.assertEqual(fact['code'], 'block.timestamp')
            self.assertIn(('derived_value',4,'block.timestamp % 13'),
                          {(r['role'],r['line'],r['code']) for r in fact['related']})
            self.assertIn(('true_branch_operation',5), {(r['role'],r['line']) for r in fact['related']})

    def test_export_receipt_covers_inventory_builder_and_native_source(self):
        from scripts.experiments.export_family_supplements import export
        with TemporaryDirectory() as directory:
            root=Path(directory)
            native=root/'aligned.json'
            native.write_text(json.dumps(align_candidates(dict(filename='a.sol',source='contract A {}'))))
            row=dict(id='one',native=native.name,native_sha256=sha256(native.read_bytes()).hexdigest(),
                     categories=[dict(family='custom',categories=['CUSTOM'])])
            inventory=root/'candidates.json'
            inventory.write_text(json.dumps([row]))
            output=root/'out.json'
            receipt=export(inventory,root,output)
            self.assertEqual(receipt['output_sha256'],sha256(output.read_bytes()).hexdigest())
            self.assertEqual(json.loads(output.read_bytes())[0]['id'],'one')
            native.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                export(inventory,root,output)
