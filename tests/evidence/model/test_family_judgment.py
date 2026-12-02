import json
import contextlib
import io
from pathlib import Path
import tempfile
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.category_candidates import build_category_candidates
from tests.collection.test_candidate_discovery_randomness import compiler_record


SOURCE = '''pragma solidity ^0.4.24;
contract Ledger {
 uint total;
 function adjust(uint n, bool b) public {
   if (b) { require(n == 3); }
   require(n <= 7);
   total += n;
   require(total >= n);
 }
}'''


class FamilyJudgmentTests(unittest.TestCase):
    def test_inspect_exports_material_for_the_generated_candidates(self):
        from contract_evidence.__main__ import main
        record=compiler_record(SOURCE,reports=[('SWC-101','total += n')])
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            records,out=Path(tmp)/'inputs.json',Path(tmp)/'out.json'
            records.write_text(json.dumps(record))
            self.assertEqual(main(['inspect','--records',str(records),'--output',str(out),'--judgment-cards']),0)
            r=json.loads(out.read_text())[0]
            self.assertEqual(set(r['judgment_material']['cards']),{c['family'] for c in r['category_candidates']})

    def test_compiler_guard_binds_to_target_not_sibling_or_later_check(self):
        from contract_evidence.evidence.model.family_judgment import build_judgment_material
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                record = compiler_record(SOURCE, legacy=legacy, reports=[('SWC-101','total += n')])
                aligned = align_candidates(record)
                candidates = build_category_candidates(aligned, shortlist=True)
                material = build_judgment_material(aligned, candidates)
                sites = material['cards']['arithmetic']['sites']
                target = next(s for s in sites if s['line'] == 7)
                prefix = [g for g in target['guards'] if g['role'] == 'prefix_check']
                self.assertEqual([g['line'] for g in prefix], [6])
                self.assertIn('n <= 7', prefix[0]['code'])
                self.assertFalse(any(g['line'] in (5, 8) for g in target['guards']))

    def test_unseen_taxonomy_and_record_metadata_stay_out_of_decision(self):
        from contract_evidence.evidence.model.family_judgment import build_judgment_material
        from contract_evidence.evidence.model.family_report import report_messages
        record = dict(id='private_dataset_canary',filename='private_filename.sol',
                      source='contract Example {\nuint public n; // private_annotation_canary\n}',truth='private_truth')
        aligned = align_candidates(record)
        row = dict(family='project_rule',categories=['CUSTOM-7'],source_sites=[],report_ids=[],neural_sites=[],entry_ids=[])
        material = build_judgment_material(aligned, [row], definitions={'project_rule':'Review value accounting'})
        card = material['cards']['project_rule']
        prompt = json.dumps(report_messages(material)[0])
        self.assertIn('Review value accounting', prompt)
        self.assertEqual(card['sites'], [])
        for private in ('private_filename','private_dataset','private_annotation','private_truth'):
            self.assertNotIn(private, prompt)

    def test_source_only_dependency_has_an_unambiguous_citation(self):
        from contract_evidence.evidence.model.family_judgment import build_judgment_material
        aligned = align_candidates(dict(filename='a.sol', source='contract A {}',
                                        dependencies={'b.sol': 'contract B {\n uint n;\n}'}))
        dependency = aligned['files']['b.sol']
        start = dependency['source'].index('uint')
        site = dict(file='b.sol', snapshot_id=dependency['snapshot_id'], start=start, end=start+4,
                    category='CUSTOM')
        material = build_judgment_material(aligned, [dict(family='custom', categories=['CUSTOM'],
                                                          neural_sites=[site])])
        operation, = material['cards']['custom']['sites']
        self.assertEqual(operation['scope_status'], 'source_only')
        self.assertEqual(operation['file'], 'F2')
        citation = str(operation['line'])
        self.assertNotIn(citation, material['sources'][0]['lines'])
        self.assertEqual(material['sources'][1]['lines'][citation].strip(), 'uint n;')
