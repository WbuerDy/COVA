import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


class FullDatasetImportTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.data.prepare_full_datasets'),
                             'Full dataset preparation must retain provenance and multilabel truth')
        from scripts.data import prepare_full_datasets
        self.module = prepare_full_datasets
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def source(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
        return path

    def test_comment_blanking_preserves_bytes_lines_strings_and_token_boundaries(self):
        raw = 'contract C { /* 中文\r\n SWC-107 */ string s="// SWC-101"; }\r\n'.encode()
        clean = self.module.clean_source(raw)
        self.assertEqual(len(clean.encode()), len(raw))
        self.assertEqual([i for i, b in enumerate(clean.encode()) if b in (10, 13)],
                         [i for i, b in enumerate(raw) if b in (10, 13)])
        self.assertIn('"// SWC-101"', clean)
        self.assertNotIn('SWC-107', clean)
        self.assertNotEqual(self.module.token_hash(b'a++b'), self.module.token_hash(b'a + + b'))
        self.assertNotEqual(self.module.token_hash(b'"a b"'), self.module.token_hash(b'"ab"'))

    def test_dapp_annotations_are_multilabel_and_strings_are_not_truth(self):
        path = self.source('DAppSCAN/a.sol', b'// SWC-107-Reentrancy: L3\n'
                           b'//SWC-116-Block time: L3\ncontract C { string s="SWC-101"; }\n')
        rows, manifest = self.module.prepare_dataset('DAppSCAN', path.parent)
        self.assertIsNone(rows[0]['truth'])
        self.assertEqual(rows[0]['truth_labels'], ['SWC-107', 'SWC-116'])
        self.assertEqual(rows[0]['label_status'], 'annotated_positive')
        self.assertEqual(rows[0]['label_provenance']['annotations'][0]['line'], 1)
        self.assertEqual(rows[0]['raw_source_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(manifest['multilabel_records'], 1)

    def test_missing_annotation_remains_unknown_not_no_target(self):
        path = self.source('DAppSCAN/a.sol', b'contract C {}\n')
        rows, manifest = self.module.prepare_dataset('DAppSCAN', path.parent)
        self.assertIsNone(rows[0]['truth'])
        self.assertEqual(rows[0]['truth_labels'], [])
        self.assertEqual(rows[0]['label_status'], 'unlabeled')
        self.assertEqual(manifest['unlabeled_records'], 1)

    def test_solidifi_native_categories_remain_distinct_and_family_is_shared(self):
        path = self.source('SolidiFI-benchmark/buggy_7_Unchecked-Send.sol', b'contract C {}\n')
        self.source('SolidiFI-benchmark/buggy_7_Unhandled-Exceptions.sol', b'contract D {}\n')
        rows, _ = self.module.prepare_dataset('SolidiFI-benchmark', path.parent)
        self.assertEqual([r['truth'] for r in rows],
                         ['solidifi_unchecked_send', 'solidifi_unhandled_exceptions'])
        self.assertEqual(rows[0]['origin_family'], rows[1]['origin_family'])
        self.assertEqual(rows[0]['label_provenance']['native_categories'], ['Unchecked-Send'])

    def test_zkp_token_matches_retain_all_reference_categories_without_false_scalar(self):
        path = self.source('ZKP_contract/short.1234.sol', b'contract C { string s="a b"; }\n')
        a = self.source('ZKP_dataset/Reentrancy/GPT/long.sol',
                        b'// known category\ncontract C{string s="a b";}\n')
        b = self.source('ZKP_dataset/Assert_Violation/GPT/long.sol', a.read_bytes())
        self.source('ZKP_dataset/Integer_Overflow_and_Underflow/GPT/wrong.sol',
                    b'contract C{string s="ab";}\n')
        rows, _ = self.module.prepare_dataset('ZKP_contract', path.parent,
                                              reference_root=self.root / 'ZKP_dataset')
        self.assertIsNone(rows[0]['truth'])
        self.assertEqual(rows[0]['truth_labels'], ['SWC-107', 'SWC-110'])
        matches = rows[0]['label_provenance']['matches']
        self.assertEqual({m['path'] for m in matches}, {str(a), str(b)})
        self.assertTrue(all(m['sha256'] == hashlib.sha256(a.read_bytes()).hexdigest() for m in matches))

    def test_unmatched_zkp_source_is_not_labeled_from_filename(self):
        path = self.source('ZKP_contract/Reentrancy.sol', b'contract C {}\n')
        ref = self.source('ZKP_dataset/Reentrancy/GPT/other.sol', b'contract D {}\n')
        rows, _ = self.module.prepare_dataset('ZKP_contract', path.parent,
                                              reference_root=ref.parents[2])
        self.assertIsNone(rows[0]['truth'])
        self.assertEqual(rows[0]['label_status'], 'unlabeled')

    def test_export_refuses_overwrite_and_checks_count_before_writing(self):
        path = self.source('DAppSCAN/a.sol', b'// SWC-107-Reentrancy: L2\ncontract C {}\n')
        output = self.root / 'prepared'
        with self.assertRaises(ValueError):
            self.module.export_dataset('DAppSCAN', path.parent, output, expected_count=2)
        self.assertFalse(output.exists())
        self.module.export_dataset('DAppSCAN', path.parent, output, expected_count=1)
        original = (output / 'records.json').read_bytes()
        manifest = json.loads((output / 'manifest.json').read_text())
        self.assertEqual(manifest['outputs']['records']['sha256'], hashlib.sha256(original).hexdigest())
        with self.assertRaises(FileExistsError):
            self.module.export_dataset('DAppSCAN', path.parent, output, expected_count=1)
        self.assertEqual((output / 'records.json').read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
