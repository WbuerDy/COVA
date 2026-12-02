import unittest

from contract_evidence.learning import report_selection as selection


class ReportSelectionTests(unittest.TestCase):
    def test_primary_preserves_all_citations_and_aliases(self):
        row = dict(retained=['SWC-100', 'access_control', 'SWC-103'], pending={}, findings={
            c: {'citations': [dict(line=i)]} for i, c in enumerate(['SWC-100', 'access_control', 'SWC-103'])},
            unconfirmed=['SWC-104'])
        result = selection.primary_report(row, {'access_control'})
        self.assertEqual(result['retained'], ['SWC-100', 'access_control'])
        self.assertEqual(result['secondary_findings']['SWC-103'], row['findings']['SWC-103'])
        self.assertEqual(result['unconfirmed'], ['SWC-104', 'SWC-103'])
        self.assertIn('SWC-103', row['findings'])
        with self.assertRaises(ValueError):
            selection.primary_report(row, {'SWC-999'})

    def test_outer_fold_truth_is_invisible_to_own_prediction(self):
        folds = {str(i): i // 3 for i in range(15)}
        groups = {k: 'g' + str(int(k) // 3) for k in folds}
        cases = {k: {'A': (1., 0.), 'B': (0., 1.)} for k in folds}
        truth = {k: {'A' if int(k) % 2 else 'B'} for k in folds}
        other = {k: (v if folds[k] != 1 else {'C'}) for k, v in truth.items()}
        for method in ('frequency', 'evidence'):
            first = selection.outer_fold(cases, truth, groups, folds, 1, method)
            second = selection.outer_fold(cases, other, groups, folds, 1, method)
            self.assertEqual(first, second)
            self.assertEqual(set(first[0]), {'3', '4', '5'})
            for inner in first[1]['inner']:
                self.assertTrue(set(inner['train_ids']).isdisjoint(inner['test_ids']))
                self.assertTrue(set(inner['train_ids'] + inner['test_ids']).isdisjoint(first[0]))
        groups['3'] = groups['0']
        with self.assertRaises(ValueError):
            selection.outer_fold(cases, truth, groups, folds, 1, 'frequency')

    def test_empty_evidence_and_unseen_classes_abstain(self):
        for method in ('evidence', 'frequency'):
            model = selection.fit({'a': {'A': (0.,)}, 'b': {}}, {'a': set(), 'b': {'B'}},
                                  {'a': '1', 'b': '2'}, method)
            self.assertEqual(selection.predict({'A': (0.,), 'C': (1.,)}, model), {'A': 0., 'C': 0.})
            self.assertEqual(selection.choose({}, (.1, 0)), set())
