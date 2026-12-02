"""Full scope must retain every sample and reuse completed calls exactly once."""
import unittest

from scripts.experiments.run_small_model_ablation import select_records


class FullSelectionTests(unittest.TestCase):
    def test_all_selection_retains_uneven_strata_and_rejects_duplicates(self):
        rows=[dict(id=f'c{i}',truth='A' if i<2 else 'B') for i in range(7)]
        self.assertEqual([r['id'] for r in select_records(rows[::-1],None)],[f'c{i}' for i in range(7)])
        with self.assertRaises(ValueError):select_records(rows+[rows[0]],None)
