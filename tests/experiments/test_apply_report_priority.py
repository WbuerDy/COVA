import unittest

from scripts.experiments import apply_report_priority as apply


def model(scores):
    return dict(method='frequency', frequencies=scores, vocabulary=sorted(scores), interaction_indices=[])


class ApplyTests(unittest.TestCase):
    def test_training_snapshot_gets_heldout_model_even_under_a_new_id(self):
        def artifact(scores):
            return dict(model=model(scores), threshold=[.5, 0.])
        full, held = artifact({'SWC-103': .2}), artifact({'SWC-103': .7})
        rows = [dict(id='new-id', snapshots=['a' * 64], retained=['SWC-103'],
                     findings={'SWC-103': {'citations': [1]}}, pending={}, unconfirmed=[])]
        outputs, decisions = apply.select(rows, full, {'a' * 64: (2, held)})
        self.assertEqual(rows, outputs)
        self.assertEqual(2, decisions[0]['fold'])
        outputs, decisions = apply.select(rows, full, {})
        self.assertEqual([], outputs[0]['retained'])
        self.assertEqual({'SWC-103': {'citations': [1]}}, outputs[0]['secondary_findings'])
        self.assertIsNone(decisions[0]['fold'])
        self.assertEqual(['SWC-103'], rows[0]['retained'])

    def test_rejects_duplicate_report_and_inconsistent_findings(self):
        row = dict(id='x', snapshots=['a' * 64], retained=[], findings={}, unconfirmed=[], pending={})
        full = dict(model=model({}), threshold=[.5, 0.])
        with self.assertRaises(ValueError):
            apply.select([row, row], full, {})
        with self.assertRaises(ValueError):
            apply.select([dict(row, retained=['SWC-100'])], full, {})

    def test_known_id_revision_uses_project_holdout_and_inconsistent_snapshots_fail(self):
        old, new = 'a' * 64, 'b' * 64
        full = dict(model=model({'x': .1}), threshold=[.5, 0.])
        held = dict(model=model({'x': .7}), threshold=[.5, 0.])
        row = dict(id='old', snapshots=[new], retained=['x'], findings={'x': {'citations': [{'snapshot': new}]}},
                   unconfirmed=[], pending={})
        output, decisions = apply.select([row], full, {old: (0, held)}, {'old': (0, held)})
        self.assertEqual(output, [row])
        self.assertEqual(0, decisions[0]['fold'])
        for wrong in ('invalid', old):
            with self.assertRaises(ValueError):
                apply.select([dict(row, snapshots=[wrong])], full, {})
