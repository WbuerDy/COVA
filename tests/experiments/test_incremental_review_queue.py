import unittest

from scripts.experiments import run_incremental_review_queue as queue


class QueueTests(unittest.TestCase):
    def test_removes_existing_families_and_empty_sites_before_ranking(self):
        triage = {'x': {'access_control': (0.,), 'SWC-135': (1.,), 'SWC-103': (2.,)}}
        complete = {'x': {'retained': ['SWC-100', 'SWC-103']}}
        self.assertEqual(queue.remaining(triage, complete), {'x': {'SWC-135': (1.,)}})

    def test_rank_abstains_at_zero_and_limits_work(self):
        self.assertEqual(queue.ranked({'A': .1, 'C': .3, 'B': .3, 'D': 0.}, 2), ['B', 'C'])
        self.assertEqual(queue.ranked({'A': 0.}, 3), [])
