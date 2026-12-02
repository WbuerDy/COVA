import unittest

from scripts.audits.native_review_slots import reserve_review_slots


def point(n, **details):
    return dict(ast_id=n, line=n, related=[], **details)


class ReviewSlots(unittest.TestCase):
    def test_full_list_reserves_precise_tool_and_keeps_two_source_points(self):
        result = reserve_review_slots([point(5), point(7), point(9)], [point(11, report_id='R')])
        self.assertEqual([s['ast_id'] for s in result], [11, 5, 7])
        self.assertEqual(result[0]['native']['report_id'], 'R')

    def test_existing_tool_position_retains_chain_and_order(self):
        ranked = [point(5), dict(point(7), related=[point(2)]), point(9)]
        result = reserve_review_slots(ranked, [point(11), point(7, report_id='R')])
        self.assertEqual([p['ast_id'] for p in result], [5, 7, 9])
        self.assertEqual(result[1]['related'][0]['ast_id'], 2)

    def test_spare_slots_fill_with_distinct_native_points(self):
        self.assertEqual([p['ast_id'] for p in reserve_review_slots([point(5)], [point(7), point(7), point(9)])], [5, 7, 9])
        self.assertEqual(reserve_review_slots([], []), [])

if __name__ == '__main__':
    unittest.main()
