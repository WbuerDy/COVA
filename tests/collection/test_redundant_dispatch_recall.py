import unittest

from contract_evidence.collection.redundant_dispatch_recall import collect
from tests.collection.test_redundant_condition_recall import sample


class DispatchTests(unittest.TestCase):
    def test_mutually_exclusive_intervening_handlers_preserve_dispatch(self):
        raw = sample(' if (a && b) return 1;\n'
                     ' else if (!a && b) { record(x); }\n'
                     ' else if (!b) return 2;\n else { record(x); }')
        proof, = collect(raw, ['SWC-135'])
        self.assertIn('!a && b', proof['quote'])
        self.assertEqual(proof['satisfying_remaining_assignments'], 1)
        self.assertEqual(len(proof['following_condition_ids']), 1)
        self.assertEqual(proof['compilation_id'], raw['compiler_ast']['integrity_sha256'])
        self.assertEqual(collect(raw, []), [])
        raw['source'] += '\n'
        self.assertEqual(collect(raw, ['SWC-135']), [])

    def test_changed_argument_later_overlap_or_effectful_test_abstain(self):
        for handler, condition in [('record(y)', '!b'), ('record(x)', '!a'), ('record(x)', 'probe()'),
                                   ('record(x)', 'list[total]'), ('fail()', '!b')]:
            with self.subTest(handler=handler, condition=condition):
                raw = sample(f' if (a && b) return 1;\n else if (!a && b) {{ {handler}; }}\n'
                             f' else if ({condition}) return 2;\n else {{ record(x); }}')
                self.assertEqual(collect(raw, ['SWC-135']), [])
