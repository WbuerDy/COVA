import unittest

from tests.collection.test_no_effect_declaration_review import compiled
from contract_evidence.collection.redundant_condition_recall import collect


def sample(chain):
    src = ('pragma solidity 0.8.12;\ncontract Example {\n'
           ' mapping(address => bool) flags;\n bool[] list; uint total;\n'
           ' function probe() internal returns(bool) { ++total; return true; }\n'
           ' function record(address who) private { total = uint160(who); }\n'
           ' function fail() private { revert(); }\n'
           ' function choose(address x,address y,bool a,bool b) public returns(uint) {\n' +
           chain + '\n return 0;\n }\n}\n')
    return compiled(src)


class RedundantConditionTests(unittest.TestCase):
    def test_exhaustive_boolean_mapping_partition_has_one_possible_remaining_assignment(self):
        raw = sample(' if (flags[x] && flags[y]) return 1;\n'
                     ' else if (flags[x] && !flags[y]) return 2;\n'
                     ' else if (!flags[x] && flags[y]) return 3;\n'
                     ' else if (!flags[x] && !flags[y]) return 4;')
        found, = collect(raw, ['SWC-135'])
        self.assertEqual(found['basis'], 'solc:entailed_else_if_condition')
        self.assertEqual(found['remaining_assignments'], 1)
        self.assertEqual(found['satisfying_remaining_assignments'], 1)
        self.assertEqual(found['atom_count'], 2)
        self.assertEqual(len(found['preceding_conditions']), 3)
        span = found['source_byte_range']
        self.assertEqual(raw['source'].encode()[span['start']:span['start']+span['length']], b'!flags[x] && !flags[y]')
        self.assertEqual(found['compilation_id'], raw['compiler_ast']['integrity_sha256'])

    def test_repeated_predicate_cannot_be_true_on_fallthrough(self):
        raw = sample(' if (a && b) return 1;\n else if (b && a) return 2;')
        w, = collect(raw, ['SWC-135'])
        self.assertEqual(w['basis'], 'solc:unreachable_else_if_condition')
        self.assertEqual(w['remaining_assignments'], 3)
        self.assertEqual(w['satisfying_remaining_assignments'], 0)

    def test_partial_cover_distinct_keys_separate_ifs_and_guarded_fallback_stay_open(self):
        for code in (' if (a && b) return 1;\n else if (!a) return 2;',
                     ' if (flags[x]) return 1;\n else if (!flags[y]) return 2;',
                     ' if (a) return 1;\n if (!a) return 2;',
                     ' if (a) return 1;\n else if (!a) return 2;\n else revert();'):
            with self.subTest(code=code):
                self.assertEqual(collect(sample(code), ['SWC-135']), [])

    def test_calls_reverting_reads_and_arithmetic_are_not_stable_boolean_atoms(self):
        for expr in ('probe()', 'list[total]', 'total + 1 > 0'):
            with self.subTest(expr=expr):
                raw = sample(' if ('+expr+') return 1;\n else if (!('+expr+')) return 2;')
                self.assertEqual(collect(raw, ['SWC-135']), [])

    def test_explicit_fallback_must_repeat_a_prior_nondefensive_dispatch(self):
        raw = sample(' if (a) { record(x); }\n else if (!a) return 2;\n else { record(x); }')
        found, = collect(raw, ['SWC-135'])
        self.assertEqual(found['basis'], 'solc:entailed_else_if_condition')
        self.assertIn('matched_arm_statement_ast_id', found['fallback_dispatch'])
        for code in (' if (a) { record(x); } else if (!a) return 2; else { record(y); }',
                     ' if (a) { fail(); } else if (!a) return 2; else { fail(); }'):
            self.assertEqual(collect(sample(code), ['SWC-135']), [])

    def test_scope_and_verified_sources_are_required(self):
        raw = sample(' if (a) return 1;\n else if (!a) return 2;')
        self.assertEqual(collect(raw, []), [])
        raw['source'] += '\n'
        self.assertEqual(collect(raw, ['SWC-135']), [])
