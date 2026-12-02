import contextlib
import io
import json
from pathlib import Path
import tempfile
from unittest import TestCase

from contract_evidence.__main__ import main
from tests.runtime.test_workflow import sample


DOS = 'denial_of_service'
AUTH = 'access_control'
ORDER = 'front_running'
ARITHMETIC = 'arithmetic'


def point(i, family):
    return dict(ast_id=i, file='contract.sol', snapshot_id='snap', compilation_id='compile',
                category=family, start=i, end=i + 1, lines=[i], line=i,
                function_ast_id=1, quote='x', concrete=True, strength=.90)


def book(**fields):
    return dict(core={}, native={}, restored={}, extras={}, base={}, context=[], general={}) | fields


class GeneralStageOneTests(TestCase):
    def test_cli_exposes_independent_model_free_mode(self):
        with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
            records = Path(scratch) / 'records.json'
            records.write_text(json.dumps(sample()))
            output = Path(scratch) / 'review.json'
            self.assertEqual(main(['inspect', '--records', str(records), '--output', str(output),
                                   '--candidate-mode', 'static-stage1-general-v8', '--cluster-ledger']), 0)
            row, = json.loads(output.read_text())
        self.assertEqual(row['candidate_mode'], 'static-stage1-general-v8')
        self.assertEqual(row['stage1_model_calls'], 0)
        self.assertIn('judgment_material', row)
        self.assertIn('cluster_ledger', row)

    def test_new_ast_evidence_stays_unbound_without_a_native_tool_cluster(self):
        from tests.support.solidity_review import compile_review_context

        index, _ = compile_review_context("""contract Ledger {
    uint128 units;
    function store(uint256 quantity) external {
        units = convert(quantity);
    }
    function convert(uint256 value) internal pure returns (uint128) {
        return uint128(value);
    }
}""")
        record = dict(id='one', filename='example.sol', source=index['source'],
                      compiler_ast=index['compiler_ast'], evidence=[], tool_runs=[])
        with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
            records, output = Path(scratch) / 'records.json', Path(scratch) / 'review.json'
            records.write_text(json.dumps(record))
            self.assertEqual(main(['inspect', '--records', str(records), '--output', str(output),
                                   '--candidate-mode', 'static-stage1-general-v8', '--cluster-ledger']), 0)
            row, = json.loads(output.read_text())
        category = next(f for f in row['category_candidates'] if f['family'] == ARITHMETIC)
        site, = category['source_snap_operations']
        self.assertEqual(site['rule'], 'impact_narrowing_cast')
        self.assertEqual(site['quote'], 'units = convert(quantity)')
        self.assertFalse(site['static_vote'])
        self.assertIn('uint128(value)', [link['quote'] for link in site['related']])
        cluster = row['cluster_ledger']['families'][ARITHMETIC]
        self.assertEqual(cluster['groups'], [])
        self.assertEqual(cluster['unbound'][0]['origin'], 'source_rule')

    def test_batch_limit_keeps_native_first_and_allows_verified_additions(self):
        from contract_evidence.collection.general_stage1_candidates import allocate_general_stage1

        books = {
            str(i): book(core={AUTH: {}}, native={DOS: [point(8, DOS)]},
                         general={ORDER: [point(3, ORDER)], ARITHMETIC: [point(4, ARITHMETIC)]})
            for i in range(5)
        }
        result = allocate_general_stage1(books)
        self.assertTrue(all(set(row) >= {AUTH, DOS} for row in result.values()))
        self.assertTrue(all(row[0] == DOS for row in result.values()))
        self.assertEqual(sum(map(len, result.values())), 14)
        self.assertEqual(result, allocate_general_stage1(dict(reversed(list(books.items())))))

    def test_slots_keep_exact_native_provenance_and_distinct_structural_points(self):
        from contract_evidence.collection.general_stage1_candidates import general_stage1_rows

        native = dict(point(8, AUTH), tool='tool', report_id='exact')
        new = dict(point(4, AUTH), related_evidence=[point(10, AUTH)], static_vote=False)
        case = book(core={AUTH: {}}, native={AUTH: [native]},
                    base={AUTH: [point(7, AUTH)]}, general={AUTH: [new, point(8, AUTH)]})
        row, = general_stage1_rows(case, [AUTH])
        sites = row['source_snap_operations']
        self.assertEqual([(s['ast_id'], s['slot']) for s in sites], [(8, 1), (4, 2), (7, 3)])
        self.assertEqual(sites[0]['native']['report_id'], 'exact')
        self.assertEqual(sites[0]['stage_source'], 'native_tool_coordinate')
        self.assertFalse(sites[1]['static_vote'])
        self.assertEqual([p['ast_id'] for p in sites[1]['related_evidence']], [10])

    def test_unresolved_authority_can_locate_only_an_independently_admitted_family(self):
        from contract_evidence.collection.general_stage1_candidates import allocate_general_stage1, general_stage1_rows

        hint = dict(point(5, AUTH), rule='unresolved_authority_effect',
                    admission_eligible=False, static_vote=False)
        candidate = book(general={AUTH: [hint]})
        self.assertEqual(allocate_general_stage1({'one': candidate}), {'one': []})

        admitted = dict(candidate, core={AUTH: {}}, base={AUTH: [point(7, AUTH)]})
        self.assertEqual(allocate_general_stage1({'one': admitted}), {'one': [AUTH]})
        row, = general_stage1_rows(admitted, [AUTH])
        self.assertEqual([site['ast_id'] for site in row['source_snap_operations']], [7, 5])

        native = dict(point(8, AUTH), tool='tool', report_id='exact')
        full = dict(admitted, native={AUTH: [native]}, base={AUTH: [point(7, AUTH), point(9, AUTH)]})
        row, = general_stage1_rows(full, [AUTH])
        self.assertEqual([site['ast_id'] for site in row['source_snap_operations']], [8, 7, 9])
