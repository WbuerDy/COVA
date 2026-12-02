"""Exercise the three static modes through inspect, including their downstream material."""
import contextlib
import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from contract_evidence.__main__ import main
from tests.support.solidity_review import compile_review_context


MODES = ('static-stage1-families-v9', 'static-stage1-inventory-v9', 'static-stage1-ranked-v9')
PRECISION = 'impact_positive_integer_quotient_can_round_to_zero'


def compiled_record(uid, source, *, receipt=None):
    index, _ = compile_review_context(source)
    artifact = index['compiler_ast']
    artifact['provenance']['compiler'] = {'version': '0.8.28'}
    code = index['source']
    record = dict(id=uid, filename='example.sol', source=code, compiler_ast=artifact,
                  tool_runs=[], evidence=[])
    if receipt:
        start = code.index(receipt)
        record['tool_runs'].append(dict(id='historical-check', tool='slither', status='ok',
                                        supports=['SWC-128'], scope={'files': ['example.sol']}))
        record['evidence'].append(dict(
            id='original-coordinate', file='example.sol', source='slither', tool_run_id='historical-check',
            category='SWC-128', snapshot_id=index['snapshot_id'], quotes=[receipt],
            source_byte_range=dict(start=len(code[:start].encode()), length=len(receipt.encode())),
        ))
    return record


class RefinedStaticInspectTests(unittest.TestCase):
    def test_three_modes_keep_source_bound_cards_and_distinguish_tool_and_unbound_evidence(self):
        records = [
            compiled_record('amount', '''contract Units {
              uint total;
              function record(uint n) external { total = n / 100; }
            }'''),
            compiled_record('availability', '''contract Counter {
              bool ready; uint completed;
              function change(bool enabled) external { ready = enabled; }
              function advance() external { require(ready); completed++; }
            }''', receipt='ready = enabled'),
        ]
        admissions = []
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'records.json'
            path.write_text(json.dumps(records))
            for mode in MODES:
                with self.subTest(mode=mode):
                    output = Path(directory) / (mode + '.json')
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = main(['inspect', '--records', str(path), '--output', str(output),
                                     '--candidate-mode', mode, '--judgment-cards', '--cluster-ledger'])
                    self.assertEqual(code, 0)
                    results = {r['id']: r for r in json.loads(output.read_text())}
                    self.assertEqual(set(results), {'amount', 'availability'})
                    families = {}
                    for original in records:
                        uid = original['id']
                        result = results[uid]
                        self.assertEqual(result['candidate_mode'], mode)
                        self.assertEqual(result['stage1_model_calls'], 0)
                        family_rows = {r['family']: r for r in result['category_candidates']}
                        families[uid] = set(family_rows)
                        self.assertEqual(families[uid], set(result['judgment_material']['cards']))
                        self.assertEqual(families[uid], set(result['cluster_ledger']['families']))
                        for entry in family_rows.values():
                            sites = entry['source_snap_operations']
                            self.assertEqual(entry['neural_sites'], [])
                            self.assertLessEqual(len(sites), 3)
                            self.assertEqual([p['slot'] for p in sites], list(range(1, len(sites)+1)))
                            self.assertEqual(entry['operation_shortlist'], [
                                {k: p[k] for k in ('file', 'snapshot_id', 'ast_id')} for p in sites])
                            for site in sites:
                                for p in (site, *site.get('related_evidence', [])):
                                    self.assertEqual(p['quote'], original['source'][p['start']:p['end']])
                    admissions.append(families)
                    amount = results['amount']
                    card = amount['judgment_material']['cards']['arithmetic']
                    obs, = [o for o in card['observations'] if o.get('rule') == PRECISION]
                    self.assertEqual(obs['source'], 'structure')
                    self.assertIn('consuming_effect', [p['role'] for p in obs['related_evidence']])
                    ledger = amount['cluster_ledger']['families']['arithmetic']
                    self.assertEqual(ledger['groups'], [])
                    self.assertTrue(any(u.get('origin_ref') == PRECISION for u in ledger['unbound']))
                    batch = results['availability']
                    row = next(r for r in batch['category_candidates'] if r['family'] == 'denial_of_service')
                    selected = row['source_snap_operations']
                    linked_progress = [p for p in selected if p.get('rule') == 'cross_entry_state_gate_core_effect']
                    if mode == 'static-stage1-ranked-v9':
                        progress, = linked_progress
                        self.assertEqual(progress['quote'], 'completed++')
                        self.assertFalse(progress['admission_eligible'])
                        self.assertTrue(progress['location_only'])
                        self.assertEqual({p['quote'] for p in progress['related_evidence']},
                                         {'ready = enabled', 'require(ready)'})
                    else:
                        self.assertEqual(linked_progress, [])
                    native = selected[0]
                    self.assertEqual((native['quote'], native['stage_source'], native['native']['report_id']),
                                     ('ready = enabled', 'native_tool_coordinate', 'original-coordinate'))
                    self.assertIn('native_tool_coordinate', [
                        o['source'] for o in batch['judgment_material']['cards']['denial_of_service']['observations']])
                    self.assertTrue(batch['cluster_ledger']['families']['denial_of_service']['groups'])
        self.assertEqual(admissions, [admissions[0]] * len(MODES))
