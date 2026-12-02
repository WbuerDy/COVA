"""Map complete compiler failure continuations to existing packet permissions."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.context import build_shared_context
from contract_evidence.evidence.model.evidence_packet import _Projection
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record
from tests.support.smartbugs_fixtures import frozen_verifier_input

ROOT = PROJECT_ROOT
LABELS = ['SWC-101', 'SWC-104', 'SWC-107', 'SWC-112', 'SWC-114', 'no_target']
SOURCE = '''pragma solidity 0.4.26;
contract C {
 uint credit;
 event Paid(address to, uint amount);
 event Failed(address to, uint amount);
 modifier checked() { require(credit > 0); _; }
 function withdraw(uint amount) external checked {
  require(credit >= amount);
  if (helper(msg.sender, amount)) { credit -= amount; }
 }
 function helper(address to, uint amount) private returns(bool) {
  bool ok = to.send(amount);
  if (ok) { emit Paid(to, amount); } else { emit Failed(to, amount); }
  return ok;
 }
}
'''


def projection_for(value, identity_maps=None):
    aligned = align_candidates(value)
    candidates = [candidate for candidate in aligned['candidates'] if candidate['category'] in LABELS]
    context = build_shared_context(dict(aligned, candidates=candidates))
    projection = _Projection(aligned, context, candidates, set(LABELS) - {'no_target'}, value,
                             identity_maps=identity_maps)
    packet = projection.build()['packet']
    for fact in packet['evidence']:
        fact.pop('failure_path', None)
        fact.pop('event_binding', None)
    return projection, packet


class FailurePathProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = ROOT / '.local-runtime/solcx/solc-v0.4.26'
        with tempfile.TemporaryDirectory() as tmp:
            cls.material = prepare_record(record(SOURCE, [('SWC-104', 'to.send(amount)')]),
                                          compiler.parent, Path(tmp) / 'ast', compiler=compiler)
        if cls.material['compiler_ast']['status'] != 'ok':
            raise AssertionError(cls.material['compiler_ast'])

    def attach(self, projection, packet):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.model.evidence_failure_projection'),
                             'Complete compiler failure paths are not projected')
        from contract_evidence.evidence.model.evidence_failure_projection import attach_failure_paths
        before_maps = copy.deepcopy(dict(projection.audit_maps))
        before_permissions = copy.deepcopy(packet['candidates'])
        before_ids = [fact['id'] for fact in packet['evidence']]
        attach_failure_paths(projection, packet)
        self.assertEqual(dict(projection.audit_maps), before_maps)
        self.assertEqual(packet['candidates'], before_permissions)
        self.assertEqual([fact['id'] for fact in packet['evidence']], before_ids)

    def test_compiled_trace_uses_existing_facts_and_complete_operation_inventories(self):
        projection, packet = projection_for(self.material)
        self.attach(projection, packet)
        native = next(f for f in packet['evidence'] if f.get('operation') == 'external_call')
        path = native['failure_path']
        facts = {fact['id']: fact for fact in packet['evidence']}
        self.assertEqual((path['backend'], path['scope']), ('compiler_ast', 'private_return_failure'))
        self.assertEqual(path['result_symbol_id'], facts[path['return_id']]['expression']['id'])
        self.assertEqual(path['result_symbol_id'], native['result_binding']['symbol_ids'][0])
        self.assertEqual(len(path['helper_operation_ids']), 4)
        self.assertEqual(path['caller_reference_count'], 1)
        self.assertEqual(len(path['callers']), 1)
        caller = path['callers'][0]
        self.assertEqual(len(caller['operation_ids']), 4)
        self.assertEqual(len(caller['success_effect_ids']), 1)
        self.assertEqual(facts[caller['success_effect_ids'][0]]['operation'], 'state_write')
        self.assertEqual(len(caller['modifiers']), 1)
        self.assertEqual(len(caller['modifiers'][0]['operation_ids']), 1)
        self.assertEqual(len(path['event_operation_ids']), 2)
        self.assertTrue(all(facts[key]['event_binding'] == 'compiler_event' for key in path['event_operation_ids']))
        self.assertNotIn('helper', json.dumps(path).replace('helper_shape', '').replace('helper_guard_id', '')
                         .replace('helper_operation_ids', ''))

    def test_frozen_c059_maps_exact_operation_return_callers_and_full_inventories(self):
        value = frozen_verifier_input('c059')
        frozen = json.loads((ROOT / 'work/error95-evidence-20261114/final-v3-audit/packets/c059.json').read_text())
        projection, packet = projection_for(value, frozen['current_id_maps'])
        self.attach(projection, packet)
        native = next(f for f in packet['evidence'] if f['id'] == 'O140')
        path = native['failure_path']
        self.assertEqual((path['result_symbol_id'], path['return_id'], path['helper_guard_id']),
                         ('V70', 'G47', 'G10'))
        self.assertEqual(path['helper_operation_ids'], ['O139', 'O140', 'O141', 'O142'])
        self.assertEqual(path['event_operation_ids'], ['O141', 'O142'])
        self.assertEqual(path['caller_reference_count'], 3)
        self.assertEqual([(c['function_id'], c['operation_id'], c['call_relation_id'], c['guard_id'])
                          for c in path['callers']],
                         [('F10', 'O99', 'D23', 'G6'), ('F12', 'O110', 'D24', 'G7'),
                          ('F13', 'O118', 'D25', 'G8')])
        self.assertEqual([len(c['operation_ids']) for c in path['callers']], [4, 8, 8])
        self.assertEqual([c['success_effect_ids'] for c in path['callers']], [['O101'], ['O112'], ['O120']])
        self.assertEqual([[m['guard_id'] for m in c['modifiers']] for c in path['callers']],
                         [[], ['G33', 'G32'], ['G38', 'G37']])

    def test_missing_projected_event_or_caller_operation_withholds_entire_trace(self):
        for missing in ('event', 'caller', 'modifier'):
            with self.subTest(missing=missing):
                projection, packet = projection_for(self.material)
                functions = {key: value for key, value in projection.audit_maps['F'].items()}
                name = {'event': 'helper', 'caller': 'withdraw', 'modifier': 'checked'}[missing]
                function = next(key for key, code in functions.items() if projection.code[code]['name'] == name)
                dropped = next(f for f in packet['evidence'] if f.get('function_id') == function
                               and f.get('operation') == 'call')
                packet['evidence'].remove(dropped)
                self.attach(projection, packet)
                self.assertFalse(any('failure_path' in f or 'event_binding' in f for f in packet['evidence']))

    def test_fact_available_only_to_other_candidate_cannot_complete_trace(self):
        projection, packet = projection_for(self.material)
        dropped = next(f['id'] for f in packet['evidence'] if f.get('operation') == 'state_write')
        candidate = packet['candidates'][0]
        candidate['evidence_ids'].remove(dropped)
        packet['candidates'].append(dict(id='C999', category='SWC-104', evidence_ids=[dropped]))
        self.attach(projection, packet)
        self.assertFalse(any('failure_path' in f or 'event_binding' in f for f in packet['evidence']))

    def test_missing_inventory_count_cannot_certify_complete_caller(self):
        projection, packet = projection_for(self.material)
        candidate = packet['candidates'][0]
        caller_id = next(key for key, code in projection.audit_maps['F'].items()
                         if projection.code[code]['name'] == 'withdraw')
        candidate['operation_inventory'] = [row for row in candidate['operation_inventory']
                                            if row['function_id'] != caller_id]
        self.attach(projection, packet)
        self.assertFalse(any('failure_path' in f for f in packet['evidence']))


if __name__ == '__main__':
    unittest.main()
