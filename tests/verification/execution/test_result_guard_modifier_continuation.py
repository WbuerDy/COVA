"""Known success-only body effects cannot be called ignored across a modifier."""
from tests.support.paths import PROJECT_ROOT
import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.execution.evidence_result_guards import result_guard_constraints
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record, LABELS

ROOT = PROJECT_ROOT


def packet(modifier='if(msg.sender==owner){_;}', body='if(a.call("")){paid+=1;}', apply=True):
    source = ('pragma solidity 0.4.26; contract C {uint paid;address owner;'
              'modifier allowed(){' + modifier + '}'
              'function f(address a) public ' + ('allowed ' if apply else '') + '{' + body + '}}')
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(record(source, [('SWC-104', 'a.call("")')]),
                              ROOT / '.local-runtime/solcx', Path(tmp) / 'ast')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    return grounded.prepare_evidence(item, LABELS)['packet']


def analyze(p):
    return result_guard_constraints(p, p['candidates'][0])


class ResultGuardModifierContinuationTests(unittest.TestCase):
    def test_complete_success_only_body_waits_for_modifier_continuation_proof(self):
        for modifier in ['if(msg.sender==owner){_;}', '_;paid+=1;', 'paid+=1;_;', '_;_;']:
            with self.subTest(modifier=modifier):
                p = packet(modifier=modifier)
                result = analyze(p)
                self.assertFalse(result['blocking_proofs'])
                self.assertTrue(result['unresolved_guard_ids'])
                states = grounded.response_format(p, LABELS)['json_schema']['schema']['properties']['checks']['properties']['C1']['anyOf']
                self.assertTrue(states)
                self.assertEqual({v for state in states for v in state['properties']['verdict']['enum']}, {'insufficient'})
                self.assertTrue(all(state['properties']['missing'] for state in states))

    def test_unapplied_modifier_does_not_block_a_complete_body_proof(self):
        result = analyze(packet(apply=False))
        self.assertTrue(result['blocking_proofs'])
        self.assertFalse(result['unresolved_guard_ids'])

    def test_known_failure_side_effect_keeps_unsafe_case_representable(self):
        for body in ['if(a.call("")){paid+=1;}paid+=2;',
                     'if(a.call("")){paid+=1;}else{paid+=2;}',
                     'paid+=2;if(a.call("")){paid+=1;}']:
            with self.subTest(body=body):
                result = analyze(packet(body=body))
                self.assertFalse(result['blocking_proofs'])
                self.assertFalse(result['unresolved_guard_ids'])

    def test_missing_completeness_does_not_invent_local_effect_proof(self):
        original = packet()
        for field in ['body_shape', 'modifier_count']:
            p = copy.deepcopy(original)
            next(f for f in p['evidence'] if f.get('function_kind') == 'function').pop(field)
            self.assertFalse(analyze(p)['unresolved_guard_ids'])
        p = copy.deepcopy(original)
        p['candidates'][0]['operation_inventory'] = []
        self.assertFalse(analyze(p)['unresolved_guard_ids'])
