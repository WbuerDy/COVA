"""Applied callback guards require assessment, never an automatic safety verdict."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

from contract_evidence.collection.candidate_discovery import discover_candidates
from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence
from contract_evidence.common.taxonomy import expand_native_labels
from tests.evidence.model.test_evidence_packet import LABELS, record


CONTROL_FIXTURES = PROJECT_ROOT / 'tests/fixtures/recovery-controls'


def analyze(packet, candidate=None):
    from contract_evidence.verification.execution.evidence_callback_guards import callback_guard_constraints
    return callback_guard_constraints(packet, candidate or packet['candidates'][0])


def packet(modifier='require(!entered);entered=true;_;entered=false;', *,
           application='gate', body='a.call("");', helpers=''):
    source = ('pragma solidity 0.4.26;contract C {bool entered;bool other;bool enabled;'
              'modifier gate(){' + modifier + '}function f(address a) public ' + application
              + '{' + body + '}' + helpers + '}')
    return prepare_evidence(record(source, [('SWC-107', 'a.call("")')]), LABELS)['packet']


class CallbackGuardObligationTests(unittest.TestCase):
    # Forgetting the application witness lets a model call an actual mutex absent.
    def test_actual_applied_mutex_gets_an_obligation_without_a_safety_proof(self):
        p = packet()
        original = copy.deepcopy(p)
        result = analyze(p)
        self.assertEqual(set(result), {'protection_obligations', 'required_context'})
        self.assertFalse(result['required_context'])
        self.assertEqual(len(result['protection_obligations']), 1)
        obligation = result['protection_obligations'][0]
        self.assertEqual(obligation['rule'], 'reported_callback_guard')
        self.assertEqual(obligation['guard_id'], 'G2')
        self.assertEqual(obligation['evidence'], ['O4', 'G2', 'G1', 'O1', 'O2', 'O3'])
        self.assertEqual(p, original)

    # Identifier spelling cannot grant or remove a protection obligation.
    def test_mutex_recognition_uses_state_identity_instead_of_lock_names(self):
        source = ('contract C {bool busy;modifier ordinary(){require(!busy);busy=true;_;busy=false;}'
                  'function f(address a) public ordinary {a.call("");}}')
        p = prepare_evidence(record(source, [('SWC-107', 'a.call("")')]), LABELS)['packet']
        self.assertEqual(len(analyze(p)['protection_obligations']), 1)

    # The observed false-positive control must retain its actual applied modifier.
    def test_real_compiler_control_requires_context_then_retains_the_obligation(self):
        labels = expand_native_labels(json.loads((CONTROL_FIXTURES / 'labels.json').read_text()))
        records = json.loads((CONTROL_FIXTURES / 'records.json').read_text())
        source = next(r for r in records if r['id'] == 'locked_negative')
        discovered, _ = discover_candidates(source, labels)
        p = prepare_evidence(discovered, labels)['packet']
        candidate = next(c for c in p['candidates'] if c['category'] == 'SWC-107')
        self.assertEqual(candidate['deferred_evidence_ids'], ['O4', 'O5'])
        result = analyze(p, candidate)
        self.assertTrue(result['required_context'])
        self.assertEqual(result['protection_obligations'][0]['guard_id'], 'G2')
        self.assertEqual(result['protection_obligations'][0]['evidence'],
                         ['O9', 'G2', 'G1', 'O1', 'O2', 'O3'])
        closed = copy.deepcopy(candidate)
        closed['evidence_ids'] += closed['deferred_evidence_ids']
        closed['deferred_evidence_ids'] = []
        after = analyze(p, closed)
        self.assertFalse(after['required_context'])
        self.assertEqual(after['protection_obligations'], result['protection_obligations'])

    # A boolean written by the modifier must be the exact state checked on entry.
    def test_wrong_state_symbol_is_not_a_recognized_mutex(self):
        for body in ['require(!entered);other=true;_;other=false;',
                     'require(!entered);entered=true;_;other=false;']:
            with self.subTest(body=body):
                self.assertEqual(analyze(packet(body)),
                                 dict(protection_obligations=[], required_context=False))

    # Bypasses, reversed checks, early releases and repeated continuations are unsafe.
    def test_noncanonical_modifier_paths_do_not_force_context_or_protection(self):
        bodies = [
            'if(enabled){require(!entered);entered=true;}_;entered=false;',
            'require(!entered);if(enabled){entered=true;}_;entered=false;',
            'require(!entered);entered=true;entered=false;_;entered=false;',
            'require(!entered);entered=true;_;entered=false;_;',
            'entered=true;require(!entered);_;entered=false;',
            'require(entered);entered=true;_;entered=false;',
            'require(!entered);entered=true;if(enabled){_;}entered=false;',
            'require(!entered);entered=true;return;_;entered=false;',
        ]
        for body in bodies:
            with self.subTest(body=body):
                result = analyze(packet(body))
                self.assertFalse(result['protection_obligations'])
                self.assertFalse(result['required_context'])

    # The caller can invalidate an otherwise canonical modifier before the call.
    def test_caller_early_release_is_not_recognized_as_callback_protection(self):
        for body in ['entered=false;a.call("");', 'if(enabled){entered=false;}a.call("");']:
            with self.subTest(body=body):
                result = analyze(packet(body=body))
                self.assertFalse(result['protection_obligations'])
                self.assertFalse(result['required_context'])

    # Merely defining a mutex or applying it to another function cannot bind it.
    def test_unapplied_and_other_function_modifiers_do_not_apply_to_reported_call(self):
        for helpers in ['', 'function g() public gate {}']:
            with self.subTest(helpers=helpers):
                result = analyze(packet(application='', helpers=helpers))
                self.assertFalse(result['protection_obligations'])
                self.assertFalse(result['required_context'])

    # Facts outside candidate permissions cannot supply the missing lock write.
    def test_incomplete_or_untyped_mutex_does_not_create_an_obligation(self):
        for mutation in ['missing_write', 'missing_type', 'wrong_type', 'wrong_continuation']:
            with self.subTest(mutation=mutation):
                p = packet()
                candidate = p['candidates'][0]
                if mutation == 'missing_write':
                    candidate['evidence_ids'].remove('O2')
                    candidate['deferred_evidence_ids'] = ['O2']
                elif mutation == 'missing_type':
                    p['symbol_types'] = []
                elif mutation == 'wrong_type':
                    p['symbol_types'][0]['type_family'] = 'unsigned_integer'
                else:
                    next(f for f in p['evidence'] if f['id'] == 'G2')['continuation_function_id'] = 'F1'
                result = analyze(p)
                self.assertFalse(result['protection_obligations'])
                self.assertFalse(result['required_context'])

    # A call named require is not evidence of the compiler builtin's behavior.
    def test_nonbuiltin_check_cannot_create_a_mutex_obligation(self):
        p = packet()
        next(f for f in p['evidence'] if f['id'] == 'O1')['expression']['callee'] = {
            'kind': 'symbol', 'id': 'V9', 'role': 'referenced_symbol'}
        self.assertFalse(analyze(p)['protection_obligations'])

    # Reentry obligations must not leak into other categories or arbitrary writes.
    def test_only_reported_external_calls_in_reentry_candidates_are_considered(self):
        p = packet()
        candidate = copy.deepcopy(p['candidates'][0])
        candidate['category'] = 'SWC-104'
        self.assertFalse(analyze(p, candidate)['protection_obligations'])
        next(f for f in p['evidence'] if f['kind'] == 'report')['operation_ids'] = ['O2']
        self.assertFalse(analyze(p)['protection_obligations'])


if __name__ == '__main__':
    unittest.main()
