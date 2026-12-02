"""Exact receiver assignments remain symbolic even when lifecycle value is unknown."""
import copy
import json
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.verification.effects.evidence_payout import payout_constraints
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.effects.test_modern_payout_context import LABELS, source_packet


PAYOUT = 'beneficiary.transfer(this.balance)'
ASSIGN = 'beneficiary=msg.sender;'


def packet(setter='function change() public {' + ASSIGN + '}',
           payout=PAYOUT + ';', extra='', declarations='address beneficiary;address admin;'):
    source = ('pragma solidity ^0.4.24; contract C {' + declarations +
              'constructor() public {beneficiary=msg.sender;}' + setter +
              'function release() public {' + payout + '}' + extra + '}')
    return source_packet(source, PAYOUT, '0.4.26')


def relations(p):
    rows = payout_constraints(p, p['candidates'][0])['payout_context']
    return rows[0].get('receiver_assignments', [])


class PayoutReceiverAssignmentTests(unittest.TestCase):
    def test_exact_runtime_assignment_binds_receiver_to_setter_caller_despite_unknown_lifecycle(self):
        # Dropping a direct symbolic assignment because the whole lifecycle is
        # unknown loses the source-established setter-to-receiver relationship.
        p = packet()
        before = copy.deepcopy(p)
        rows = relations(p)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        facts = {f['id']: f for f in p['evidence']}
        self.assertEqual(row['rule'], 'receiver_equals_setter_sender_after_assignment')
        self.assertEqual(row['state_id'], 'V1')
        self.assertEqual(facts[row['setter_entry_id']]['function_kind'], 'function')
        self.assertEqual(facts[row['setter_entry_id']]['visibility'], 'public')
        self.assertNotEqual(row['setter_entry_id'], row['payout_entry_id'])
        self.assertEqual(row['receiver_if_prerequisites_hold'], {
            'expression': {'kind': 'builtin', 'role': 'message_sender'},
            'evaluation_function_id': row['setter_entry_id'],
        })
        self.assertEqual(facts[row['write_id']]['expression']['operands'], [
            {'kind': 'symbol', 'id': 'V1', 'role': 'state'},
            {'kind': 'builtin', 'role': 'message_sender'},
        ])
        self.assertEqual(row['setter_control_path'], [])
        self.assertEqual(row['payout_control_path'], [])
        self.assertEqual(row['setter_guard_ids'], [])
        self.assertEqual(row['payout_guard_ids'], [])
        self.assertEqual(row['entry_guard_scope'], 'supplied_facts_only')
        self.assertEqual(row['prerequisites'], {
            'setter_assignment_executes_and_entry_commits': 'not_proven',
            'payout_entry_subsequently_reaches_receiver_read': 'not_proven',
            'receiver_state_preserved_between_assignment_and_payout_read': 'not_proven',
            'entry_guard_completeness': 'not_proven',
            'entry_guards_funding_and_entitlement': 'not_evaluated',
        })
        state = facts[row['state_relation_id']]
        self.assertEqual(row['current_value_status'], 'unknown')
        self.assertEqual(row['lifecycle_unknown_effects'], state['state_lifecycle']['unknown_effects'])
        self.assertIn('opaque_call', row['lifecycle_unknown_effects'])
        self.assertLessEqual(set(row['evidence_ids']), set(p['candidates'][0]['evidence_ids']))
        self.assertEqual(p, before)
        rules = constraints(p, p['candidates'][0])
        self.assertFalse(rules['conditional_risk'])
        self.assertFalse(rules['blocking_proofs'])

    def test_construction_only_private_and_different_state_writes_are_not_runtime_receiver_setters(self):
        # Constructor message_sender is the deployer; a private helper or a
        # write to another compiler symbol is not this public receiver setter.
        for setter in ('', 'function change() private {' + ASSIGN + '}',
                       'function change() public {admin=msg.sender;}'):
            with self.subTest(setter=setter):
                self.assertEqual(relations(packet(setter)), [])
        source = ('pragma solidity ^0.4.24;contract C {address beneficiary;'
                  'function C() public {' + ASSIGN + '}'
                  'function release() public {' + PAYOUT + ';}}')
        self.assertEqual(relations(source_packet(source, PAYOUT, '0.4.26')), [])

    def test_actual_setter_and_payout_guards_remain_explicit_unevaluated_prerequisites(self):
        # Erasing a guard while connecting a setter would turn conditional
        # substitution into a false claim of unrestricted caller control.
        for setter_guard, payout_guard in ((True, False), (False, True), (True, True)):
            setter = 'function change() public {' + ('require(msg.sender==beneficiary);' if setter_guard else '') + ASSIGN + '}'
            payout = ('require(msg.sender==admin);' if payout_guard else '') + PAYOUT + ';'
            p = packet(setter, payout)
            rows = relations(p)
            with self.subTest(setter_guard=setter_guard, payout_guard=payout_guard):
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual(bool(row['setter_guard_ids']), setter_guard)
                self.assertEqual(bool(row['payout_guard_ids']), payout_guard)
                facts = {f['id']: f for f in p['evidence']}
                for key, entry in (('setter_guard_ids', 'setter_entry_id'), ('payout_guard_ids', 'payout_entry_id')):
                    for gid in row[key]:
                        self.assertEqual(facts[gid]['function_id'], row[entry])
                        self.assertEqual(facts[gid]['condition']['operator'], '==')
                        self.assertIn(gid, row['evidence_ids'])
                self.assertEqual(row['prerequisites']['entry_guards_funding_and_entitlement'], 'not_evaluated')

    def test_overwrites_optional_paths_modifiers_and_opaque_calls_do_not_claim_preserved_receiver(self):
        # Reaching the assignment once does not preserve it through another
        # write, callback, helper, modifier or optional branch.
        variants = [
            # This guard is supplied but its condition operation is outside
            # this candidate's retained state slice; the inventory is incomplete.
            ('function change() public {require(msg.sender==admin);' + ASSIGN + '}', PAYOUT + ';', ''),
            ('function change() public {' + ASSIGN + 'beneficiary=admin;}', PAYOUT + ';', ''),
            ('function change() public {' + ASSIGN + '}', 'beneficiary=admin;' + PAYOUT + ';', ''),
            ('function change() public {if(msg.sender==admin){' + ASSIGN + '}}', PAYOUT + ';', ''),
            ('function change() public gated {' + ASSIGN + '}', PAYOUT + ';',
             'modifier gated(){require(msg.sender==admin);_;}'),
            ('function change() public {' + ASSIGN + 'admin.call("");}', PAYOUT + ';', ''),
            ('function change() public {' + ASSIGN + '}', 'reset();' + PAYOUT + ';',
             'function reset() internal {beneficiary=admin;}'),
        ]
        for setter, payout, extra in variants:
            with self.subTest(setter=setter, payout=payout):
                self.assertEqual(relations(packet(setter, payout, extra)), [])

    def test_relation_requires_owned_native_write_access_and_complete_entry_inventory(self):
        # Other candidates' facts, lexical aliases or generic lifecycle rows
        # cannot replace the exact compiler write/read and native payout.
        original = packet()
        baseline = {f['id']: f for f in original['evidence']}
        setter = next(f for f in baseline.values() if f.get('operation') == 'state_write'
                      and baseline[f['function_id']]['function_kind'] == 'function')
        native = next(f for f in baseline.values() if f['kind'] == 'call_relation')
        state = next(f for f in baseline.values() if f.get('state_id') == 'V1')
        for mutation in ('unowned_write', 'unowned_native', 'unowned_state', 'inventory', 'deferred',
                         'lexical_write', 'lexical_access', 'construction_lifecycle', 'unknown_native',
                         'alias', 'inheritance', 'opaque_scope'):
            p = copy.deepcopy(original)
            facts = {f['id']: f for f in p['evidence']}
            c = p['candidates'][0]
            life = facts[state['id']]['state_lifecycle']
            if mutation.startswith('unowned_'):
                removed = {'unowned_write': setter['id'], 'unowned_native': native['id'], 'unowned_state': state['id']}[mutation]
                c['evidence_ids'].remove(removed)
            elif mutation == 'inventory':
                c['operation_inventory'] = [r for r in c['operation_inventory'] if r['function_id'] != setter['function_id']]
            elif mutation == 'deferred':
                c['deferred_evidence_ids'] = ['G99']
            elif mutation == 'lexical_write':
                facts[setter['id']]['indexing_mode'] = 'lexical_fallback'
            elif mutation == 'lexical_access':
                for writer in facts[state['id']]['writers']:
                    for access in writer['accesses']:
                        access['binding_basis'] = 'unknown'
            elif mutation == 'construction_lifecycle':
                for write in life['writes']:
                    write['phase'] = 'construction'
            elif mutation == 'unknown_native':
                facts[native['id']]['resolution'] = 'dynamic'
            elif mutation == 'opaque_scope':
                life['scope_kind'] = 'declaring_contract'
            else:
                life['unknown_effects'].append('storage_alias' if mutation == 'alias' else 'inheritance')
            with self.subTest(mutation=mutation):
                self.assertEqual(relations(p), [])

    def test_relation_reaches_selection_without_forcing_risk_or_rewriting_assessments(self):
        # This evidence card must reach consumers while both a supported claim
        # and a claim with a decisive unresolved state relationship remain legal.
        p = packet()
        supported = answer(p)
        checks, _ = grounded.parse_checks(json.dumps(supported), p, LABELS)
        before = copy.deepcopy(checks)
        data = grounded.selection_data(p, checks, LABELS)
        rows = data['payout_context']['C1'][0].get('receiver_assignments', [])
        self.assertEqual(len(rows), 1)
        self.assertLessEqual(set(rows[0]['evidence_ids']), {f['id'] for f in data['evidence']})
        self.assertEqual(checks, before)
        unknown = copy.deepcopy(supported)
        review = unknown['checks']['C1']
        review.update(risk_status='unknown', risk_evidence=[], verdict='insufficient',
                      protection_status='not_applicable', protection_evidence=[], evidence=[],
                      missing=[dict(kind='state_binding', evidence_id=rows[0]['state_relation_id'], affects='risk')])
        self.assertEqual(grounded.parse_checks(json.dumps(unknown), p, LABELS)[0][0]['verdict'], 'insufficient')


if __name__ == '__main__':
    unittest.main()
