"""Generation must exclude the structural assessments the parser rejects."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import unittest
import tempfile

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_focus import focus_packet
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.model.test_evidence_focus import CASES
from tests.evidence.protocol.test_evidence_grounded import answer, initialized_arithmetic
from tests.evidence.protocol.test_evidence_reasoning import ignored


REPLAY = json.loads((PROJECT_ROOT / 'tests/fixtures/grounded_protocol_replay.json').read_text())
LABELS = REPLAY['labels']


class GroundedProtocolConstraintTests(unittest.TestCase):
    def assert_generation(self, packet, value, accepted):
        schema = grounded.response_format(packet, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), accepted)
        wire = output_constraint(schema, 'compact_grammar')
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(wire['structured_outputs']['grammar'])
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value, separators=(',', ':'))), accepted)
        if accepted:
            grounded.parse_checks(json.dumps(value), packet, LABELS)
        else:
            with self.assertRaises(ValueError):
                grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_actual_missing_proof_citations_are_excluded_before_generation(self):
        case = REPLAY['cases']['explicit_failure_revert']
        for value in case['responses']:
            with self.subTest(value=value['checks']['C1']['protection_evidence']):
                self.assert_generation(case['packet'], value, False)

    def test_actual_conditional_risk_contradictions_are_excluded_before_generation(self):
        case = REPLAY['cases']['safe_sub']
        for value in case['responses']:
            with self.subTest(risk=value['checks']['C1']['risk_status']):
                self.assert_generation(case['packet'], value, False)

    def test_native_proof_citation_remains_valid_in_every_list_position(self):
        case = REPLAY['cases']['explicit_failure_revert']
        for ids in (['O2'], ['O2', 'G1'], ['G1', 'O2'], ['O2', 'G1', 'G2'],
                    ['G1', 'O2', 'G2'], ['G1', 'G2', 'O2']):
            value = copy.deepcopy(case['responses'][0])
            value['checks']['C1']['protection_evidence'] = ids
            with self.subTest(ids=ids):
                self.assert_generation(case['packet'], value, True)

    def test_conditional_risk_still_allows_blocked_unblocked_and_unknown_protection(self):
        packet = REPLAY['cases']['safe_sub']['packet']
        for protection, verdict in [('blocks', 'refuted'), ('does_not_block', 'supported'),
                                    ('unknown', 'insufficient')]:
            missing = [dict(kind='state_binding', evidence_id='D1', affects='protection')] if protection == 'unknown' else []
            value = answer(packet, protection=protection, verdict=verdict, missing=missing)
            value['checks']['C1']['protection_evidence'] = ['G1']
            with self.subTest(protection=protection):
                self.assert_generation(packet, value, True)

    def test_other_function_guard_is_excluded_for_effectiveness_claims(self):
        packet = CASES['c001']['packet']
        for protection, verdict in [('blocks', 'refuted'), ('does_not_block', 'supported')]:
            value = answer(packet, protection=protection, verdict=verdict)
            value['checks']['C1']['protection_evidence'] = ['G3']
            with self.subTest(protection=protection):
                self.assert_generation(packet, value, False)
            value['checks']['C1']['protection_evidence'] = ['G1']
            self.assert_generation(packet, value, True)

    def test_refutation_waits_for_deferred_context_but_other_states_remain(self):
        packet = focus_packet(CASES['c001']['packet'])
        value = answer(packet, protection='blocks', verdict='refuted')
        value['checks']['C1']['protection_evidence'] = ['G1']
        self.assert_generation(packet, value, False)
        self.assert_generation(packet, answer(packet), True)
        missing = [dict(kind='candidate_context', evidence_id='R1', affects='protection')]
        self.assert_generation(packet, answer(packet, protection='unknown', verdict='insufficient', missing=missing), True)

    def test_native_proof_with_deferred_context_still_requests_expansion(self):
        packet = copy.deepcopy(REPLAY['cases']['explicit_failure_revert']['packet'])
        packet['candidates'][0]['deferred_evidence_ids'] = ['O99']
        missing = [dict(kind='candidate_context', evidence_id='R1', affects='protection')]
        self.assert_generation(packet, answer(packet, protection='unknown', verdict='insufficient', missing=missing), True)
        value = copy.deepcopy(REPLAY['cases']['explicit_failure_revert']['responses'][0])
        value['checks']['C1']['protection_evidence'] = ['O2']
        self.assert_generation(packet, value, False)

    def test_not_met_requires_checked_relation_not_merely_a_root_operation(self):
        packet = copy.deepcopy(CASES['c001']['packet'])
        # A different receiver removes this narrow conditional trigger; it does
        # not make a dependency edge sufficient contrary evidence.
        op = next(f for f in packet['evidence'] if f['id'] == 'O6')
        op['expression']['callee']['callee']['base']['base'] = dict(kind='symbol', id='V3')
        value = answer(packet, risk='not_met', verdict='refuted')
        value['checks']['C1']['risk_evidence'] = ['D1']
        self.assert_generation(packet, value, False)
        value['checks']['C1']['risk_evidence'] = ['O6']
        self.assert_generation(packet, value, False)
        value['checks']['C1']['risk_evidence'] = ['D1', 'O6']
        self.assert_generation(packet, value, False)

    def test_no_conditional_trigger_does_not_force_risk_met(self):
        packet = grounded.prepare_evidence(initialized_arithmetic(), LABELS)['packet']
        self.assert_generation(packet, answer(packet, risk='not_met', verdict='refuted'), True)

    def test_narrowing_citation_scope_preserves_legal_list_cardinality(self):
        packet = grounded.prepare_evidence(ignored(), LABELS)['packet']
        for protection, verdict in [('blocks', 'refuted'), ('does_not_block', 'supported')]:
            value = answer(packet, protection=protection, verdict=verdict)
            # Duplicate citations were legal; narrowing ID permission must not
            # silently introduce a new cardinality or uniqueness requirement.
            value['checks']['C1']['protection_evidence'] = ['O1', 'O1']
            with self.subTest(protection=protection):
                self.assert_generation(packet, value, True)


class NativeAuthorityConstraintTests(unittest.TestCase):
    labels = ['SWC-104', 'SWC-106', 'SWC-112', 'no_target']

    def packet(self, body, category='SWC-112', quote='target.delegatecall(data)', compiled=True, pragma='0.4.26'):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from tests.evidence.model.test_evidence_packet import record
        root = PROJECT_ROOT
        item = record('pragma solidity ' + pragma + ';' + body, [(category, quote)])
        if compiled:
            with tempfile.TemporaryDirectory() as tmp:
                item = prepare_record(item, root / '.local-runtime/solcx', Path(tmp) / 'ast')
            self.assertEqual(item['compiler_ast']['status'], 'ok', item['compiler_ast'].get('diagnostics'))
        return grounded.prepare_evidence(item, self.labels)['packet']

    def constraints(self, packet):
        return grounded.constraints(packet, packet['candidates'][0])

    def accepts(self, packet, value, expected):
        schema = grounded.response_format(packet, self.labels)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), expected)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        compiler = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertEqual(xgr.GrammarMatcher(compiler).accept_string(json.dumps(value, separators=(',', ':'))), expected)
        if expected:
            grounded.parse_checks(json.dumps(value), packet, self.labels)
        else:
            with self.assertRaises(ValueError): grounded.parse_checks(json.dumps(value), packet, self.labels)

    def test_parameter_target_risk_is_separate_from_success_check(self):
        p = self.packet('contract C {function f(address target, bytes data) public {require(target.delegatecall(data));}}')
        rules = self.constraints(p)
        self.assertTrue(rules['conditional_risk'])
        trigger = rules['conditional_risk'][0]
        self.assertEqual(trigger['rule'], 'caller_parameter_delegatecall')
        call = next(f for f in p['evidence'] if f.get('operation') == 'external_call')
        self.assertIn(call['id'], trigger['evidence'])
        guard = next(f for f in p['evidence'] if f.get('guard_kind') == 'require')
        self.assertIn(guard['id'], rules['nonblocking_protection_ids'])
        wrong = answer(p, protection='blocks', verdict='refuted')
        wrong['checks']['C1']['protection_evidence'] = [guard['id']]
        self.accepts(p, wrong, False)
        self.accepts(p, answer(p), True)

    def test_real_target_allowlist_remains_an_admissible_protection(self):
        p = self.packet('contract C {address trusted; function f(address target, bytes data) public '
                        '{require(target==trusted); require(target.delegatecall(data));}}')
        rules = self.constraints(p)
        self.assertTrue(rules['conditional_risk'])
        guard = next(f for f in p['evidence'] if f.get('condition', {}).get('operator') == '==')
        self.assertNotIn(guard['id'], rules['nonblocking_protection_ids'])
        review = answer(p, protection='blocks', verdict='refuted')
        review['checks']['C1']['protection_evidence'] = [guard['id']]
        self.accepts(p, review, True)

    def test_optional_revert_message_does_not_turn_success_into_authority(self):
        p = self.packet('contract C {function f(address target, bytes data) public '
                        '{require(target.delegatecall(data), "failed");}}')
        wrapper = next(f for f in p['evidence'] if f.get('expression', {}).get('callee') ==
                       dict(kind='builtin', role='require'))
        self.assertIn(wrapper['id'], self.constraints(p)['nonblocking_protection_ids'])
        review = answer(p, protection='blocks', verdict='refuted')
        review['checks']['C1']['protection_evidence'] = [wrapper['id']]
        self.accepts(p, review, False)

    def test_unresolved_or_omitted_mutations_do_not_preserve_parameter_value(self):
        body = 'contract C {function f(address target, bytes data) public {assembly {target := 1} target.delegatecall(data);}}'
        self.assertEqual(self.constraints(self.packet(body))['conditional_risk'], [])
        p = self.packet('contract C {function f(address target, bytes data) public {target.delegatecall(data);}}')
        # Source inventory knows an operation was omitted from this context.
        p['candidates'][0]['operation_inventory'][0]['indexed_operation_count'] += 1
        self.assertEqual(self.constraints(p)['conditional_risk'], [])

    def test_arbitrary_delegate_body_gap_closes_but_external_permission_body_stays(self):
        bodies = [
            'contract C {function f(address target, bytes data) public {require(target.delegatecall(data));}}',
            'contract Auth {function allowed(address who) public returns(bool);} '
            'contract C {Auth auth; function f(address target, bytes data) public '
            '{require(auth.allowed(msg.sender)); require(target.delegatecall(data));}}']
        for body in bodies:
            p = self.packet(body)
            options = grounded.gap_options(p, p['candidates'][0])
            self.assertTrue(self.constraints(p)['conditional_risk'])
            for channel in (f for f in p['evidence'] if f.get('kind') == 'call_relation'):
                gap = dict(kind='call_target', evidence_id=channel['id'])
                with self.subTest(channel=channel['id'], body=body):
                    if channel.get('external_boundary', {}).get('operation') == 'delegatecall':
                        self.assertNotIn(gap, options)
                    else:
                        self.assertIn(gap, options)
        p = self.packet('contract C {address target; function f(bytes data) public {target.delegatecall(data);}}')
        channel = next(f for f in p['evidence'] if f.get('kind') == 'call_relation')
        self.assertIn(dict(kind='call_target', evidence_id=channel['id']), grounded.gap_options(p, p['candidates'][0]))

    def test_actual_entry_authorization_cannot_be_ignored_as_not_applicable(self):
        for category, operation, params in [('SWC-106', 'selfdestruct(msg.sender)', ''),
                                            ('SWC-112', 'target.delegatecall(data)', 'address target, bytes data')]:
            p = self.packet('contract C {address owner; function f(' + params + ') public '
                            '{require(msg.sender==owner);' + operation + ';}}', category, operation)
            guard = next(f for f in p['evidence'] if f.get('guard_kind') == 'require')
            with self.subTest(category=category):
                self.accepts(p, answer(p), False)
                for protection, verdict in [('blocks', 'refuted'), ('does_not_block', 'supported')]:
                    review = answer(p, protection=protection, verdict=verdict)
                    review['checks']['C1']['protection_evidence'] = [guard['id']]
                    self.accepts(p, review, True)
                    op = next(f for f in p['evidence'] if f.get('operation') in ('destruction', 'external_call'))
                    review['checks']['C1']['protection_evidence'] = [op['id']]
                    self.accepts(p, review, False)

    def test_nested_success_wrapper_is_not_a_second_delegatecall_location(self):
        for message in ('', ', "failed"'):
            p = self.packet('contract C {function f(address target, bytes data) public '
                            '{require(target.delegatecall(data)' + message + ');}}')
            self.assertEqual(p['candidates'][0]['alignment'], 'ambiguous')  # raw report is preserved
            self.assertFalse(any(o['kind']=='source_location' for o in grounded.gap_options(p, p['candidates'][0])))
        p = self.packet('contract C {function f(address target, bytes data) public '
                        '{target.delegatecall(data); target.delegatecall(data);}}')
        self.assertTrue(any(o['kind']=='source_location' for c in p['candidates'] for o in grounded.gap_options(p, c)))

    def test_complete_fixed_sender_gate_blocks_only_nonmatching_caller(self):
        for category, operation, params in [('SWC-106', 'selfdestruct(msg.sender)', ''),
                                            ('SWC-112', 'require(target.delegatecall(data))', 'address target, bytes data')]:
            p = self.packet('contract C {function f(' + params + ') public '
                            '{require(msg.sender==address(0x789a));' + operation + ';}}', category, operation)
            rules = self.constraints(p)
            with self.subTest(category=category):
                self.assertTrue(rules['blocking_proofs'])
                proof = rules['blocking_proofs'][0]
                self.assertEqual(proof['rule'], 'fixed_sender_gate_before_native_effect')
                guard = next(f for f in p['evidence'] if f['id']==proof['evidence_ids'][-1])
                self.assertEqual(guard['guard_kind'], 'require')
                for protection, verdict, expected in [('blocks','refuted',True), ('does_not_block','supported',False)]:
                    review = answer(p, protection=protection, verdict=verdict)
                    review['checks']['C1']['protection_evidence'] = [guard['id']]
                    self.accepts(p, review, expected)

    def test_fixed_sender_proof_requires_complete_straight_line_entry(self):
        for body in [
            'address owner; function f(address target, bytes data) public {require(msg.sender==owner); target.delegatecall(data);}',
            'function f(address target, bytes data) public {require(msg.sender==target); target.delegatecall(data);}',
            'function f(address target, bytes data) public {require(msg.sender!=address(0)); target.delegatecall(data);}',
            'function f(address target, bytes data, bool gate) public {if(gate){require(msg.sender==address(1));} target.delegatecall(data);}',
            'modifier m(){_;} function f(address target, bytes data) public m {require(msg.sender==address(1)); target.delegatecall(data);}',
            'function f(address target, bytes data) public {assembly {target := 1} require(msg.sender==address(1)); target.delegatecall(data);}',
            'function f(address target, bytes data) public {target.delegatecall(data);require(msg.sender==address(1));}',
            'function f(address target, bytes data) public {require(msg.sender==address(1), '
            'target.delegatecall(data) ? "ok" : "bad"); address(1);}',
        ]:
            with self.subTest(body=body):
                self.assertEqual(self.constraints(self.packet('contract C {' + body + '}'))['blocking_proofs'], [])

    def test_ambiguous_target_origin_is_not_declared_caller_controlled(self):
        for body, compiled in [
            ('contract C {address target; function f(bytes data) public {target.delegatecall(data);}}', True),
            ('contract C {function f(address target, bytes data) internal {target.delegatecall(data);}}', True),
            ('contract C {function f(address target, bytes data) public {target=address(1); target.delegatecall(data);}}', True),
            ('contract C {function f(address target, bytes data) public {target.delegatecall(data);}}', False)]:
            with self.subTest(body=body, compiled=compiled):
                self.assertEqual(self.constraints(self.packet(body, compiled=compiled))['conditional_risk'], [])
        shadowed = self.packet('contract Target {function delegatecall(bytes memory data) public returns(bool){return true;}} '
            'contract C {function f(Target target, bytes memory data) public {target.delegatecall(data);}}', pragma='^0.8.0')
        self.assertEqual(self.constraints(shadowed)['conditional_risk'], [])

    def test_native_destruction_has_conditional_risk_with_or_without_authority_guard(self):
        for guard in ('', 'require(msg.sender==owner);'):
            p = self.packet('contract C {address owner; function close() {' + guard + 'selfdestruct(msg.sender);}}',
                            'SWC-106', 'selfdestruct(msg.sender)')
            rules = self.constraints(p)
            self.assertTrue(rules['conditional_risk'])
            self.assertEqual(rules['conditional_risk'][0]['rule'], 'native_selfdestruct_entry')
            if guard:
                witness = next(f for f in p['evidence'] if f.get('guard_kind') == 'require')
                review = answer(p, protection='blocks', verdict='refuted')
                review['checks']['C1']['protection_evidence'] = [witness['id']]
                self.accepts(p, review, True)
            else:
                self.accepts(p, answer(p), True)

    def test_shadowed_or_unbound_destruction_is_not_a_native_trigger(self):
        for body, compiled in [
            ('contract C {function selfdestruct(address to) internal {} function close() public {selfdestruct(msg.sender);}}', True),
            ('contract C {function close() public {selfdestruct(msg.sender);}}', False),
            ('contract C {function close() private {selfdestruct(msg.sender);}}', True)]:
            with self.subTest(body=body, compiled=compiled):
                p = self.packet(body, 'SWC-106', 'selfdestruct(msg.sender)', compiled=compiled)
                self.assertEqual(self.constraints(p)['conditional_risk'], [])

    def test_native_category_does_not_inherit_failure_handling_proof(self):
        body = 'contract C {function f(address target, bytes data) public {require(target.delegatecall(data));}}'
        p = self.packet(body)
        self.assertEqual(self.constraints(p)['blocking_proofs'], [])
        checked = self.packet(body, 'SWC-104')
        self.assertEqual(self.constraints(checked)['conditional_risk'][0]['rule'], 'reported_success_flag')
        self.assertNotEqual(grounded.instruction(p), grounded.instruction(checked))
        messages = grounded.render(p, self.labels, grounded.instruction(p))
        data = json.loads(messages[1]['content'])
        self.assertIn('delegatecall', data['reasoning_cards'][0]['trigger'])


if __name__ == '__main__':
    unittest.main()
