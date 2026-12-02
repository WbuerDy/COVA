"""Transaction dependencies permit related guards, never certify a verdict."""
import copy
import json
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.verification.core.evidence_grounding import bindings, constraints
from contract_evidence.evidence.model.evidence_groups import select_packet, references
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.compiler.test_storage_identity import compiled, LABELS


SOURCE = ('contract C{uint reward;bool claimed;address owner;uint other;'
          'function set() public payable{require(!claimed);require(msg.sender==owner);'
          'owner.transfer(reward);reward=msg.value;}'
          'function claim(uint n) public{require(!claimed);require(n<10);'
          'msg.sender.transfer(reward);claimed=true;}'
          'function unrelated() public{require(other>0);other=2;}}')


def prepared(category='SWC-114'):
    record, _ = compiled(SOURCE, [(category, 'msg.sender.transfer(reward)')])
    return g.prepare_evidence(record, LABELS)['packet']


def setter_guard(packet):
    return next(f for f in packet['evidence'] if f.get('guard_kind') == 'require'
                and 'message_sender' in json.dumps(f.get('condition', {})))


class OrderingScopeTests(unittest.TestCase):
    def test_unary_setters_retain_their_access_conditions(self):
        for update in ('++reward;', '--reward;', 'delete reward;', 'reward++;'):
            source = ('contract C{uint reward;address owner;function set()public{'
                      'require(msg.sender==owner);' + update + '}'
                      'function claim()public{msg.sender.transfer(reward);}}')
            record, _ = compiled(source,
                                 [('SWC-114', 'msg.sender.transfer(reward)')])
            p = g.prepare_evidence(record, LABELS)['packet']; c = p['candidates'][0]
            self.assertIn(setter_guard(p)['id'], bindings(p, c)['protection_scope'], update)

    def test_lone_write_without_read_dependency_does_not_invent_transaction_frame(self):
        source = ('contract C{uint x;uint y;function a(uint n)public{x=n;}'
                  'function b(uint n)public{y=n;}}')
        record, _ = compiled(source, [('SWC-114', 'x=n')])
        p = g.prepare_evidence(record, LABELS)['packet']
        self.assertFalse(constraints(p, p['candidates'][0]).get('ordering_context'))

    def test_fallback_and_receive_are_possible_independent_entries(self):
        variants = [('function() external payable', '0.4.26'),
                    ('receive() external payable', '0.6.12')]
        for declaration, version in variants:
            source = ('contract C{uint reward;address owner;' + declaration +
                      '{require(msg.sender==owner);reward=msg.value;}'
                      'function claim()public{msg.sender.transfer(reward);}}')
            record, _ = compiled(source, [('SWC-114', 'msg.sender.transfer(reward)')], version)
            p = g.prepare_evidence(record, LABELS)['packet']; c = p['candidates'][0]
            self.assertIn(setter_guard(p)['id'], bindings(p, c)['protection_scope'], declaration)

    def test_selection_preserves_interaction_failure_channels(self):
        p = prepared(); c = p['candidates'][0]
        channels = {f['id'] for f in p['evidence'] if f['kind'] == 'call_relation'
                    and f.get('external_boundary', {}).get('failure_reporting') == 'revert_on_failure'}
        self.assertEqual(len(channels), 2)
        checks, _ = g.parse_checks(json.dumps(answer(p)), p, LABELS)
        selected = g.selection_data(p, checks, LABELS)
        self.assertLessEqual(channels, {f['id'] for f in selected['evidence']})

    def test_related_setter_guard_is_a_legal_potential_protection_witness(self):
        p = prepared(); c = p['candidates'][0]; guard = setter_guard(p)
        self.assertIn(guard['id'], bindings(p, c)['protection_scope'])
        value = answer(p, protection='blocks', verdict='refuted')
        value['checks'][c['id']]['protection_evidence'] = [guard['id']]
        fmt = g.response_format(p, LABELS)
        self.assertTrue(jsonschema.Draft202012Validator(fmt['json_schema']['schema']).is_valid(value))
        grammar = output_constraint(fmt, 'compact_grammar')['structured_outputs']['grammar']
        compiler = xgr.GrammarCompiler(xgr.TokenizerInfo([]))
        self.assertTrue(xgr.GrammarMatcher(compiler.compile_grammar(grammar)).accept_string(json.dumps(value, separators=(',', ':'))))
        # This validates citation permission, not the model's effectiveness claim.
        g.parse_checks(json.dumps(value), p, LABELS)

    def test_frames_retain_setter_and_payout_without_forcing_risk_or_protection(self):
        p = prepared(); c = p['candidates'][0]
        context = constraints(p, c).get('ordering_context')
        self.assertIsNotNone(context)
        self.assertEqual(len(context['functions']), 2)
        functions = {f['function_id']: f for f in context['functions']}
        self.assertIn(setter_guard(p)['id'], functions[setter_guard(p)['function_id']]['guard_ids'])
        self.assertTrue(all(f['operation_ids'] for f in functions.values()))
        self.assertTrue(context['state_relations'])
        self.assertFalse(constraints(p, c)['conditional_risk'])
        self.assertFalse(constraints(p, c)['blocking_proofs'])
        self.assertLessEqual({r for r in references(context) if r.startswith(('F', 'G', 'O', 'D'))}, set(c['evidence_ids']))
        report = next(f['id'] for f in p['evidence'] if f['kind'] == 'report')
        unknown = answer(p, risk='unknown', verdict='insufficient', missing=[
            dict(kind='risk_relation', evidence_id=report, affects='risk')])
        for value in (answer(p), unknown):
            g.parse_checks(json.dumps(value), p, LABELS)
        # A transaction frame grants scope, not contrary proof. The separate
        # setter-guard test preserves an actual cross-entry protection claim.
        with self.assertRaises(ValueError):
            g.parse_checks(json.dumps(answer(p, risk='not_met', verdict='refuted')), p, LABELS)

    def test_lexical_or_unbacked_state_access_does_not_expand_citation_scope(self):
        for mode in ('lexical', 'no_operation'):
            p = prepared(); c = p['candidates'][0]; guard = setter_guard(p)
            for f in p['evidence']:
                if f['kind'] != 'state_relation': continue
                for use in f.get('readers', []) + f.get('writers', []):
                    for a in use.get('accesses', []):
                        if mode == 'lexical': a['binding_basis'] = 'lexical_declaration'
                        else: a['order'] = 999999
            self.assertNotIn(guard['id'], bindings(p, c)['protection_scope'])

    def test_constructor_is_setup_not_a_second_transaction(self):
        source = ('contract C{uint reward;function C()public payable{reward=msg.value;}'
                  'function claim()public{msg.sender.transfer(reward);}}')
        record, _ = compiled(source, [('SWC-114', 'msg.sender.transfer(reward)')])
        p = g.prepare_evidence(record, LABELS)['packet']; c = p['candidates'][0]
        constructors = {f['id'] for f in p['evidence'] if f.get('function_kind') == 'constructor'}
        self.assertFalse(constructors & set(bindings(p, c)['function_scope']))
        ctx = constraints(p, c).get('ordering_context', {})
        self.assertFalse(constructors & {f['function_id'] for f in ctx.get('functions', [])})

    def test_unrelated_and_read_only_neighbors_do_not_join_scope(self):
        p = prepared(); c = p['candidates'][0]; guard = setter_guard(p)
        for f in p['evidence']:
            if f['kind'] == 'state_relation': f['writers'] = []
        self.assertNotIn(guard['id'], bindings(p, c)['protection_scope'])
        self.assertFalse(constraints(p, c).get('ordering_context'))

    def test_other_categories_and_isolated_groups_keep_original_scope(self):
        record, _ = compiled(SOURCE, [('SWC-114', 'msg.sender.transfer(reward)'),
                                     ('SWC-105', 'msg.sender.transfer(reward)')])
        p = g.prepare_evidence(record, LABELS)['packet']
        for c in p['candidates']:
            if c['category'] != 'SWC-105': continue
            self.assertNotIn(setter_guard(p)['id'], bindings(p, c)['protection_scope'])
            self.assertNotIn('ordering_context', constraints(p, c))
            group = select_packet(p, [c['id']])
            self.assertNotIn('ordering_context', json.loads(g.render(group, LABELS, g.instruction(p))[1]['content'])['reasoning_cards'][0]['constraints'])

    def test_selection_keeps_cross_entry_facts_and_partial_context_stays_unknown(self):
        p = prepared(); c = p['candidates'][0]
        checks, _ = g.parse_checks(json.dumps(answer(p)), p, LABELS)
        selected = g.selection_data(p, checks, LABELS)
        self.assertIn(c['id'], selected.get('ordering_context', {}))
        self.assertIn(setter_guard(p)['id'], {f['id'] for f in selected['evidence']})
        partial = copy.deepcopy(p)
        guard = setter_guard(partial)
        partial['candidates'][0]['evidence_ids'].remove(guard['id'])
        partial['candidates'][0]['deferred_evidence_ids'] = [guard['id']]
        context = constraints(partial, partial['candidates'][0]).get('ordering_context', {})
        self.assertFalse(context.get('candidate_context_complete', True))
        self.assertNotIn(guard['id'], references(context))


if __name__ == '__main__': unittest.main()
