"""A protection on the other branch cannot alone justify a local refutation."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record
from tests.evidence.protocol.test_evidence_grounded import answer

ROOT = PROJECT_ROOT
LABELS = ['SWC-101', 'SWC-104', 'SWC-107', 'SWC-112', 'SWC-114', 'no_target']


def compiled(source, category, quote):
    quotes = quote if isinstance(quote, list) else [quote]
    item = record('pragma solidity 0.4.26;' + source, [(category, quotes[0])])
    item['evidence'][0]['quotes'] = quotes
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(item, ROOT / '.local-runtime/solcx', Path(tmp) / 'compile',
                              compiler=ROOT / '.local-runtime/solcx/solc-v0.4.26')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    return prepare_evidence(item, LABELS)['packet']


class OperationProtectionBindingTests(unittest.TestCase):
    def fixture(self, category='SWC-104', renamed=False):
        name, flag = ('destination', 'choose') if renamed else ('a', 'flag')
        operation = {'SWC-104': name + '.call("y")',
                     'SWC-112': name + '.delegatecall("y")',
                     'SWC-101': 'x-1'}[category]
        effect = 'n=' + operation if category == 'SWC-101' else operation
        guard = 'require(x>=1)' if category == 'SWC-101' else 'require(msg.sender==address(1))'
        source = ('contract C{uint n;function f(address ' + name + ',bool ' + flag + ',uint x)public{'
                  'if(' + flag + '){' + guard + ';}else{' + effect + ';}}}')
        packet = compiled(source, category, operation)
        witness = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
        return packet, witness

    def accepted(self, packet, witness, protection, want):
        value = answer(packet, protection=protection,
                       verdict='refuted' if protection == 'blocks' else 'supported')
        review = value['checks'][packet['candidates'][0]['id']]
        review['protection_evidence'] = [witness]
        schema = grounded.response_format(packet, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), want)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        compiler = xgr.GrammarCompiler(xgr.TokenizerInfo([]))
        self.assertEqual(xgr.GrammarMatcher(compiler.compile_grammar(grammar)).accept_string(
            json.dumps(value, separators=(',', ':'))), want)
        if want:
            validate_assessment(packet, packet['candidates'][0], review)
            grounded.parse_checks(json.dumps(value), packet, LABELS)
        else:
            with self.assertRaisesRegex(ValueError, 'grounded_protection_path'):
                validate_assessment(packet, packet['candidates'][0], review)
            with self.assertRaises(ValueError):
                grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_opposite_branch_cannot_block_call_delegatecall_or_arithmetic(self):
        for category in ('SWC-104', 'SWC-112', 'SWC-101'):
            for renamed in (False, True):
                with self.subTest(category=category, renamed=renamed):
                    packet, guard = self.fixture(category, renamed)
                    self.accepted(packet, guard, 'blocks', False)

    def test_incompatible_guard_can_still_explain_why_protection_does_not_block(self):
        packet, guard = self.fixture()
        self.accepted(packet, guard, 'does_not_block', True)

    def test_guard_call_operation_cannot_bypass_the_guard_exclusion(self):
        packet, guard = self.fixture()
        fs = {f['id']: f for f in packet['evidence']}
        alias = next(f['id'] for f in fs.values() if f.get('operation') == 'call'
                     and f['order'] == fs[guard]['order'])
        self.accepted(packet, alias, 'blocks', False)

    def test_actual_same_branch_and_after_call_rollback_guards_remain_admissible(self):
        for body in ('if(flag){bool ok=a.call("y");require(ok);}',
                     'bool ok=a.call("y");require(ok);'):
            packet = compiled('contract C{function f(address a,bool flag)public{' + body + '}}',
                              'SWC-104', 'a.call("y")')
            guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
            self.accepted(packet, guard, 'blocks', True)

    def test_loops_and_incomplete_metadata_do_not_establish_path_exclusions(self):
        packet, _ = self.fixture()
        for missing in ('control_path', 'indexing_mode', 'expression'):
            changed = copy.deepcopy(packet)
            for fact in changed['evidence']:
                if fact.get('kind') == 'operation':
                    fact.pop(missing, None)
            self.assertFalse(bindings(changed, changed['candidates'][0]).get('protection_path_exclusions'))
        loop = compiled('contract C{function f(address a,bool flag)public{for(uint i=0;i<2;i++){'
                        'if(flag){require(msg.sender==address(1));}else{a.call("y");}}}}',
                        'SWC-104', 'a.call("y")')
        self.assertFalse(bindings(loop, loop['candidates'][0]).get('protection_path_exclusions'))

    def test_missing_inventory_or_modifier_metadata_never_grants_exclusion(self):
        for field in ('operation_inventory', 'modifier_count'):
            packet, _ = self.fixture()
            if field == 'operation_inventory':
                packet['candidates'][0].pop(field)
            else:
                for fact in packet['evidence']:
                    if fact['kind'] == 'function':
                        fact.pop(field, None)
            self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])

    def test_identical_condition_at_another_if_is_not_the_same_branch_identity(self):
        packet = compiled('contract C{function f(address a,bool flag)public{'
                          'if(flag){require(msg.sender==address(1));}if(flag){a.call("y");}}}',
                          'SWC-104', 'a.call("y")')
        self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])

    def test_applied_modifier_and_bound_helper_protection_remain_admissible(self):
        for source in (
            'contract C{modifier gate(){require(msg.sender==address(1));_;}'
            'function f(address a)public gate{a.delegatecall("y");}}',
            'contract C{function gate()internal{require(msg.sender==address(1));}'
            'function f(address a)public{gate();a.delegatecall("y");}}'):
            packet = compiled(source, 'SWC-112', 'a.delegatecall("y")')
            guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
            self.accepted(packet, guard, 'blocks', True)

    def test_multi_operation_report_preserves_each_relation_without_globalizing_it(self):
        packet = compiled('contract C{function f(address a,bool flag)public{'
                          'if(flag){require(a.call("x"));}else{a.call("y");}}}',
                          'SWC-104', ['a.call("x")', 'a.call("y")'])
        relation = bindings(packet, packet['candidates'][0])
        self.assertEqual(len(relation['reported_operations']), 2)
        guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
        self.assertIn(guard, relation['blocking_protection_scope'])
        self.assertEqual(sum(guard in row['evidence_ids'] for row in relation['protection_path_exclusions']), 1)

    def test_other_invocation_guards_may_maintain_state_invariants_or_block_callbacks(self):
        cases = [
            ('SWC-101', 'uint x=1;uint n;',
             'if(set){require(a>0);x=a;}else{n=x-1;}', 'x-1', 'uint a'),
            ('SWC-112', 'address target=address(1);',
             'if(set){require(a==address(1));target=a;}else{target.delegatecall("y");}',
             'target.delegatecall("y")', 'address a'),
            ('SWC-114', 'uint price;',
             'if(set){require(a==price);price=a;}else{msg.sender.transfer(price);}',
             'msg.sender.transfer(price)', 'uint a'),
            ('SWC-107', 'bool paid;bool locked;',
             'if(set){require(!locked);paid=false;}else{require(!paid);paid=true;locked=true;'
             'msg.sender.call.value(1)("");locked=false;}', 'msg.sender.call.value(1)("")', 'uint a')]
        for category, state, body, quote, argument in cases:
            with self.subTest(category=category):
                packet = compiled('contract C{' + state + 'function f(bool set,' + argument +
                                  ')public{' + body + '}}', category, quote)
                guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
                self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])
                self.accepted(packet, guard, 'blocks', True)

    def test_aliases_external_balances_and_opaque_helpers_retain_uncertainty(self):
        for setup, operand, helper in (
            ('uint y=x;', 'y', ''),
            ('', 'a.balance', ''),
            ('uint y=read();', 'y', 'function read()internal returns(uint){return stored;}')):
            packet = compiled('contract C{uint stored;uint n;' + helper +
                              'function f(address a,bool flag,uint x)public{' + setup +
                              'if(flag){require(x>=1);}else{n=' + operand + '-1;}}}',
                              'SWC-101', operand + '-1')
            self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])

    def test_binding_and_render_retain_exact_operation_and_branch_identity(self):
        packet, guard = self.fixture()
        before = copy.deepcopy(packet)
        result = bindings(packet, packet['candidates'][0])
        relation = result['protection_path_exclusions'][0]
        self.assertEqual(relation['operation_id'], result['reported_operations'][0])
        self.assertIn(guard, relation['evidence_ids'])
        self.assertEqual(relation['reason'], 'opposite_if_branch_in_same_entry')
        rendered = json.loads(grounded.render(packet, LABELS, grounded.instruction(packet))[1]['content'])
        self.assertEqual(rendered['reasoning_cards'][0]['operation_bindings']['protection_path_exclusions'],
                         result['protection_path_exclusions'])
        self.assertEqual(packet, before)
