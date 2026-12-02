"""One fully inventoried current-call payout cannot consume an earlier balance."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

from contract_evidence.compiler.compiler_ast import seal
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.common.schema import digest
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record


ROOT = PROJECT_ROOT
LABELS = {'SWC-105': 'Unauthorized withdrawal', 'no_target': 'No retained target'}
CALL = 'to.call{value: msg.value}("")'
# The unchanged historical checked_negative source, with a SWC-105 hypothesis
# over its payout solely to test the local funding counterevidence.
CHECKED_NEGATIVE = '''pragma solidity ^0.8.20;
contract Caller {
    function pay(address payable to) external payable {
        (bool ok,) = to.call{value: msg.value}("");
        require(ok, "call failed");
    }
}
'''


def packet(source=CHECKED_NEGATIVE, quote=CALL, *, compiler=True, mutate_ast=None):
    item = record(source, [('SWC-105', quote)])
    if compiler:
        binary = ROOT / '.local-runtime/solcx/solc-v0.8.33'
        if not binary.is_file():
            raise unittest.SkipTest('Local solc 0.8.33 required')
        with tempfile.TemporaryDirectory() as directory:
            item = prepare_record(item, binary.parent, Path(directory) / 'ast', compiler=binary)
        if item['compiler_ast']['status'] != 'ok':
            raise AssertionError(item['compiler_ast'])
        if mutate_ast:
            entry = next(iter(item['compiler_ast']['files'].values()))
            mutate_ast(entry['ast'])
            entry['ast_sha256'] = digest(entry['ast'])
            item['compiler_ast'] = seal(item['compiler_ast'])
    return prepare_evidence(item, LABELS)['packet']


class CurrentCallValueProofTests(unittest.TestCase):
    def prove(self, value):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.verification.effects.evidence_value_flow'),
                             'Current-call value proof is not implemented')
        from contract_evidence.verification.effects.evidence_value_flow import current_call_value_counterevidence
        before = copy.deepcopy(value)
        actual = current_call_value_counterevidence(value, value['candidates'][0])
        self.assertEqual(value, before)
        return actual

    def test_callee_parameter_current_funds_has_narrow_counterevidence(self):
        # Requiring msg.sender as recipient would discard the actual control;
        # accepting arbitrary payout amounts would invalidate its funding claim.
        self.assertEqual(self.prove(packet()), ['O2'])

    def test_missing_compiler_ast_cannot_establish_contract_completeness(self):
        self.assertEqual(self.prove(packet(compiler=False)), [])

    def test_partial_sourceunit_or_missing_ast_effect_cannot_certify_source(self):
        # Re-sealing simulates a partial upstream export with valid snapshot
        # metadata: the certificate must independently check source coverage.
        source = CHECKED_NEGATIVE.replace('contract Caller {',
            'contract Caller { function drain() external {}')
        self.assertEqual(self.prove(packet(source, mutate_ast=lambda root:
            root['nodes'][-1]['nodes'].pop(0))), [])
        source = CHECKED_NEGATIVE.replace('require(ok, "call failed");',
            'require(ok, "call failed"); to.transfer(msg.value);')
        self.assertEqual(self.prove(packet(source, mutate_ast=lambda root:
            root['nodes'][-1]['nodes'][0]['body']['statements'].pop())), [])
        self.assertEqual(self.prove(packet(mutate_ast=lambda root:
            root.update(src='0:1:0'))), [])

    def test_fake_method_and_malformed_options_never_gain_native_certificate(self):
        source = ('pragma solidity ^0.8.20; interface Fake { function call(bytes calldata) '
                  'external payable returns(bool); } contract Caller { '
                  'function pay(Fake to) external payable { bool ok = ' + CALL + '; require(ok); }}')
        with self.subTest(case='fake_method'):
            self.assertEqual(self.prove(packet(source)), [])
        with self.subTest(case='malformed_options'):
            self.assertEqual(self.prove(packet(mutate_ast=lambda root:
                root['nodes'][-1]['nodes'][0]['body']['statements'][0]['initialValue']
                    ['expression'].update(names=[['value']]))), [])

    def test_missing_function_body_cannot_crash_or_certify_partial_ast(self):
        self.assertEqual(self.prove(packet(mutate_ast=lambda root:
            root['nodes'][-1]['nodes'][0].update(body=None))), [])

    def test_certificate_has_fixed_value_and_function_scope(self):
        for mode in ('absent', 'wrong_value', 'wrong_fact_kind'):
            with self.subTest(mode=mode):
                value = packet()
                entry = next(f for f in value['evidence'] if f['kind'] == 'function')
                self.assertEqual(entry.get('current_call_value_shape'), 'single_entry_exact_forward')
                if mode == 'absent':
                    entry.pop('current_call_value_shape')
                    self.assertEqual(self.prove(value), [])
                elif mode == 'wrong_value':
                    entry['current_call_value_shape'] = 'unknown'
                    with self.assertRaises(ValueError):
                        validate_packet(value)
                else:
                    next(f for f in value['evidence'] if f['kind'] == 'operation')\
                        ['current_call_value_shape'] = entry['current_call_value_shape']
                    with self.assertRaises(ValueError):
                        validate_packet(value)

    def test_other_amount_balance_extra_exit_storage_and_alias_remain_unproven(self):
        # Every case can depend on earlier funds, unmodeled execution, or a
        # stored entitlement; no refund flag or missing lock proves it safe.
        variants = {
            'parameter_amount': CHECKED_NEGATIVE.replace('pay(address payable to)',
                'pay(address payable to, uint amount)').replace('value: msg.value', 'value: amount'),
            'contract_balance': CHECKED_NEGATIVE.replace('value: msg.value', 'value: address(this).balance'),
            'excess_current_value': CHECKED_NEGATIVE.replace('value: msg.value', 'value: msg.value + 1'),
            'second_payout': CHECKED_NEGATIVE.replace('require(ok, "call failed");',
                'require(ok, "call failed"); to.transfer(msg.value);'),
            'credit_mutation': CHECKED_NEGATIVE.replace('contract Caller {',
                'contract Caller { mapping(address => uint) credit;').replace('(bool ok,)',
                'credit[msg.sender] += msg.value; (bool ok,)'),
            'other_callback_entry': CHECKED_NEGATIVE.replace('contract Caller {',
                'contract Caller { function drain(address payable recipient) external '
                '{ recipient.transfer(address(this).balance); }'),
            'local_alias': CHECKED_NEGATIVE.replace('(bool ok,)', 'uint amount = msg.value; (bool ok,)')
                .replace('value: msg.value', 'value: amount'),
            'internal_call': CHECKED_NEGATIVE.replace('contract Caller {',
                'contract Caller { function helper() internal {}').replace('(bool ok,)',
                'helper(); (bool ok,)'),
            'effectful_gas_option': CHECKED_NEGATIVE.replace('contract Caller {',
                'contract Caller { uint credit; function budget() internal returns(uint) '
                '{ credit++; return 50000; }').replace('value: msg.value', 'value: msg.value, gas: budget()'),
            'loop': CHECKED_NEGATIVE.replace('(bool ok,)',
                'for(uint i=0;i<2;i++){ (bool ok,)').replace('require(ok, "call failed");',
                'require(ok, "call failed"); }'),
        }
        for name, source in variants.items():
            with self.subTest(case=name):
                start = source.index('to.call')
                quote = source[start:source.index(';', start)]
                self.assertEqual(self.prove(packet(source, quote)), [])

    def test_every_reported_operation_must_be_present_and_the_same_exit(self):
        # bindings() normally filters inaccessible IDs; a safety consumer must
        # instead reject a partially visible or mixed report in its entirety.
        for mode in ('extra_operation', 'missing_operation', 'empty_report', 'deferred'):
            with self.subTest(mode=mode):
                value = packet()
                candidate = value['candidates'][0]
                report = next(f for f in value['evidence'] if f['kind'] == 'report')
                if mode == 'extra_operation':
                    report['operation_ids'].append('O3')
                elif mode == 'missing_operation':
                    report['operation_ids'].append('O999')
                elif mode == 'empty_report':
                    report['operation_ids'] = []
                else:
                    candidate['evidence_ids'].remove('O1')
                    candidate.setdefault('deferred_evidence_ids', []).append('O1')
                self.assertEqual(self.prove(value), [])

    def test_incomplete_operations_or_native_call_binding_fail_closed(self):
        # A genuine compiled packet is the starting point, then the exact
        # evidence that would be missing or conflicting at a consumer is lost.
        for mode in ('no_inventory', 'wrong_count', 'omitted_context', 'no_relation',
                     'dynamic_relation', 'foreign_relation', 'wrong_category', 'lexical_operation'):
            with self.subTest(mode=mode):
                value = packet()
                candidate = value['candidates'][0]
                relation = next(f for f in value['evidence'] if f['kind'] == 'call_relation')
                if mode == 'no_inventory':
                    candidate.pop('operation_inventory')
                elif mode == 'wrong_count':
                    candidate['operation_inventory'][0]['indexed_operation_count'] += 1
                elif mode == 'omitted_context':
                    value['coverage']['omitted_context_function_count'] = 1
                elif mode == 'no_relation':
                    candidate['evidence_ids'].remove(relation['id'])
                elif mode == 'dynamic_relation':
                    relation['resolution'] = 'dynamic'
                elif mode == 'foreign_relation':
                    relation['order'] += 1
                elif mode == 'wrong_category':
                    candidate['category'] = 'SWC-107'
                else:
                    next(f for f in value['evidence'] if f['id'] == 'O2')['indexing_mode'] = 'lexical_fallback'
                self.assertEqual(self.prove(value), [])


if __name__ == '__main__':
    unittest.main()
