"""Pre-entry predicates cannot refute an already-executed native failure."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.verification.core.evidence_grounding import bindings
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record
from tests.support.smartbugs_fixtures import frozen_verifier_input

ROOT = PROJECT_ROOT
LABELS = ['SWC-104', 'no_target']


def compiled(source, quotes=('a.call("target")',)):
    source = 'pragma solidity 0.4.26;' + source
    item = record(source, [('SWC-104', q) for q in quotes])
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(item, ROOT / '.local-runtime/solcx', Path(tmp) / 'compile',
                              compiler=ROOT / '.local-runtime/solcx/solc-v0.4.26')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    prepared = prepare_evidence(item, LABELS)
    packet = prepared['packet']
    reports = {v: k for k, v in prepared['audit']['id_maps']['R'].items()}
    report = reports['PRIVATE_REPORT_CANARY_0']
    candidate = next(c for c in packet['candidates'] if report in c['evidence_ids'])
    validate_packet(packet)
    return packet, candidate


class FailureEntryScopeTests(unittest.TestCase):
    def scope(self, packet, candidate):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.verification.execution.evidence_failure_scope'),
                             'The call-executed protection scope is not implemented')
        from contract_evidence.verification.execution.evidence_failure_scope import failure_scope
        before = copy.deepcopy((packet, candidate))
        result = failure_scope(packet, candidate, bindings(packet, candidate))
        self.assertEqual((packet, candidate), before)
        return result

    def excluded(self, packet, candidate):
        return {row['operation_id']: set(row['evidence_ids'])
                for row in self.scope(packet, candidate)['operation_exclusions']}

    def test_owner_require_and_failed_call_are_not_rollback_witnesses(self):
        p, c = compiled('contract C{address owner;function f(address a)public{'
                        'require(msg.sender==owner);a.call("target");}}')
        self.assertEqual(self.excluded(p, c), {'O2': {'G1', 'O1', 'O2'}})

    def test_later_require_remains_a_possible_rollback_witness(self):
        p, c = compiled('contract C{address owner;function f(address a)public{'
                        'a.call("target");require(msg.sender==owner);}}')
        self.assertEqual(self.excluded(p, c), {'O1': {'O1'}})

    def test_direct_result_wrapper_is_not_a_precondition(self):
        p, c = compiled('contract C{function f(address a)public{require(a.call("target"));}}')
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_modifier_gate_and_empty_suffix_application_are_preconditions(self):
        p, c = compiled('contract C{address owner;modifier gate(){if(msg.sender==owner)_;}'
                        'function f(address a)public gate{a.call("target");}}')
        self.assertEqual(self.excluded(p, c), {'O1': {'G1', 'G2', 'O1'}})

    def test_modifier_suffix_and_whole_application_remain_available(self):
        p, c = compiled('contract C{address owner;modifier gate(){require(msg.sender==owner);_;require(false);}'
                        'function f(address a)public gate{a.call("target");}}')
        self.assertEqual(self.excluded(p, c), {'O3': {'G1', 'O1', 'O3'}})

    def test_repeated_placeholder_retains_prefix_guard(self):
        p, c = compiled('contract C{address owner;modifier twice(){_;_;}'
                        'function f(address a)public twice{require(msg.sender==owner);a.call("target");}}')
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_guard_in_loop_can_run_after_an_earlier_failed_iteration(self):
        p, c = compiled('contract C{address owner;function f(address a,uint n)public{'
                        'for(uint i=0;i<n;i++){require(msg.sender==owner);a.call("target");}}}')
        operation = next(f['id'] for f in p['evidence'] if f.get('operation') == 'external_call')
        self.assertEqual(self.excluded(p, c), {operation: {operation}})

    def test_repeated_public_helper_invocations_retain_shared_entry_predicate(self):
        p, c = compiled('contract C{address owner;function f(address a)public{'
                        'require(msg.sender==owner);a.call("target");}'
                        'function g(address a)public{f(a);f(a);}}')
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_escaping_function_pointer_can_revisit_the_entry_check(self):
        p, c = compiled('contract C{bool failed;function f(address a)public{'
                        'require(!failed);failed=!a.call("target");}'
                        'function g(address a)public{function(address) internal fn=f;fn(a);fn(a);}}')
        self.assertEqual(self.excluded(p, c), {'O3': {'O3'}})

    def test_external_self_calls_can_revisit_the_entry_check(self):
        p, c = compiled('contract C{bool failed;function f(address a)public{'
                        'require(!failed);failed=!a.call("target");}'
                        'function g(address a)public{this.f(a);this.f(a);}}')
        self.assertEqual(self.excluded(p, c), {'O3': {'O3'}})

    def test_missing_complete_source_reference_certificate_retains_prior_guard(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        for fact in p['evidence']:
            if fact['kind'] == 'function':
                fact.pop('entry_reference_scope', None)
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_internal_helper_keeps_caller_result_check(self):
        p, c = compiled('contract C{function h(address a)internal returns(bool){return a.call("target");}'
                        'function f(address a)public{require(h(a));}}')
        self.assertEqual(self.excluded(p, c), {'O1': {'O1'}})

    def test_modifier_report_keeps_entry_continuation(self):
        p, c = compiled('contract C{modifier gate(address a){a.call("target");_;}'
                        'function f(address a)public gate(a){require(false);}}')
        self.assertEqual(self.excluded(p, c), {'O1': {'O1'}})

    def test_missing_inventory_retains_precondition_as_unresolved(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        c.pop('operation_inventory')
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_unknown_control_flow_retains_prior_guard(self):
        p, c = compiled('contract C{function f(address a)public{'
                        'require(true);assembly{let x := 1}a.call("target");}}')
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_deferred_context_retains_prefix_checks_as_unresolved(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        c['deferred_evidence_ids'] = ['G999']
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_unknown_source_order_retains_prior_guard(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        next(f for f in p['evidence'] if f.get('guard_kind') == 'require')['operation_relations'] = []
        self.assertEqual(self.excluded(p, c), {'O2': {'O2'}})

    def test_unverified_native_boundary_creates_no_exclusions(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        next(f for f in p['evidence'] if f.get('kind') == 'call_relation')['binding_basis'] = 'unknown'
        self.assertEqual(self.excluded(p, c), {})

    def test_ambiguous_report_not_exactly_bound_creates_no_exclusions(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        next(f for f in p['evidence'] if f.get('kind') == 'report')['direct_operation_ids'] = []
        self.assertEqual(self.excluded(p, c), {})

    def test_non_failure_category_creates_no_exclusions(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        c['category'] = 'SWC-107'
        self.assertEqual(self.excluded(p, c), {})

    def test_existing_native_failure_proof_carrier_remains_available(self):
        p, c = compiled('contract C{function f(address a)public{require(a.call("target"));}}')
        next(f for f in p['evidence'] if f.get('operation') == 'external_call')['failure_check'] = dict(
            backend='slither', version=[0, 11, 5], scope='local_failure_continuation',
            status='all_failure_paths_revert')
        self.assertEqual(self.excluded(p, c), {})

    def test_multiple_native_dispatches_keep_potential_repeated_guard(self):
        p, c = compiled('contract C{function f(address a,address b)public{'
                        'a.call("target");require(true);b.call("other");}}',
                        ('a.call("target")', 'b.call("other")'))
        reports = [f for f in p['evidence'] if f['kind'] == 'report']
        c['evidence_ids'] = sorted(set(c['evidence_ids']) | {f['id'] for f in p['evidence']})
        self.assertEqual(len(reports), 2)
        self.assertEqual(self.excluded(p, c), {'O1': {'O1'}, 'O3': {'O3'}})

    def test_repeated_argument_expression_keeps_its_ambiguous_operation_sites(self):
        p, c = compiled('contract C{function f(address a)public{'
                        'a.call(bytes4(keccak256("target")));bytes4(keccak256("target"));}}',
                        ('a.call(bytes4(keccak256("target")))',))
        self.assertEqual(self.excluded(p, c), {'O1': {'O1'}})

    def test_looping_modifier_placeholder_retains_its_guards(self):
        p, c = compiled('contract C{modifier twice(){for(uint i=0;i<2;i++)_;}'
                        'function f(address a)public twice{require(true);a.call("target");}}')
        operation = next(f['id'] for f in p['evidence'] if f.get('operation') == 'external_call')
        self.assertEqual(self.excluded(p, c), {operation: {operation}})

    def test_modifier_suffix_return_remains_part_of_application(self):
        p, c = compiled('contract C{modifier gate(){require(true);_;return;}'
                        'function f(address a)public gate{a.call("target");}}')
        self.assertEqual(self.excluded(p, c), {'O2': {'G1', 'O1', 'O2'}})

    def test_lexical_operation_does_not_enable_native_failure_scope(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call("target");}}')
        next(f for f in p['evidence'] if f.get('operation') == 'external_call')['indexing_mode'] = 'lexical'
        self.assertEqual(self.excluded(p, c), {})

    def test_configured_call_value_is_not_an_executed_native_call(self):
        p, c = compiled('contract C{function f(address a)public{require(true);a.call.value(1)("target");}}',
                        ('a.call.value(1)("target")',))
        operation = next(f for f in p['evidence'] if f.get('operation') == 'external_call')
        operation['expression'] = operation['expression']['callee']
        self.assertEqual(self.excluded(p, c), {})

    def test_historical_packets_without_reference_certificate_retain_preconditions(self):
        expected = {('c027', 'C6'): {'O7': {'O7'}},
                    ('c027', 'C9'): {'O7': {'O7'}},
                    ('c022', 'C9'): {'O2': {'O2'}}}
        for (sample, cid), want in expected.items():
            with self.subTest(sample=sample, candidate=cid):
                packet = json.loads((ROOT / 'work/error95-evidence-20261114/final-v3-audit/packets'
                                     / (sample + '.json')).read_text())['retained_context']
                candidate = next(c for c in packet['candidates'] if c['id'] == cid)
                self.assertEqual(self.excluded(packet, candidate), want)


class ClosedEntryCertificateTests(unittest.TestCase):
    def analyze(self, index):
        from contract_evidence.compiler import compiler_failure_paths as producer
        self.assertTrue(hasattr(producer, 'analyze_closed_entries'),
                        'The complete-source entry-reference producer is absent')
        before = copy.deepcopy(index)
        result = producer.analyze_closed_entries(index['source'], index)
        self.assertEqual(index, before)
        from contract_evidence.source.source_index import _ast_walk, _attrs
        names = {node['id']: _attrs(node).get('name')
                 for node, _ in _ast_walk(index['compiler_ast']['ast'])}
        return [names[key] for key in result]

    def test_complete_named_entry_with_no_local_references_is_certified(self):
        from tests.compiler.test_compiler_failure_paths import indexed
        index = indexed('pragma solidity 0.4.26;contract C{'
                        'function f(address a,bytes data)public{require(true);a.call(data);}}')
        self.assertEqual(self.analyze(index), ['f'])

    def test_pointer_direct_and_member_references_are_not_closed(self):
        from tests.compiler.test_compiler_failure_paths import indexed
        for invocation in ('f(a);f(a);', 'this.f(a);this.f(a);',
                           'function(address) internal fn=f;fn(a);fn(a);'):
            with self.subTest(invocation=invocation):
                index = indexed('pragma solidity 0.4.26;contract C{'
                                'function f(address a)public{a.call("");}'
                                'function g(address a)public{' + invocation + '}}')
                # f has direct/member/escaped references; g also lacks closure
                # because f contains an opaque dynamic call outside g.
                self.assertEqual(self.analyze(index), [])

    def test_omitted_body_reference_does_not_become_no_reference(self):
        from tests.compiler.test_compiler_failure_paths import indexed, raw_nodes
        from contract_evidence.source.source_index import _attrs, _node_kind
        index = indexed('pragma solidity 0.4.26;contract C{function f()public{}'
                        'function g()public{f();}}')
        caller = next(n for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition'
                      and _attrs(n).get('name') == 'g')
        body = caller.get('body') or next(n for n in caller['children'] if _node_kind(n) == 'Block')
        body['statements' if 'nodeType' in body else 'children'] = []
        self.assertEqual(self.analyze(index), ['g'])

    def test_partial_source_unit_and_missing_provenance_certify_nothing(self):
        from tests.compiler.test_compiler_failure_paths import indexed, raw_nodes
        from contract_evidence.source.source_index import _node_kind
        original = indexed('pragma solidity 0.4.26;contract C{function f()public{}function g()public{f();}}')
        for mode in ('missing_member', 'no_provenance'):
            with self.subTest(mode=mode):
                index = copy.deepcopy(original)
                if mode == 'no_provenance':
                    index['compiler_ast'].pop('provenance')
                else:
                    contract = next(n for n in raw_nodes(index) if _node_kind(n) == 'ContractDefinition')
                    contract.get('nodes', contract.get('children')).pop()
                self.assertEqual(self.analyze(index), [])

    def test_frozen_c027_command_is_closed_but_c022_inheritance_is_unresolved(self):
        from contract_evidence.collection.candidates import align_candidates
        for sample, want in (('c027', True), ('c022', False)):
            with self.subTest(sample=sample):
                item = frozen_verifier_input(sample)
                index = next(iter(align_candidates(item)['files'].values()))['index']
                names = self.analyze(index)
                self.assertEqual('Command' in names if sample == 'c027' else bool(names), want)


if __name__ == '__main__':
    unittest.main()
