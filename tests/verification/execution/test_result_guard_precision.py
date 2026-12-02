"""Exact false-result substitution never promotes lexical scope to dominance."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence
from tests.evidence.model.test_evidence_packet import LABELS, record

ROOT = PROJECT_ROOT


def analyze(packet, candidate=None):
    from contract_evidence.verification.execution.evidence_result_guards import result_guard_constraints
    return result_guard_constraints(packet, candidate or packet['candidates'][0])


def packet(body, compile_source=False, helpers=""):
    source = ('pragma solidity 0.4.26;contract C {uint paid;'
              'function f(address a,bool ready,bool enforce) public {' + body + '}' + helpers + '}')
    item = record(source, [('SWC-104', 'a.call("")')])
    if compile_source:
        from scripts.analysis.prepare_compiler_ast import prepare_record
        with tempfile.TemporaryDirectory() as tmp:
            item = prepare_record(item, ROOT / '.local-runtime/solcx', Path(tmp) / 'ast')
        if item['compiler_ast']['status'] != 'ok':
            raise AssertionError(item['compiler_ast'])
    return prepare_evidence(item, LABELS)['packet']


class ResultGuardPrecisionTests(unittest.TestCase):
    # Removing symbol substitution would permit the original require(FALSE) error.
    def test_assigned_false_is_rejected_locally_without_inventing_lexical_dominance(self):
        p = packet('bool success=a.call("");require(success);')
        original = copy.deepcopy(p)
        result = analyze(p)
        self.assertFalse(result['blocking_proofs'])
        self.assertTrue(result['evaluations'])
        self.assertEqual(result['evaluations'][0]['false_condition_value'], False)
        self.assertEqual(result['evaluations'][0]['false_effect'], 'transaction_revert')
        self.assertEqual(result['unresolved_guard_ids'], ['G1'])
        self.assertEqual(result['protection_obligations'][0]['evidence'], ['O2', 'G1'])
        self.assertEqual(p, original)

    # Substituting a different flag would create a false protection certificate.
    def test_wrong_flag_is_not_treated_as_the_call_result(self):
        p = packet('bool success=a.call("");require(ready);')
        result = analyze(p)
        self.assertFalse(result['blocking_proofs'])
        self.assertFalse(result['evaluations'])
        self.assertFalse(result['unresolved_guard_ids'])

    # Ignoring writes or optional branch applicability would refute unsafe callers.
    def test_overwritten_and_optional_guards_do_not_force_blocking_or_abstention(self):
        for body in ['bool success=a.call("");success=true;require(success);',
                     'bool success=a.call("");if(enforce)require(success);']:
            with self.subTest(body=body):
                result = analyze(packet(body))
                self.assertFalse(result['blocking_proofs'])
                self.assertFalse(result['unresolved_guard_ids'])
                self.assertTrue(result['protection_obligations'])
                self.assertIn(result['evaluations'][0]['global_protection'], ['optional', 'not_proven'])

    # Reversing the Boolean polarity must not reject a passing false result.
    def test_negated_false_guard_passes_instead_of_aborting(self):
        result = analyze(packet('bool success=a.call("");require(!success);'))
        self.assertTrue(result['evaluations'])
        self.assertEqual(result['evaluations'][0]['false_condition_value'], True)
        self.assertEqual(result['evaluations'][0]['false_effect'], 'passes')
        self.assertFalse(result['unresolved_guard_ids'])
        self.assertFalse(result['blocking_proofs'])

    # Dropping complete-entry validation would hide unguarded continuation effects.
    def test_direct_if_only_certifies_success_effects_when_complete(self):
        safe = analyze(packet('if(a.call("")){paid+=1;}', True))
        self.assertTrue(safe['blocking_proofs'])
        self.assertEqual(safe['blocking_proofs'][0]['rule'], 'reported_failure_skips_effects')
        self.assertEqual(safe['evaluations'][0]['false_effect'], 'false_branch')
        for body in ['if(a.call("")){paid+=1;}paid+=1;',
                     'if(a.call("")){paid+=1;}else{paid+=2;}',
                     'paid+=1;if(a.call("")){paid+=1;}']:
            with self.subTest(body=body):
                unsafe = analyze(packet(body, True))
                self.assertFalse(unsafe['blocking_proofs'])
                self.assertFalse(unsafe['unresolved_guard_ids'])
                self.assertEqual(unsafe['evaluations'][0]['global_protection'], 'not_proven')

    # An exact if result is checked, but lexical scope cannot certify success-only effects.
    def test_lexical_unsafe_false_continuation_is_not_forced_to_abstain(self):
        result = analyze(packet('if(a.call("")){paid+=1;}paid+=1;'))
        self.assertFalse(result['blocking_proofs'])
        self.assertFalse(result['unresolved_guard_ids'])
        self.assertTrue(result['protection_obligations'])
        self.assertEqual(result['evaluations'][0]['false_effect'], 'false_branch')

    # Compiler-backed complete assignment/require paths can prove rollback.
    def test_complete_ast_assigned_result_aborts_but_optional_guard_does_not(self):
        safe = analyze(packet('ready=a.call("");require(ready);', True))
        self.assertTrue(safe['blocking_proofs'])
        self.assertEqual(safe['blocking_proofs'][0]['rule'], 'reported_result_guard_aborts')
        self.assertFalse(safe['unresolved_guard_ids'])
        unsafe = analyze(packet('ready=a.call("");if(enforce)require(ready);', True))
        self.assertFalse(unsafe['blocking_proofs'])
        self.assertFalse(unsafe['unresolved_guard_ids'])

    # A protected first call cannot refute a report also containing an unchecked call.
    def test_mixed_call_report_never_receives_a_partial_safe_proof(self):
        p = packet('ready=a.call("");require(ready);a.call("");', True)
        self.assertFalse(analyze(p)['unresolved_guard_ids'])
        # The repeated generic quote above is ambiguous. This hand-checked typed
        # aggregate explicitly identifies both source call sites for the test.
        for report in p['evidence']:
            if report['kind'] == 'report':
                report['direct_operation_ids'] = list(report['operation_ids'])
        result = analyze(p)
        self.assertFalse(result['blocking_proofs'])
        self.assertTrue(result['protection_obligations'])
        self.assertEqual(result['unresolved_guard_ids'], ['G1'])

    # A relation's empty write list cannot hide a supplied flag overwrite.
    def test_write_inventory_independently_rejects_a_stale_result_binding(self):
        p = packet('bool success=a.call("");success=true;require(success);')
        guard = next(f for f in p['evidence'] if f['kind'] == 'guard')
        for relation in guard['operation_relations']:
            relation['intervening_write_ids'] = []
        result = analyze(p)
        self.assertFalse(result['blocking_proofs'])
        self.assertFalse(result['unresolved_guard_ids'])
        self.assertEqual(result['evaluations'][0]['intervening_write_ids'], ['O3'])
        self.assertIsNone(result['evaluations'][0]['false_condition_value'])

    # A side effect in the predicate or later require argument invalidates substitution.
    def test_guard_and_extra_arguments_with_writes_never_force_false_substitution(self):
        for body in ['ready=a.call("");require((ready=true) && ready);',
                     'ready=a.call("");require(ready, (ready=true)?"x":"y");']:
            with self.subTest(body=body):
                result = analyze(packet(body, True))
                self.assertFalse(result['blocking_proofs'])
                self.assertFalse(result['unresolved_guard_ids'])
                self.assertTrue(result['evaluations'])
                self.assertIsNone(result['evaluations'][0]['false_condition_value'])
                self.assertEqual(result['evaluations'][0]['false_effect'], 'unknown')

    # A user function named require does not have the compiler builtin's rollback effect.
    def test_shadowed_require_is_not_a_transaction_abort(self):
        result = analyze(packet('ready=a.call("");require(ready);', True,
                                'function require(bool ok) internal {}'))
        self.assertFalse(result['blocking_proofs'])
        self.assertFalse(result['unresolved_guard_ids'])
        self.assertTrue(result['evaluations'])
        self.assertEqual(result['evaluations'][0]['false_effect'], 'unknown')

    # A function-level/fallback report is not exact evidence of the guarded call.
    def test_fallback_report_cannot_force_unknown_for_a_different_call(self):
        source = ('pragma solidity 0.4.24;contract C {function f(address a) public {'
                  'unchecked(a);bool ok=a.call("");require(ok);}'
                  'function unchecked(address a) internal {a.send(1);}}')
        for quote in ['unchecked(a)', 'require(ok)', 'unchecked(a);bool ok=a.call("");require(ok);']:
            with self.subTest(quote=quote):
                value = record(source, [('SWC-104', quote)])
                value['evidence'][0]['detector'] = 'unchecked-lowlevel'
                p = prepare_evidence(value, LABELS)['packet']
                result = analyze(p)
                self.assertFalse(result['blocking_proofs'])
                self.assertFalse(result['unresolved_guard_ids'])

    # Proof citations end with the actual guard, not the parallel builtin operation.
    def test_abort_proof_identifies_the_actual_guard_as_final_witness(self):
        result = analyze(packet('ready=a.call("");require(ready);', True))
        self.assertTrue(result['blocking_proofs'])
        self.assertEqual(result['blocking_proofs'][0]['evidence_ids'][-1], 'G1')

    # Typed scalar declarations are certifiable when complete body metadata is supplied.
    def test_complete_scalar_declaration_path_proves_false_result_rollback(self):
        result = analyze(packet('bool success=a.call("");require(success);', True))
        self.assertTrue(result['blocking_proofs'])
        self.assertEqual(result['blocking_proofs'][0]['rule'], 'reported_result_guard_aborts')

    # Frozen failures have no compiler completeness; the evaluated guard still exists.
    def test_real_tuple_return_guards_cannot_be_reported_as_ignored(self):
        from contract_evidence.collection.candidate_discovery import discover_candidates
        from contract_evidence.common.taxonomy import expand_native_labels
        base = ROOT / 'experiment_results/ours-current143-temp1-20261106-v2'
        records = {r['id']: r for r in json.loads((base / 'inputs/SmartBugs-curated/records.json').read_text())}
        labels = expand_native_labels(json.loads((base / 'inputs/SmartBugs-curated/labels.json').read_text()),
                                      family_policy='smartbugs-elsa-legacy-union-v1')
        examples = json.loads((ROOT / 'work/precision-diagnostic-20261106/examples.json').read_text())
        for name, cid, oid, gid in [('c122', 'C5', 'O4', 'G1'), ('c123', 'C6', 'O7', 'G2')]:
            with self.subTest(name=name):
                discovered, _ = discover_candidates(records[name], labels)
                p = prepare_evidence(discovered, labels)['packet']
                candidate = next(c for c in p['candidates'] if c['id'] == cid)
                result = analyze(p, candidate)
                self.assertFalse(result['blocking_proofs'])
                self.assertEqual(result['unresolved_guard_ids'], [gid])
                self.assertTrue(result['evaluations'])
                self.assertEqual(result['evaluations'][0]['false_condition_value'], False)
                self.assertEqual(result['evaluations'][0]['false_effect'], 'transaction_revert')
                self.assertEqual(result['protection_obligations'][0]['evidence'], [oid, gid])
                # An old packet without exact-report metadata remains a conditional
                # local evaluation; aligned alone cannot distinguish fallback reports.
                stale = examples[name]['packet']
                stale_candidate = next(c for c in stale['candidates'] if c['id'] == cid)
                stale_result = analyze(stale, stale_candidate)
                self.assertFalse(stale_result['unresolved_guard_ids'])
                self.assertEqual(stale_result['evaluations'][0]['false_effect'], 'transaction_revert')

    # An unused result retains a representable unchecked failure continuation.
    def test_real_unused_result_keeps_the_unsafe_case_representable(self):
        examples = json.loads((ROOT / 'work/precision-diagnostic-20261106/examples.json').read_text())
        p = examples['c131']['packet']
        candidates = [c for c in p['candidates'] if c['category'] == 'SWC-104']
        self.assertTrue(candidates)
        for candidate in candidates:
            result = analyze(p, candidate)
            self.assertFalse(result['blocking_proofs'])
            self.assertFalse(result['unresolved_guard_ids'])
            self.assertFalse(result['evaluations'])


if __name__ == '__main__':
    unittest.main()
