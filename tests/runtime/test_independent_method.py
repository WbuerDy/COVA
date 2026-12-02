import copy
import hashlib
import importlib.util
import json
import unittest

SOURCE = '''contract Vault {
 uint balance;
 modifier locked() { require(balance > 0); _; }
 function withdraw(address to, address fee) public locked {
  (bool ok,) = to.call("");
  require(ok);
  balance = 0;
  fee.call("");
 }
 function unrelated() public pure returns(uint) { return 17; }
}
'''


def record():
    snapshot = hashlib.sha256(SOURCE.encode()).hexdigest()
    return dict(id='demo', source=SOURCE, snapshot_id=snapshot, evidence=[
        dict(id='R1', source='slither', snapshot_id=snapshot, category='SWC-107',
             function='withdraw', lines=[5], description='Call before balance update'),
        dict(id='R2', source='reviewer', snapshot_id=snapshot, category='SWC-107',
             function='withdraw', description='Possible reentrancy', parents=['R1']),
    ])


class ByteTokenizer:
    """Deterministic test tokenizer, never a production token estimate."""
    name = 'test-byte-chat'

    def count(self, messages):
        return len(json.dumps(messages, ensure_ascii=False).encode()) + 12


class IndependentMethodTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence'),
                             'The independent PPT method must replace the fusion pipeline')
        from contract_evidence.collection.integration import integrate
        from contract_evidence.runtime.budget import prepare
        from contract_evidence.common.schema import DEFAULT_LABELS
        self.integrate, self.prepare, self.labels = integrate, prepare, DEFAULT_LABELS

    def test_callsite_alignment_preserves_ambiguous_function(self):
        result = self.integrate(record())
        first, vague = result['records']
        self.assertEqual(len(first['candidates']), 1)
        self.assertEqual(len(vague['candidates']), 2)
        self.assertIn(first['candidates'][0], vague['candidates'])
        self.assertEqual(vague['location_status'], 'ambiguous')

    def test_bad_snapshot_and_fake_quote_are_quarantined(self):
        for changes in ({'snapshot_id': 'stale'}, {'quotes': ['fake.call()']}, {'lines': [True]}):
            value = record()
            value['evidence'][0].update(changes)
            result = self.integrate(value)
            self.assertEqual(result['records'][0]['location_status'], 'rejected')
            self.assertEqual(result['records'][0]['candidates'], [])

    def test_fact_shared_but_new_facts_independent_sources_and_conflicts_survive(self):
        value = record()
        start = SOURCE.index('to.call("")')
        fact = dict(start=start, end=start + len('to.call("")'), quote='to.call("")')
        value['evidence'][0]['facts'] = [fact]
        second = copy.deepcopy(value['evidence'][0])
        second.update(id='R3', source='independent', parents=[])
        derived = copy.deepcopy(value['evidence'][0])
        derived.update(id='R4', source='review', parents=['R1'], reused_from=['R1'])
        check = SOURCE.index('require(ok)')
        derived['facts'].append(dict(start=check, end=check+11, quote='require(ok)'))
        conflict = copy.deepcopy(second)
        conflict.update(id='R5', polarity='refute', description='Disagree')
        value['evidence'] += [second, derived, conflict]
        result = self.integrate(value)
        shared = next(f for f in result['facts'] if f['quote'] == 'to.call("")')
        self.assertEqual(set(shared['record_ids']), {'R1', 'R3', 'R4', 'R5'})
        self.assertEqual(len(result['facts']), 2)
        self.assertEqual(len(result['records']), 5)
        self.assertEqual(result['records'][-1]['polarity'], 'refute')
        self.assertEqual(len(result['claims']), 4)  # Only the declared exact restatement shares text.

    def test_duplicate_ids_and_cycles_fail_before_loss(self):
        value = record()
        value['evidence'].append(copy.deepcopy(value['evidence'][0]))
        with self.assertRaises(ValueError):
            self.integrate(value)
        value = record()
        value['evidence'][0]['parents'] = ['R2']
        with self.assertRaises(ValueError):
            self.integrate(value)

    def test_no_label_leakage_and_short_source_retained(self):
        value = record()
        value['truth'] = ['SECRET_GROUND_TRUTH']
        result = self.prepare(value, ByteTokenizer(), 30000, self.labels)
        prompt = json.dumps(result['messages'])
        self.assertNotIn('SECRET_GROUND_TRUTH', prompt)
        self.assertEqual(result['coverage']['source_lines'], list(range(1, 12)))
        self.assertLessEqual(result['input_tokens'], 30000)
        self.assertEqual(result['input_tokens'], ByteTokenizer().count(result['messages']))

    def test_budget_never_splits_condition_group(self):
        value = record()
        value['source'] = SOURCE.replace(' function unrelated()', ' function unrelated()') + '\n'.join('// padding '+str(i) for i in range(1000))
        value['snapshot_id'] = hashlib.sha256(value['source'].encode()).hexdigest()
        for e in value['evidence']:
            e['snapshot_id'] = value['snapshot_id']
        complete = self.prepare(value, ByteTokenizer(), 30000, self.labels)
        for budget in (1600, 2300, 3500, 5000):
            try:
                output = self.prepare(value, ByteTokenizer(), budget, self.labels)
            except ValueError:
                continue
            self.assertLessEqual(output['input_tokens'], budget)
            covered = set(output['coverage']['source_lines'])
            for group in output['ledger']['groups']:
                if group['id'] in output['coverage']['selected_groups']:
                    self.assertTrue(set(group['lines']) <= covered)
                    self.assertTrue({3, 5, 6, 7, 8} <= covered)
            payload = json.loads(output['messages'][1]['content'])
            self.assertEqual(len(payload['code']), len({row[0] for row in payload['code']}))
        self.assertTrue(complete['ledger']['groups'])

    def test_all_modes_use_same_material_and_one_message_pair(self):
        for mode in ('full', 'exact', 'no_integration', 'no_conditions', 'complete'):
            result = self.prepare(record(), ByteTokenizer(), 30000, self.labels, mode=mode)
            self.assertEqual(len(result['messages']), 2)
            self.assertEqual(result['material_sha256'], self.prepare(record(), ByteTokenizer(), 30000, self.labels)['material_sha256'])

    def test_prediction_must_use_one_label_and_only_packaged_references(self):
        from contract_evidence.runtime.prediction import parse_prediction
        package = self.prepare(record(), ByteTokenizer(), 30000, self.labels)
        valid = json.dumps(dict(label='SWC-107', evidence=[], location=[]))
        self.assertEqual(parse_prediction(valid, package)['label'], 'SWC-107')
        for output in (dict(label=['SWC-107'], evidence=[], location=[]),
                       dict(label='SAFE', evidence=[], location=[]),
                       dict(label='SWC-107', evidence=['invented'], location=[])):
            with self.assertRaises(ValueError):
                parse_prediction(json.dumps(output), package)

    def test_failures_remain_in_metrics_and_unknown_usage_stays_unknown(self):
        from contract_evidence.evaluations.evaluation import evaluate
        rows = [dict(id='a', truth='SWC-107'), dict(id='b', truth='SWC-107')]
        outputs = [dict(id='a', status='ok', prediction=dict(label='SWC-107'),
                        usage=dict(input_tokens=10, output_tokens=3), calls=1),
                   dict(id='b', status='failed', prediction=None, usage=None, calls=1)]
        result = evaluate(rows, outputs, self.labels)
        self.assertEqual(result['accuracy'], .5)
        self.assertEqual(result['failures'], 1)
        self.assertIsNone(result['cost']['total_tokens'])
        self.assertEqual(result['cost']['known_tokens'], 13)
        self.assertEqual(result['per_class']['SWC-107']['recall'], .5)

    def test_full_reference_keeps_rejected_raw_reports(self):
        value = record()
        value['evidence'][0]['snapshot_id'] = 'old'
        output = self.prepare(value, ByteTokenizer(), 1, self.labels, mode='full')
        payload = json.loads(output['messages'][1]['content'])
        self.assertIn('R1', [c['id'] for c in payload['claims']])
        self.assertEqual(output['coverage']['omitted_groups'], [])

    def test_comparison_rejects_different_input_budgets(self):
        from contract_evidence.evaluations.evaluation import compare
        a = dict(id='a', model='fixed', material_sha256='hash', output_limit=256,
                 input_budget=1000, status='failed', calls=1, usage=None)
        b = dict(a, input_budget=2000)
        with self.assertRaises(ValueError):
            compare([dict(id='a', truth='SWC-107')], {'complete': [a], 'no_conditions': [b]}, self.labels)

    def test_model_failure_retains_actual_usage_and_timeout_is_unknown(self):
        from contract_evidence.runtime.prediction import predict
        package = self.prepare(record(), ByteTokenizer(), 30000, self.labels, model='fixed')
        def invalid(*args):
            return dict(model='fixed', usage=dict(prompt_tokens=100, completion_tokens=10),
                        choices=[dict(finish_reason='stop', message=dict(content='invalid JSON'))])
        failed = predict(package, 'http://unused/v1', transport=invalid)
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(failed['usage']['input_tokens'], 100)
        def timeout(*args):
            raise TimeoutError('timed out')
        failed = predict(package, 'http://unused/v1', transport=timeout)
        self.assertIsNone(failed['usage'])
        self.assertEqual(failed['calls'], 1)

    def test_successful_prediction_and_package_tampering(self):
        from contract_evidence.runtime.prediction import predict
        package = self.prepare(record(), ByteTokenizer(), 30000, self.labels, model='fixed')
        calls = []
        def response(base, request, timeout):
            calls.append(request)
            return dict(model='fixed', usage=dict(prompt_tokens=100, completion_tokens=10),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(
                            dict(label='SWC-107', evidence=package['allowed_evidence'][:1], location=[]))))])
        result = predict(package, 'http://unused/v1', transport=response)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(len(calls), 1)
        package['input_budget'] = 1
        with self.assertRaises(ValueError):
            predict(package, 'http://unused/v1', transport=response)

    def test_no_merge_on_candidate_overlap_or_changed_claim(self):
        value = record()
        first = copy.deepcopy(value['evidence'][0])
        first.update(id='R3', parents=['R1'], description='New condition: protected by a lock')
        value['evidence'].append(first)
        output = self.integrate(value)
        self.assertEqual(len(output['claims']), 3)

    def test_namespaced_function_cannot_pick_other_contract(self):
        value = record()
        value['source'] += '\ncontract Other { function withdraw() public { msg.sender.call(""); } }'
        value['snapshot_id'] = hashlib.sha256(value['source'].encode()).hexdigest()
        for e in value['evidence']:
            e.update(snapshot_id=value['snapshot_id'], function='Vault.withdraw')
        result = self.integrate(value)
        self.assertEqual(len(result['records'][1]['candidates']), 2)

    def test_real_tokenizer_wrapper_counts_input_ids_not_mapping_keys(self):
        from contract_evidence.runtime.budget import LocalTokenizer
        from collections import UserDict
        wrapper = LocalTokenizer.__new__(LocalTokenizer)
        class MappingTokenizer:
            def apply_chat_template(self, *args, **kwargs):
                return UserDict(input_ids=list(range(75)), attention_mask=[1]*75)
        wrapper.tokenizer = MappingTokenizer()
        self.assertEqual(wrapper.count([]), 75)

    def test_inherited_helpers_and_shared_state_are_in_condition_closure(self):
        from contract_evidence.source.conditions import build_groups
        source = '''contract Base {
 uint balance;
 function check() internal { require(balance > 0); }
 function reset() public { balance = 0; }
}
contract Derived is Base {
 function withdraw(address to) public { check(); to.call(""); balance = 1; }
}
'''
        value = dict(id='inheritance', source=source, evidence=[])
        integrated = self.integrate(value)
        _, groups = build_groups(integrated)
        call = next(a['id'] for a in integrated['index']['anchors'] if a['kind'] == 'external_call')
        group = next(g for g in groups if call in g['candidates'])
        self.assertTrue({3, 4, 7} <= set(group['lines']))

    def test_quotes_are_automatically_shared_as_verified_source_facts(self):
        value = record()
        value['evidence'][0]['quotes'] = ['to.call("")']
        value['evidence'][1]['quotes'] = ['to.call("")']
        result = self.integrate(value)
        self.assertEqual(len(result['facts']), 1)
        self.assertEqual(set(result['facts'][0]['record_ids']), {'R1', 'R2'})

    def test_sibling_branch_guard_does_not_locate_opposite_branch_call(self):
        source = '''contract C {
 function run(bool choice, address a, address b) public {
  if (choice) {
   a.call("");
  } else {
   b.call("");
   require(choice);
  }
 }
}'''
        value = dict(source=source, evidence=[dict(id='r', source='tool', category='SWC-107',
                         function='run', lines=[7], snapshot_id=hashlib.sha256(source.encode()).hexdigest())])
        result = self.integrate(value)
        candidates = result['records'][0]['candidates']
        by_id = {a['id']: a for a in result['index']['anchors']}
        self.assertEqual([by_id[c]['lines'] for c in candidates], [[6]])

    def test_internal_risk_keeps_caller_and_its_modifier(self):
        from contract_evidence.source.conditions import build_groups
        source = '''contract C {
 address owner;
 modifier onlyOwner() { require(msg.sender == owner); _; }
 function withdraw(address to) public onlyOwner { _pay(to); }
 function _pay(address to) internal { to.call(""); }
}'''
        result = self.integrate(dict(source=source, evidence=[]))
        _, groups = build_groups(result)
        call = next(a['id'] for a in result['index']['anchors'] if a['kind'] == 'external_call')
        group = next(g for g in groups if call in g['candidates'])
        self.assertTrue({3, 4, 5} <= set(group['lines']))

    def test_missing_result_has_unknown_cost_not_zero(self):
        from contract_evidence.evaluations.evaluation import evaluate
        result = evaluate([dict(id='a', truth='SWC-107')], [], self.labels)
        self.assertIsNone(result['cost']['total_tokens'])
        self.assertIsNone(result['cost']['calls'])
        self.assertEqual(result['failures'], 1)

    def test_compare_rejects_mislabeled_modes_and_tokenizers(self):
        from contract_evidence.evaluations.evaluation import compare
        from contract_evidence.common.schema import digest
        a = dict(id='a', model='fixed', mode='complete', material_sha256='hash', output_limit=256,
                 input_budget=1000, status='failed', calls=1, usage=None,
                 labels_sha256=digest(self.labels), tokenizer_sha256='one')
        for b in (dict(a), dict(a, mode='no_conditions', tokenizer_sha256='two')):
            with self.assertRaises(ValueError):
                compare([dict(id='a', truth='SWC-107')], {'complete': [a], 'no_conditions': [b]}, self.labels)

    def test_quote_facts_remain_inside_declared_function(self):
        value = record()
        value['source'] += '\ncontract Other { function withdraw(address to) public { to.call(""); } }'
        snapshot = hashlib.sha256(value['source'].encode()).hexdigest()
        value['snapshot_id'] = snapshot
        value['evidence'] = [dict(id='r', source='tool', snapshot_id=snapshot,
                                  function='Vault.withdraw', category='SWC-107', quotes=['to.call("")'])]
        result = self.integrate(value)
        self.assertEqual(len(result['facts']), 1)
        self.assertEqual(result['facts'][0]['lines'], [5])

    def test_paired_comparison_accepts_same_fixed_configuration(self):
        from contract_evidence.evaluations.evaluation import compare
        from contract_evidence.common.schema import digest
        a = dict(id='a', model='fixed', mode='complete', material_sha256='hash', output_limit=256,
                 input_budget=1000, status='failed', calls=1, usage=None,
                 labels_sha256=digest(self.labels), tokenizer_sha256='one')
        result = compare([dict(id='a', truth='SWC-107')],
                         {'complete': [a], 'no_conditions': [dict(a, mode='no_conditions')]}, self.labels)
        self.assertEqual(result['complete']['failures'], 1)

    def test_final_call_reservation_uses_entire_input_limit(self):
        from contract_evidence.runtime.prediction import reservation
        package = self.prepare(record(), ByteTokenizer(), 30000, self.labels, model='fixed')
        self.assertEqual(reservation(package), 30000 + 256)

    def test_preparation_does_not_mutate_records_and_is_deterministic(self):
        value = record()
        before = copy.deepcopy(value)
        first = self.prepare(value, ByteTokenizer(), 30000, self.labels)
        second = self.prepare(value, ByteTokenizer(), 30000, self.labels)
        self.assertEqual(value, before)
        self.assertEqual(first, second)

    def test_wrong_model_truncation_and_overbudget_are_failures(self):
        from contract_evidence.runtime.prediction import predict
        package = self.prepare(record(), ByteTokenizer(), 30000, self.labels, model='fixed')
        base = dict(model='fixed', usage=dict(prompt_tokens=100, completion_tokens=10),
                    choices=[dict(finish_reason='stop', message=dict(content='{"label":"SWC-107","evidence":[],"location":[]}'))])
        for changes in (dict(model='wrong'), dict(usage=dict(prompt_tokens=30001, completion_tokens=10)),
                        dict(choices=[dict(finish_reason='length', message=dict(content='{}'))])):
            response = dict(base, **changes)
            result = predict(package, 'http://unused', transport=lambda *args: response)
            self.assertEqual(result['status'], 'failed')
            self.assertIsNotNone(result['usage'])

    def test_invalid_json_and_duplicate_keys_do_not_create_predictions(self):
        from contract_evidence.runtime.prediction import parse_prediction
        package = self.prepare(record(), ByteTokenizer(), 30000, self.labels)
        for text in ('{"label":"SWC-107","label":"SWC-104","evidence":[],"location":[]}',
                     '```json\n{"label":"SWC-107","evidence":[],"location":[]}\n```',
                     '{"label":"SWC-107","evidence":NaN,"location":[]}'):
            with self.assertRaises(ValueError):
                parse_prediction(text, package)

    def test_long_block_comments_do_not_consume_mandatory_base_coverage(self):
        value = record()
        value['source'] += '\n/*\n' + 'comment-only padding\n' * 1000 + '*/\n'
        value['snapshot_id'] = hashlib.sha256(value['source'].encode()).hexdigest()
        for item in value['evidence']:
            item['snapshot_id'] = value['snapshot_id']
        package = self.prepare(value, ByteTokenizer(), 10000, self.labels)
        self.assertLessEqual(package['input_tokens'], 10000)
        self.assertNotIn(500, package['coverage']['source_lines'])

    def test_index_ignores_fake_comment_calls_and_distinguishes_real_calls(self):
        from contract_evidence.source.program import build_program_index
        source = 'contract C { function f(address a) public { a.call{value:1}(""); a.call.value(2)(""); /* fake.call(""); */ } }'
        index = build_program_index(source, hashlib.sha256(source.encode()).hexdigest())
        calls = [a for a in index['anchors'] if a['kind'] == 'external_call']
        self.assertEqual(len(calls), 2)
        self.assertEqual(len({a['id'] for a in calls}), 2)
        self.assertTrue(all('fake' not in a['text'] for a in calls))

    def test_legacy_parameterless_modifier_is_kept(self):
        from contract_evidence.source.conditions import build_groups
        value = record()
        value['source'] = SOURCE.replace('modifier locked()', 'modifier locked')
        value['snapshot_id'] = hashlib.sha256(value['source'].encode()).hexdigest()
        for r in value['evidence']:
            r['snapshot_id'] = value['snapshot_id']
        integrated = self.integrate(value)
        _, groups = build_groups(integrated)
        self.assertIn(3, groups[0]['lines'])

    def test_comparison_uses_one_classifier_for_all_samples(self):
        from contract_evidence.evaluations.evaluation import compare
        from contract_evidence.common.schema import digest
        a = dict(id='a', model='model-a', mode='complete', material_sha256='hash-a', output_limit=256,
                 input_budget=1000, status='failed', calls=1, usage=None,
                 labels_sha256=digest(self.labels), tokenizer_sha256='one')
        b = dict(a, id='b', model='model-b', material_sha256='hash-b')
        rows = [dict(id='a', truth='SWC-107'), dict(id='b', truth='SWC-104')]
        with self.assertRaisesRegex(ValueError, 'fixed'):
            compare(rows, {'complete': [a, b], 'no_conditions': [dict(r, mode='no_conditions') for r in (a, b)]}, self.labels)

    def test_contradictory_function_and_line_coordinates_are_rejected(self):
        value = record()
        value['evidence'][0]['lines'] = [5, 10]
        self.assertEqual(self.integrate(value)['records'][0]['location_status'], 'rejected')

    def test_cli_dry_run_creates_no_output(self):
        import contextlib
        import io
        import tempfile
        from pathlib import Path
        from contract_evidence.__main__ import main
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            package = self.prepare(record(), ByteTokenizer(), 30000, self.labels, model='fixed')
            (path/'prepared.json').write_text(json.dumps([package]))
            with contextlib.redirect_stdout(io.StringIO()):
                status = main(['predict', '--prepared', str(path/'prepared.json'), '--api-base', 'http://unused/v1',
                               '--token-budget', '30256', '--output', str(path/'run'), '--dry-run'])
            self.assertEqual(status, 0)
            self.assertFalse((path/'run').exists())

    def test_cli_persists_one_final_call_and_refuses_overwrite(self):
        import contextlib
        import io
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from contract_evidence.__main__ import main
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            package = self.prepare(record(), ByteTokenizer(), 30000, self.labels, model='fixed')
            (path/'prepared.json').write_text(json.dumps([package]))
            args = ['predict', '--prepared', str(path/'prepared.json'), '--api-base', 'http://unused/v1',
                    '--token-budget', '30256', '--output', str(path/'run')]
            response = dict(id='demo', status='failed', calls=1, usage=None, error='test timeout')
            with patch('contract_evidence.__main__.predict', return_value=response) as mock:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), 0)
                self.assertEqual(mock.call_count, 1)
                self.assertEqual(json.loads((path/'run/000000.json').read_text()), response)
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main(args)
                self.assertEqual(mock.call_count, 1)

    def test_tool_fallback_name_matches_legacy_unnamed_function(self):
        source = 'pragma solidity ^0.4.24; contract C { function () payable { msg.sender.call(""); } }'
        value = dict(source=source, evidence=[dict(id='r', source='tool', function='fallback', category='SWC-107',
                         snapshot_id=hashlib.sha256(source.encode()).hexdigest())])
        self.assertEqual(self.integrate(value)['records'][0]['location_status'], 'aligned')

    def test_tool_constructor_name_matches_legacy_named_constructor(self):
        source = 'pragma solidity ^0.4.24; contract C { function C(address a) public { a.call(""); } }'
        value = dict(source=source, evidence=[dict(id='r', source='tool', function='constructor', category='SWC-107',
                         snapshot_id=hashlib.sha256(source.encode()).hexdigest())])
        self.assertEqual(self.integrate(value)['records'][0]['location_status'], 'aligned')


if __name__ == '__main__':
    unittest.main()
