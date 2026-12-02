"""Shared input must fit, stay reconstructible, and preserve inference semantics."""
import copy
import inspect
import json
import unittest

from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
from contract_evidence.common.schema import digest
from scripts.experiments import run_smartbugs_evidence as runner
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.evidence.protocol.test_evidence_grounded import answer, selection_answer
from tests.evidence.model.test_evidence_packet import record
from tests.experiments.test_smartbugs_evidence_runner import configuration

POLICY = 'shared_structures_v1'
LABELS = {'SWC-104': 'Unchecked call', 'SWC-107': 'Reentrancy', 'no_target': 'None'}


def large_record():
    source = ('contract PRIVATE_SOURCE_CANARY {uint credit;function f(address a) public {'
              + 'if ((credit+1)*(credit+1)>credit) {' * 45 + 'a.call("");' + '}' * 45 + '}}')
    return dict(record(source, [('SWC-104', 'a.call("")'), ('SWC-107', 'a.call("")')]),
                id='large-fixture', upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))


class SharedContextRuntimeTests(unittest.TestCase):
    def require_api(self):
        self.assertIn('input_encoding', inspect.signature(analyze_evidence).parameters,
                      'Inference must expose the frozen opt-in input encoding')

    def dry_run(self, **kwargs):
        return analyze_evidence(large_record(), Tokenizer(), 'fixed14B', 'http://unused/v1',
            labels=LABELS, execution_steps=True, reasoning_method='grounded_evidence_v2',
            max_output_tokens=4096, dry_run=True, **kwargs)

    def test_unsupported_encoding_and_incompatible_protocol_are_rejected(self):
        base = dict(configuration(), execution_steps=True, reasoning_method='grounded_evidence_v2')
        for changes in (dict(input_encoding='drop_facts'),
                        dict(input_encoding=POLICY, reasoning_method='staged_evidence_v1')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                runner.validate_config(dict(base, **changes))

    def test_configured_policy_reaches_planner_and_frozen_preflight(self):
        config = dict(configuration(), execution_steps=True, reasoning_method='grounded_evidence_v2',
                      input_encoding=POLICY)
        row = runner.call_evidence(large_record(), LABELS, Tokenizer(), config, dry_run=True)
        self.assertEqual(row.get('input_encoding'), POLICY)
        self.assertEqual(row['request_plan'].get('input_encoding'), POLICY)
        self.assertEqual(row['request_plan'].get('packing_policy'), 'dependency_overlap_v1')
        self.assertEqual(row['request_plan'].get('selection_capacity_policy'), 'context_bound_v1')
        self.assertEqual(runner.protocol(config).get('input_encoding'), POLICY)
        self.assertEqual(runner.initial_row(large_record(), LABELS, config).get('input_encoding'), POLICY)
        runner.validate_request_plan(row, config)
        with self.assertRaises(ValueError):
            runner.validate_request_plan(row, {k: v for k, v in config.items() if k != 'input_encoding'})
        proof = dict(row, packet_sha256=digest(row['evidence_packet']), messages_sha256=digest(row['messages']))
        with self.assertRaisesRegex(RuntimeError, 'input_encoding'):
            runner.require_matching_preflight(dict(row, input_encoding=None), proof, proof['packet_sha256'])

    def test_exact_post_encoding_count_unblocks_complete_candidate_groups(self):
        self.require_api()
        original = self.dry_run()
        encoded = self.dry_run(input_encoding=POLICY)
        self.assertLess(encoded['input_tokens'], original['input_tokens'])
        self.assertEqual(encoded['evidence_packet'], original['evidence_packet'])
        capacity = max(g['input_tokens'] for g in encoded['request_plan']['groups']) + 4096 + 100
        self.assertEqual(self.dry_run(context_window=capacity)['reason'], 'evidence_request_exceeds_context')
        fits = self.dry_run(context_window=capacity, input_encoding=POLICY)
        self.assertEqual(fits['status'], 'prepared')
        self.assertEqual([c for g in fits['request_plan']['groups'] for c in g['candidate_ids']], ['C1', 'C2'])
        runner.validate_model_boundary(fits, LABELS, record=large_record())
        self.assertNotIn('input_encoding', original)
        self.assertNotIn('shared_structures', json.loads(original['messages'][1]['content']))

    def test_group_correction_and_selection_preserve_facts_and_actual_ledger(self):
        self.require_api()
        from contract_evidence.evidence.model.evidence_encoding import expand_shared
        tokenizer = Tokenizer(); calls = []; item = large_record()
        def remote(url, payload, timeout):
            calls.append(copy.deepcopy(payload))
            data = expand_shared(json.loads(payload['messages'][1]['content']))
            if len(calls) in (1, 3):
                value = {'invalid_response': True}
            elif 'group_checks' in data:
                value = selection_answer(data, 'C2')
            else:
                packet = expand_packet(data['evidence']); checks = {}
                for candidate in packet['candidates']:
                    checks.update(answer(select_packet(packet, [candidate['id']]))['checks'])
                value = dict(checks=checks)
            return dict(model='fixed14B', usage=dict(prompt_tokens=tokenizer.count(payload['messages']), completion_tokens=100),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        row = analyze_evidence(item, tokenizer, 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', max_output_tokens=4096,
            input_encoding=POLICY, transport=remote,
            on_progress=lambda r: runner.validate_model_boundary(r, LABELS, record=item))
        self.assertEqual(row['status'], 'ok', row.get('reason'))
        self.assertEqual(row['prediction']['location'], ['C2'])
        self.assertEqual(row['calls'], 4)
        self.assertEqual(row['usage']['output_tokens'], 400)
        first = json.loads(calls[0]['messages'][1]['content'])
        correction = json.loads(calls[1]['messages'][1]['content'])
        self.assertIn('shared_structures', first)
        self.assertEqual(first['shared_structures'], correction['shared_structures'])
        self.assertIn('protocol_feedback', correction)
        selection = json.loads(calls[2]['messages'][1]['content'])
        selection_correction = json.loads(calls[3]['messages'][1]['content'])
        self.assertIn('structure_encoding', selection)
        self.assertIn('group_checks', expand_shared(selection))
        self.assertEqual(selection['shared_structures'], selection_correction['shared_structures'])
        self.assertEqual(selection['shared_layouts'], selection_correction['shared_layouts'])
        self.assertEqual(row['usage']['input_tokens'], sum(tokenizer.count(p['messages']) for p in calls))
        self.assertNotIn('PRIVATE_SOURCE_CANARY', json.dumps(calls))
        tampered = copy.deepcopy(row)
        content = json.loads(tampered['ledger'][0]['messages'][1]['content'])
        first_key = next(iter(content['shared_structures']))
        content['shared_structures'][first_key] = {'forged_fact': True}
        tampered['ledger'][0]['messages'][1]['content'] = json.dumps(content)
        with self.assertRaises(ValueError):
            runner.validate_model_boundary(tampered, LABELS, record=item)


if __name__ == '__main__':
    unittest.main()
