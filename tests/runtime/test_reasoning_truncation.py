"""Verified all-reasoning exhaustion is incomplete inference, never a verdict."""
import copy
import json
import unittest

from contract_evidence.evaluations.evaluation import inference_coverage
from contract_evidence.evidence.model.evidence_groups import expand_packet
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.common.schema import source_digest


MODEL = 'Qwen3.6-27B-FP8'
LABELS = {'SWC-104': 'Unchecked external call', 'no_target': 'No supported target'}
# Envelope and usage copied from c002 ledger[3] in
# experiment_results/ours-precision143-27b-20261106-v1/runs/
# SmartBugs-curated/evidence_only/000001.json. Only reasoning text is shortened.
REASONING_ONLY = {
    'id': 'chatcmpl-813a4c01c6468378', 'object': 'chat.completion',
    'created': 1793988378, 'model': MODEL,
    'choices': [{'index': 0, 'message': {
        'role': 'assistant', 'content': None, 'refusal': None,
        'annotations': None, 'audio': None, 'function_call': None,
        'reasoning': 'The user wants me to process the provided JSON evidence'},
        'logprobs': None, 'finish_reason': 'length', 'stop_reason': None,
        'token_ids': None, 'routed_experts': None}],
    'service_tier': None, 'system_fingerprint': 'vllm-0.30.0-768562cb',
    'usage': {'prompt_tokens': 20152, 'total_tokens': 28344,
        'completion_tokens': 8192, 'prompt_tokens_details': None,
        'completion_tokens_details': {'reasoning_tokens': 8192}},
    'prompt_logprobs': None, 'prompt_token_ids': None, 'prompt_text': None,
    'kv_transfer_params': None, 'ec_transfer_params': None, 'metrics': None,
}


class GroupTokenizer:
    """Make each candidate a separate group; retain the recorded input count."""
    fingerprint = 'reasoning-truncation-test-tokenizer'

    def __init__(self, input_tokens=20152):
        self.input_tokens = input_tokens

    def count(self, messages):
        data = json.loads(messages[1]['content'])
        return self.input_tokens * max(1, len(data['evidence']['candidates']))


def source_record(two_groups=False):
    source = ('contract C {function a(address x) public {x.call("");}'
              'function b(address y) public {y.call("");}}')
    quotes = ['x.call("")', 'y.call("")'] if two_groups else ['x.call("")']
    return dict(id='sample', source=source, evidence=[
        dict(id='r'+str(i), source='fixture', category='SWC-104',
             snapshot_id=source_digest(source), quotes=[quote])
        for i, quote in enumerate(quotes)])


def supported_response(payload):
    packet = expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
    candidate = packet['candidates'][0]
    operation = next(f['id'] for f in packet['evidence']
                     if f['kind'] == 'operation' and f['id'] in candidate['evidence_ids'])
    value = dict(checks={candidate['id']: dict(verdict='supported', evidence=[operation],
        reason='External failure is unchecked', missing=[])},
        prediction=dict(label='SWC-104', evidence=[operation], location=[candidate['id']]))
    return dict(model=MODEL, usage=dict(prompt_tokens=20152, completion_tokens=100),
                choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])


def run_responses(responses, *, two_groups=False, input_tokens=20152, **kwargs):
    requests = []

    def transport(url, payload, timeout):
        index = len(requests)
        requests.append(copy.deepcopy(payload))
        if index >= len(responses):
            raise AssertionError('The bounded workflow made an unexpected extra request')
        response = responses[index]
        return response(payload) if callable(response) else copy.deepcopy(response)

    row = analyze_evidence(source_record(two_groups), GroupTokenizer(input_tokens), MODEL,
        'http://unused/v1', max_output_tokens=8192, context_window=input_tokens+8192,
        labels=LABELS, max_supplement_rounds=0, transport=transport, **kwargs)
    return row, requests


def coverage_record(response):
    return dict(id='sample', model=MODEL, status='incomplete', calls=1,
        ledger=[dict(input_tokens=20152, output_limit=8192,
            usage=dict(input_tokens=20152, output_tokens=8192), response=response)])


class ReasoningTruncationTests(unittest.TestCase):
    def test_thinking_budget_reaches_initial_and_corrective_requests(self):
        # Omitting the native request field would leave thinking unbounded.
        bad = dict(model=MODEL, usage=dict(prompt_tokens=20152, completion_tokens=100),
                   choices=[dict(finish_reason='stop', message=dict(content='{}'))])
        try:
            row, requests = run_responses([bad, supported_response], thinking_token_budget=2048)
        except TypeError as error:
            self.fail('The inference API must forward the optional thinking budget: '+str(error))
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['thinking_token_budget'], 2048)
        self.assertEqual([request['thinking_token_budget'] for request in requests], [2048, 2048])
        self.assertEqual([entry['thinking_token_budget'] for entry in row['ledger']], [2048, 2048])
        other, _ = run_responses([supported_response], thinking_token_budget=1024)
        self.assertNotEqual(row['ledger'][0]['request_sha256'], other['ledger'][0]['request_sha256'])

    def test_default_request_does_not_invent_a_thinking_budget(self):
        row, requests = run_responses([supported_response])
        self.assertEqual(row['status'], 'ok')
        self.assertNotIn('thinking_token_budget', row)
        self.assertNotIn('thinking_token_budget', row['ledger'][0])
        self.assertNotIn('thinking_token_budget', requests[0])

    def test_thinking_budget_requires_a_nonnegative_integer_below_output_limit(self):
        for invalid in (-1, 8192, 8193, True, False, 2.0, '2048'):
            with self.subTest(budget=invalid), self.assertRaises(ValueError):
                run_responses([], thinking_token_budget=invalid)
        row, requests = run_responses([supported_response], thinking_token_budget=0)
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(requests[0]['thinking_token_budget'], 0)

    def test_verified_reasoning_only_exhaustion_gets_one_correction(self):
        # Rejecting null before checking verified length used to abort this call.
        row, requests = run_responses([REASONING_ONLY, supported_response])
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['prediction']['label'], 'SWC-104')
        self.assertEqual(row['calls'], 2)
        self.assertEqual(row['usage'], dict(input_tokens=40304, output_tokens=8292))
        self.assertEqual(row['ledger'][0]['validation_error'], 'truncated_joint_response')
        correction = json.loads(requests[1]['messages'][1]['content'])
        self.assertEqual(correction['protocol_feedback'], 'truncated_joint_response')
        self.assertNotIn(REASONING_ONLY['choices'][0]['message']['reasoning'], json.dumps(requests))

    def test_repeated_exhaustion_preserves_finished_checks_and_unfinished_ids(self):
        # A terminal transport failure used to discard the continuation opportunity.
        row, _ = run_responses([supported_response, REASONING_ONLY, REASONING_ONLY], two_groups=True)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'output_truncated', 3))
        self.assertEqual([check['candidate_id'] for check in row['checks']], ['C1'])
        self.assertEqual(row['unfinished_candidate_ids'], ['C2'])
        self.assertIsNone(row['prediction'])
        self.assertEqual(row['usage'], dict(input_tokens=60456, output_tokens=16484))
        self.assertEqual(row['budget']['charged_tokens'], 76940)
        self.assertEqual(row['all_calls_total_tokens'], 76940)
        self.assertEqual([e['status'] for e in row['ledger']],
                         ['ok', 'invalid_semantic_response', 'invalid_semantic_response'])

    def test_partial_json_and_reasoning_only_exhaustion_share_the_retry_limit(self):
        partial = copy.deepcopy(REASONING_ONLY)
        partial['choices'][0]['message']['content'] = '{"checks":{'
        partial['usage']['completion_tokens_details']['reasoning_tokens'] = 8145
        for responses in ([partial, REASONING_ONLY], [REASONING_ONLY, partial], [partial, partial]):
            with self.subTest(contents=[r['choices'][0]['message']['content'] for r in responses]):
                row, _ = run_responses(responses)
                self.assertEqual((row['status'], row['reason'], row['calls']),
                                 ('incomplete', 'output_truncated', 2))
                self.assertEqual(row['usage'], dict(input_tokens=40304, output_tokens=16384))
                self.assertEqual(row['checks'], [])
                self.assertEqual(row['unfinished_candidate_ids'], ['C1'])

    def test_invalid_semantics_after_exhaustion_still_fails(self):
        bad = dict(model=MODEL, usage=dict(prompt_tokens=20152, completion_tokens=100),
                   choices=[dict(finish_reason='stop', message=dict(content='{}'))])
        row, _ = run_responses([REASONING_ONLY, bad])
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('failed', 'invalid_joint_fields', 2))
        self.assertEqual(row['usage']['output_tokens'], 8292)

    def test_exhaustion_cannot_spend_past_the_total_budget(self):
        row, _ = run_responses([REASONING_ONLY], total_budget=28344)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'joint_correction_budget_exhausted', 1))
        self.assertEqual(row['usage'], dict(input_tokens=20152, output_tokens=8192))

    def test_null_length_content_requires_verified_all_reasoning_exhaustion(self):
        # Broad None acceptance would let these malformed/unverified responses retry.
        mutations = {
            'unknown_usage': lambda r: r.pop('usage'),
            'wrong_model': lambda r: r.update(model='another-model'),
            'input_mismatch': lambda r: r['usage'].update(prompt_tokens=20151),
            'boolean_output': lambda r: r['usage'].update(completion_tokens=True),
            'zero_output': lambda r: r['usage'].update(completion_tokens=0),
            'output_over_limit': lambda r: r['usage'].update(completion_tokens=8193),
            'not_at_limit': lambda r: r['usage'].update(completion_tokens=8191),
            'unknown_finish': lambda r: r['choices'][0].update(finish_reason='content_filter'),
            'missing_choices': lambda r: r.pop('choices'),
            'multiple_choices': lambda r: r['choices'].append(copy.deepcopy(r['choices'][0])),
            'malformed_message': lambda r: r['choices'][0].update(message=[]),
            'missing_content': lambda r: r['choices'][0]['message'].pop('content'),
            'object_content': lambda r: r['choices'][0]['message'].update(content={}),
            'missing_reasoning': lambda r: r['choices'][0]['message'].pop('reasoning'),
            'empty_reasoning': lambda r: r['choices'][0]['message'].update(reasoning=''),
            'missing_details': lambda r: r['usage'].pop('completion_tokens_details'),
            'missing_reasoning_count': lambda r: r['usage']['completion_tokens_details'].pop('reasoning_tokens'),
            'inconsistent_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=8191),
            'boolean_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=True),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                response = copy.deepcopy(REASONING_ONLY)
                mutate(response)
                row, _ = run_responses([response])
                self.assertEqual((row['status'], row['calls']), ('failed', 1))
                self.assertEqual(inference_coverage([row], MODEL)['validated_response_samples'], 0)

    def test_reasoning_only_exhaustion_proves_inference_without_a_valid_verdict(self):
        # Coverage must count observed inference even when no semantic JSON exists.
        row = coverage_record(copy.deepcopy(REASONING_ONLY))
        self.assertEqual(inference_coverage([row], MODEL), dict(requested_samples=1,
            validated_response_samples=1, no_validated_response_ids=[]))
        self.assertEqual(row['status'], 'incomplete')
        self.assertNotIn('prediction', row)


if __name__ == '__main__':
    unittest.main()
