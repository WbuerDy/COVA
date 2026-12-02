"""A verified response receipt is distinct from a usable final answer."""
import copy
import json
import unittest

from contract_evidence.evaluations.evaluation import inference_coverage
from contract_evidence.common.schema import digest
from tests.runtime.test_reasoning_truncation import MODEL, REASONING_ONLY, run_responses, supported_response


# c034 ledger[0] from ours-recovery143-27b-20261107-v1/.../000033.json.
# Preserve the recorded usage/response shape; shorten reasoning to a leak sentinel.
EMPTY_FINAL = copy.deepcopy(REASONING_ONLY)
EMPTY_FINAL.update(id='chatcmpl-9f492b506c2df36f')
EMPTY_FINAL['choices'][0].update(finish_reason='stop', stop_reason=248044)
EMPTY_FINAL['choices'][0]['message']['reasoning'] = 'PRIVATE REASONING MUST NEVER BECOME A VERDICT'
EMPTY_FINAL['usage'].update(prompt_tokens=9203, completion_tokens=2032, total_tokens=11235,
    completion_tokens_details=dict(reasoning_tokens=2031))


def final_answer(payload):
    response = supported_response(payload)
    response['usage']['prompt_tokens'] = 9203
    return response


def replay(responses, **kwargs):
    return run_responses(responses, input_tokens=9203, **kwargs)


class EmptyFinalRecoveryTests(unittest.TestCase):
    def test_recorded_c034_receipt_gets_one_correction_without_reasoning_leakage(self):
        row, requests = replay([EMPTY_FINAL, final_answer], thinking_token_budget=2048)
        self.assertEqual((row['status'], row['calls']), ('ok', 2))
        self.assertEqual(row['prediction']['label'], 'SWC-104')
        self.assertEqual(row['usage'], dict(input_tokens=18406, output_tokens=2132))
        self.assertEqual(row['all_calls_total_tokens'], 20538)
        self.assertEqual(row['ledger'][0]['response'], EMPTY_FINAL)
        self.assertEqual(row['ledger'][0]['validation_error'], 'empty_final_response')
        self.assertEqual(json.loads(requests[1]['messages'][1]['content'])['protocol_feedback'],
                         'empty_final_response')
        sentinel = EMPTY_FINAL['choices'][0]['message']['reasoning']
        self.assertNotIn(sentinel, json.dumps(requests))
        self.assertNotIn(sentinel, json.dumps(row['prediction']))
        self.assertEqual(inference_coverage([row], MODEL)['validated_response_samples'], 1)

    def test_empty_final_correction_records_actual_zero_budget_and_preserves_configuration(self):
        row, requests = replay([EMPTY_FINAL, final_answer], thinking_token_budget=2048)
        self.assertEqual(row['thinking_token_budget'], 2048)
        self.assertEqual([r['thinking_token_budget'] for r in requests], [2048, 0])
        self.assertEqual([e['thinking_token_budget'] for e in row['ledger']], [2048, 0])
        self.assertNotIn('recovery_reason', row['ledger'][0])
        self.assertEqual(row['ledger'][1]['recovery_reason'], 'empty_final_response')
        for entry, request in zip(row['ledger'], requests):
            self.assertEqual(entry['request_sha256'], digest(request))

    def test_unconfigured_empty_final_correction_does_not_invent_native_budget(self):
        row, requests = replay([EMPTY_FINAL, final_answer])
        self.assertEqual((row['status'], row['calls']), ('ok', 2))
        self.assertNotIn('thinking_token_budget', row)
        for request, entry in zip(requests, row['ledger']):
            self.assertNotIn('thinking_token_budget', request)
            self.assertNotIn('thinking_token_budget', entry)

    def test_repeated_empty_final_is_terminal_incomplete_and_keeps_all_usage(self):
        row, requests = replay([EMPTY_FINAL, EMPTY_FINAL], thinking_token_budget=2048)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'empty_final_response', 2))
        self.assertEqual(len(requests), 2)
        self.assertIsNone(row['prediction'])
        self.assertEqual(row['checks'], [])
        self.assertEqual(row['unfinished_candidate_ids'], ['C1'])
        self.assertEqual(row['usage'], dict(input_tokens=18406, output_tokens=4064))
        self.assertEqual(row['budget']['charged_tokens'], 22470)
        self.assertEqual([e['response'] for e in row['ledger']], [EMPTY_FINAL, EMPTY_FINAL])
        self.assertEqual([e['status'] for e in row['ledger']], ['invalid_semantic_response'] * 2)
        self.assertEqual(inference_coverage([row], MODEL)['validated_response_samples'], 1)

    def test_repeated_empty_final_preserves_completed_groups(self):
        row, _ = replay([final_answer, EMPTY_FINAL, EMPTY_FINAL], two_groups=True)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'empty_final_response', 3))
        self.assertEqual([c['candidate_id'] for c in row['checks']], ['C1'])
        self.assertEqual(row['unfinished_candidate_ids'], ['C2'])
        self.assertEqual(row['usage'], dict(input_tokens=27609, output_tokens=4164))

    def test_empty_final_and_malformed_json_share_one_correction(self):
        malformed = dict(model=MODEL, usage=dict(prompt_tokens=9203, completion_tokens=100),
            choices=[dict(finish_reason='stop', message=dict(content='{}'))])
        for responses, status, reason in (([malformed, EMPTY_FINAL], 'incomplete', 'empty_final_response'),
                                           ([EMPTY_FINAL, malformed], 'failed', 'invalid_joint_fields')):
            with self.subTest(reason=reason):
                row, requests = replay(responses, thinking_token_budget=2048)
                self.assertEqual((row['status'], row['reason'], row['calls']), (status, reason, 2))
                self.assertEqual(len(requests), 2)
                self.assertEqual(row['usage'], dict(input_tokens=18406, output_tokens=2132))

    def test_empty_final_cannot_exceed_total_budget(self):
        row, requests = replay([EMPTY_FINAL], total_budget=17395)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'joint_correction_budget_exhausted', 1))
        self.assertEqual(len(requests), 1)
        self.assertEqual(row['usage'], dict(input_tokens=9203, output_tokens=2032))

    def test_blank_final_strings_use_same_bounded_correction(self):
        for content in ('', ' \n\t '):
            with self.subTest(content=content):
                response = copy.deepcopy(EMPTY_FINAL)
                response['choices'][0]['message']['content'] = content
                row, requests = replay([response, response], thinking_token_budget=2048)
                self.assertEqual((row['status'], row['reason'], row['calls']),
                                 ('incomplete', 'empty_final_response', 2))
                self.assertEqual(requests[1]['thinking_token_budget'], 0)

    def test_stop_null_requires_verified_reasoning_and_strict_receipt(self):
        mutations = {
            'unknown_usage': lambda r: r.pop('usage'),
            'unknown_prompt': lambda r: r['usage'].pop('prompt_tokens'),
            'unknown_output': lambda r: r['usage'].pop('completion_tokens'),
            'wrong_model': lambda r: r.update(model='another-model'),
            'input_mismatch': lambda r: r['usage'].update(prompt_tokens=9202),
            'zero_input': lambda r: r['usage'].update(prompt_tokens=0),
            'boolean_output': lambda r: r['usage'].update(completion_tokens=True),
            'float_output': lambda r: r['usage'].update(completion_tokens=2032.0),
            'negative_output': lambda r: r['usage'].update(completion_tokens=-1),
            'zero_output': lambda r: r['usage'].update(completion_tokens=0),
            'output_over_limit': lambda r: r['usage'].update(completion_tokens=8193),
            'unknown_finish': lambda r: r['choices'][0].update(finish_reason='content_filter'),
            'unverified_length': lambda r: r['choices'][0].update(finish_reason='length'),
            'missing_choices': lambda r: r.pop('choices'),
            'empty_choices': lambda r: r.update(choices=[]),
            'multiple_choices': lambda r: r['choices'].append(copy.deepcopy(r['choices'][0])),
            'malformed_message': lambda r: r['choices'][0].update(message=[]),
            'missing_content': lambda r: r['choices'][0]['message'].pop('content'),
            'object_content': lambda r: r['choices'][0]['message'].update(content={}),
            'list_content': lambda r: r['choices'][0]['message'].update(content=[]),
            'missing_reasoning': lambda r: r['choices'][0]['message'].pop('reasoning'),
            'empty_reasoning': lambda r: r['choices'][0]['message'].update(reasoning=' \n'),
            'missing_details': lambda r: r['usage'].pop('completion_tokens_details'),
            'missing_reasoning_count': lambda r: r['usage']['completion_tokens_details'].pop('reasoning_tokens'),
            'zero_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=0),
            'negative_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=-1),
            'excess_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=2033),
            'boolean_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=True),
            'float_reasoning': lambda r: r['usage']['completion_tokens_details'].update(reasoning_tokens=2031.0),
        }
        for refusal in ('refused', '', False, [], {}):
            mutations['refusal_'+repr(refusal)] = lambda r, value=refusal: r['choices'][0]['message'].update(refusal=value)
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                response = copy.deepcopy(EMPTY_FINAL)
                mutate(response)
                row, requests = replay([response, final_answer], thinking_token_budget=2048)
                self.assertEqual((row['status'], row['calls']), ('failed', 1))
                self.assertEqual(len(requests), 1)
                self.assertEqual(inference_coverage([row], MODEL)['validated_response_samples'], 0)

    def test_refusal_with_text_content_is_not_a_correctable_semantic_error(self):
        response = dict(model=MODEL, usage=dict(prompt_tokens=9203, completion_tokens=100),
            choices=[dict(finish_reason='stop', message=dict(content='{}', refusal='refused'))])
        row, requests = replay([response, final_answer])
        self.assertEqual((row['status'], row['calls']), ('failed', 1))
        self.assertEqual(len(requests), 1)
        self.assertEqual(inference_coverage([row], MODEL)['validated_response_samples'], 0)


if __name__ == '__main__':
    unittest.main()
