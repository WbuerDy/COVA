"""A sent HTTP request is not evidence that the fixed model ran the sample."""
import unittest


def response_record():
    return dict(id='a', model='fixed-model', status='failed', calls=1,
        ledger=[dict(input_tokens=20, output_limit=100,
                     usage=dict(input_tokens=20, output_tokens=7),
                     response=dict(model='fixed-model', usage=dict(prompt_tokens=20, completion_tokens=7),
                         choices=[dict(finish_reason='stop', message=dict(content='invalid verdict JSON'))]))])


class InferenceCoverageTests(unittest.TestCase):
    def test_transport_failure_does_not_count_as_actual_inference(self):
        from contract_evidence.evaluations.evaluation import inference_coverage
        row = dict(id='a', model='fixed-model', status='failed', calls=1, ledger=[
            dict(status='failed', input_tokens=20, output_limit=100, usage=None, error='HTTP 400')])
        result = inference_coverage([row], 'fixed-model')
        self.assertEqual(result['requested_samples'], 1)
        self.assertEqual(result['validated_response_samples'], 0)
        self.assertEqual(result['no_validated_response_ids'], ['a'])

    def test_semantic_failure_still_proves_model_inference_when_usage_is_valid(self):
        from contract_evidence.evaluations.evaluation import inference_coverage
        self.assertEqual(inference_coverage([response_record()], 'fixed-model')['validated_response_samples'], 1)

    def test_wrong_model_unknown_usage_or_inconsistent_counts_do_not_prove_inference(self):
        from contract_evidence.evaluations.evaluation import inference_coverage
        for mutation in ('model', 'usage', 'input', 'output', 'raw_usage'):
            row = response_record()
            entry = row['ledger'][0]
            if mutation == 'model': entry['response']['model'] = 'another-model'
            elif mutation == 'usage': entry['usage'] = None
            elif mutation == 'input': entry['usage']['input_tokens'] = 19
            elif mutation == 'output': entry['usage']['output_tokens'] = 101
            else: entry['response']['usage']['completion_tokens'] = 6
            with self.subTest(mutation=mutation):
                self.assertEqual(inference_coverage([row], 'fixed-model')['validated_response_samples'], 0)

    def test_truncated_real_response_counts_as_inference_but_not_a_prediction(self):
        from contract_evidence.evaluations.evaluation import inference_coverage
        row = response_record()
        row['ledger'][0]['response']['choices'][0]['finish_reason'] = 'length'
        self.assertEqual(inference_coverage([row], 'fixed-model')['validated_response_samples'], 1)
        self.assertEqual(row['status'], 'failed')
