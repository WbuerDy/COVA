"""Source-only classification and transport accounting, without model calls."""
import copy
import importlib.util
import json
import unittest

from contract_evidence.evaluations.evaluation import inference_coverage


class ByteTokenizer:
    fingerprint = 'test-only-exact-bytes'

    def count(self, messages):
        return len(json.dumps(messages, ensure_ascii=False).encode('utf-8'))


class FixedTokenizer:
    fingerprint = 'test-only-boundary'
 
    def __init__(self, count):
        self.tokens = count

        def count(self, messages):
        return self.tokens


def sample():
    return dict(id='truth_dataset_name', filename='label_reentrancy_123.sol',
        source='// café\r\ncontract Vault {\r\n  function pay(address to) public { to.call(""); }\r\n}\r\n',
        dependencies={'leaked_ground_truth/guard.sol': '// dependency α\ncontract Guard {}\n'},
        truth='truth_SENTINEL', truth_labels=['truth_labels_SENTINEL'],
        label_policy='label_policy_SENTINEL', compiler_ast={'secret': 'ast_SENTINEL'},
        evidence=[{'secret': 'evidence_SENTINEL'}], candidates=['candidate_SENTINEL'],
        tool_runs=[{'secret': 'tool_SENTINEL'}], provenance='provenance_SENTINEL',
        upstream_cost={'calls': 999, 'usage': None})


class Responses:
    """Only the remote boundary is replaced; all protocol checks remain real."""
    def __init__(self, tokenizer, value=None, mutate=None, before=None):
        self.tokenizer = tokenizer
        self.value = value if value is not None else dict(
            label='SWC-104', evidence=['S1'], location=['S1'])
        self.mutate, self.before = mutate, before
        self.requests = []

    def __call__(self, url, payload, timeout):
        if self.before:
            self.before(url, payload, timeout)
        self.requests.append(copy.deepcopy(payload))
        response = dict(model=payload['model'], usage=dict(
            prompt_tokens=self.tokenizer.count(payload['messages']), completion_tokens=37),
            choices=[dict(finish_reason='stop', message=dict(content=json.dumps(self.value)))])
        if self.mutate:
            self.mutate(response)
        return response


class DirectBaselineTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec('vllm'), 'Optional deployed vLLM dependency')
    def test_schema_is_accepted_by_deployed_structured_output_backend(self):
        from vllm.sampling_params import SamplingParams, StructuredOutputsParams
        from vllm.v1.structured_output.backend_xgrammar import validate_xgrammar_grammar
        result = self.run_direct(dry_run=True)
        schema = result['response_format']['json_schema']['schema']
        validate_xgrammar_grammar(SamplingParams(structured_outputs=StructuredOutputsParams(json=schema)))

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.baselines.direct_baseline'),
                             'The source-only direct baseline is not implemented')
        from contract_evidence.baselines.direct_baseline import analyze_direct
        self.analyze = analyze_direct

    def run_direct(self, record=None, tokenizer=None, transport=None, **kwargs):
        tokenizer = tokenizer or ByteTokenizer()
        return self.analyze(sample() if record is None else record, tokenizer,
            'fixed-14B', 'http://unused/v1', transport=transport or Responses(tokenizer), **kwargs)

    def test_prompt_contains_only_complete_sources_and_common_classification_policy(self):
        tokenizer = ByteTokenizer()
        remote = Responses(tokenizer)
        original = sample()
        result = self.run_direct(original, tokenizer, remote)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(len(remote.requests), 1)
        request = remote.requests[0]
        prompt = json.loads(request['messages'][1]['content'])
        self.assertEqual(set(prompt), {'labels', 'label_policy', 'source_files'})
        self.assertEqual(prompt['source_files'], [
            dict(id='S1', file='source_1.sol', source=original['source']),
            dict(id='S2', file='source_2.sol', source=next(iter(original['dependencies'].values())))])
        for source, original_text in zip(prompt['source_files'],
                                        [original['source'], *original['dependencies'].values()]):
            self.assertEqual(source['source'].encode('utf-8'), original_text.encode('utf-8'))
        wire = json.dumps(request, ensure_ascii=False)
        for secret in ('SENTINEL', original['id'], original['filename'], *original['dependencies']):
            self.assertNotIn(secret, wire)
        self.assertEqual(request['temperature'], 0)
        self.assertEqual(request['max_tokens'], 4096)
        schema = request['response_format']['json_schema']
        self.assertTrue(schema['strict'])
        self.assertFalse(schema['schema']['additionalProperties'])
        self.assertEqual(set(schema['schema']['required']), {'label', 'evidence', 'location'})
        self.assertEqual(schema['schema']['properties']['location']['items'],
                         {'type': 'string', 'enum': ['S1', 'S2']})
        self.assertEqual(result['mode'], 'direct')
        self.assertEqual(result['upstream_cost'], {'calls': 0, 'usage': {'input_tokens': 0, 'output_tokens': 0}})
        self.assertEqual(original, sample())

    def test_metadata_changes_and_dependency_reordering_cannot_change_material_or_prompt(self):
        original = sample()
        original['dependencies']['other.sol'] = 'contract Other {}\n'
        revised = copy.deepcopy(original)
        revised.update(id='changed', filename='other_label.sol', truth='another_truth',
                       evidence=None, tool_runs={'arbitrary': 'not_analyzed'}, snapshot_id='stale_metadata')
        revised['dependencies'] = {'renamed_a.sol': original['dependencies']['other.sol'],
                                   'renamed_b.sol': next(iter(original['dependencies'].values()))}
        first = self.run_direct(original, dry_run=True)
        second = self.run_direct(revised, dry_run=True)
        self.assertEqual(first['messages'], second['messages'])
        self.assertEqual(first['source_material_sha256'], second['source_material_sha256'])
        self.assertEqual(first['material_sha256'], first['source_material_sha256'])
        self.assertNotEqual(first['record_sha256'], second['record_sha256'])
        revised['source'] += ' '
        self.assertNotEqual(first['source_material_sha256'],
                            self.run_direct(revised, dry_run=True)['source_material_sha256'])

    def test_shared_source_material_helper_and_explicit_policy_match_request(self):
        import contract_evidence.baselines.direct_baseline as direct
        self.assertTrue(callable(getattr(direct, 'source_material', None)),
                        'Paired runs need the public canonical source-material helper')
        record = sample()
        prepared = self.run_direct(record, dry_run=True)
        prompt = json.loads(prepared['messages'][1]['content'])
        self.assertEqual(prompt['source_files'], direct.source_material(record))
        self.assertEqual(prepared['source_material_sha256'], direct.source_material_sha256(record))
        self.assertEqual(prompt['label_policy'], direct.PRINCIPAL_LABEL_POLICY)
        explicit = self.run_direct(record, dry_run=True, label_policy='Common explicit classification policy')
        self.assertEqual(json.loads(explicit['messages'][1]['content'])['label_policy'],
                         'Common explicit classification policy')
        self.assertEqual(prepared['source_material_sha256'], explicit['source_material_sha256'])
        self.assertNotEqual(prepared['request_sha256'], explicit['request_sha256'])

    def test_never_invokes_candidate_alignment_or_context_reconstruction(self):
        from unittest.mock import patch
        with (patch('contract_evidence.collection.candidates.align_candidates', side_effect=AssertionError('alignment')),
              patch('contract_evidence.source.context.build_shared_context', side_effect=AssertionError('context')),
              patch('contract_evidence.source.context.select_context', side_effect=AssertionError('selection'))):
            self.assertEqual(self.run_direct()['status'], 'ok')

    def test_dry_run_accepts_exact_window_boundary_and_rejects_one_extra_token(self):
        boundary = self.run_direct(tokenizer=FixedTokenizer(94208), dry_run=True)
        self.assertEqual(boundary['status'], 'prepared')
        self.assertEqual(boundary['input_tokens'] + boundary['output_limit'], 98304)
        self.assertEqual(boundary['calls'], 0)
        self.assertEqual(boundary['ledger'], [])
        overflow = self.run_direct(tokenizer=FixedTokenizer(94209), dry_run=True)
        self.assertEqual(overflow['status'], 'incomplete')
        self.assertEqual(overflow['reason'], 'complete_source_request_does_not_fit_context_window')
        self.assertEqual(overflow['calls'], 0)
        self.assertEqual(json.loads(overflow['messages'][1]['content'])['source_files'][0]['source'], sample()['source'])

    def test_total_budget_reserves_the_output_limit_before_any_request(self):
        result = self.run_direct(tokenizer=FixedTokenizer(100), total_budget=4195)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['reason'], 'complete_source_request_does_not_fit_total_budget')
        self.assertEqual(result['calls'], 0)
        result = self.run_direct(tokenizer=FixedTokenizer(100), total_budget=4196)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['usage'], dict(input_tokens=100, output_tokens=37))

    def test_pending_request_is_published_before_transport_and_completed_with_endpoint_metadata(self):
        tokenizer, published = ByteTokenizer(), []
        def before(url, payload, timeout):
            self.assertEqual(len(published), 1)
            pending = published[-1]
            self.assertEqual(pending['calls'], 1)
            self.assertIsNone(pending['usage'])
            entry = pending['ledger'][0]
            self.assertEqual(entry['status'], 'pending')
            self.assertIsNone(entry['usage'])
            self.assertNotIn('response', entry)
            self.assertEqual(entry['messages'], payload['messages'])
            self.assertEqual(entry['response_format'], payload['response_format'])
            self.assertEqual(entry['api_base'], url)
            self.assertEqual(entry['endpoint_mode'], 'extended')
            self.assertEqual(entry['endpoint_context_window'], 98304)
            self.assertEqual(entry['reservation'], tokenizer.count(payload['messages']) + 4096)
        result = self.run_direct(tokenizer=tokenizer,
            transport=Responses(tokenizer, before=before), on_progress=published.append)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['ledger'][0]['status'], 'ok')
        self.assertEqual(result['ledger'][0]['response']['model'], 'fixed-14B')
        self.assertEqual(result['budget']['limit'], 1048576)
        self.assertEqual(result['budget']['charged_tokens'], sum(result['usage'].values()))
        self.assertEqual(result['all_calls_total_tokens'], sum(result['usage'].values()))
        self.assertEqual(inference_coverage([result], 'fixed-14B')['validated_response_samples'], 1)

    def test_unknown_usage_and_transport_errors_fail_without_retry(self):
        for missing_usage in (True, False):
            with self.subTest(missing_usage=missing_usage):
                seen = []
                def remote(url, payload, timeout):
                    seen.append(payload)
                    if missing_usage:
                        return {'model': 'fixed-14B', 'choices': []}
                    raise OSError('connection closed after send')
                result = self.run_direct(transport=remote)
                self.assertEqual(result['status'], 'failed')
                self.assertEqual(len(seen), 1)
                self.assertEqual(result['calls'], 1)
                self.assertIsNone(result['usage'])
                self.assertIsNone(result['all_calls_total_tokens'])
                self.assertEqual(result['budget']['charged_tokens'], result['input_tokens'] + 4096)
                self.assertEqual(inference_coverage([result], 'fixed-14B')['validated_response_samples'], 0)

    def test_model_and_exact_prompt_token_mismatches_fail_with_actual_usage_retained(self):
        for mutation, reason in ((lambda r: r.update(model='wrong-model'), 'different model'),
                (lambda r: r['usage'].update(prompt_tokens=r['usage']['prompt_tokens'] + 1), 'local tokenizer'),
                (lambda r: r['usage'].update(completion_tokens=4097), 'reserved token')):
            with self.subTest(reason=reason):
                tokenizer = ByteTokenizer()
                remote = Responses(tokenizer, mutate=mutation)
                result = self.run_direct(tokenizer=tokenizer, transport=remote)
                self.assertEqual(result['status'], 'failed')
                self.assertIn(reason, result['reason'])
                self.assertIsNone(result['prediction'])
                self.assertEqual(len(remote.requests), 1)
                self.assertIsNotNone(result['usage'])
                self.assertEqual(result['usage']['output_tokens'],
                                 result['ledger'][0]['response']['usage']['completion_tokens'])
                self.assertEqual(inference_coverage([result], 'fixed-14B')['validated_response_samples'], 0)

    def test_truncated_response_preserves_raw_usage_and_counts_as_inference_without_prediction(self):
        tokenizer = ByteTokenizer()
        result = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer,
            mutate=lambda r: r['choices'][0].update(finish_reason='length')))
        self.assertEqual(result['status'], 'failed')
        self.assertIsNone(result['prediction'])
        self.assertEqual(result['usage']['output_tokens'], 37)
        self.assertEqual(result['ledger'][0]['response']['choices'][0]['finish_reason'], 'length')
        self.assertEqual(inference_coverage([result], 'fixed-14B')['validated_response_samples'], 1)

    def test_valid_dependency_location_and_no_target_or_abstention(self):
        for value, status in ((dict(label='SWC-104', evidence=['S2'], location=['S2']), 'ok'),
                (dict(label='no_target', evidence=['S1', 'S2'], location=[]), 'ok'),
                (dict(label=None, evidence=[], location=[]), 'incomplete')):
            with self.subTest(value=value):
                tokenizer = ByteTokenizer()
                result = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer, value))
                self.assertEqual(result['status'], status)
                self.assertEqual(result['prediction'], value if status == 'ok' else None)
                self.assertEqual(result['calls'], 1)
                self.assertEqual(inference_coverage([result], 'fixed-14B')['validated_response_samples'], 1)

    def test_long_complete_source_accepts_source_id_without_line_counting(self):
        record = sample()
        record['source'] = '// source line\r\n' * 2000 + record['source']
        value = dict(label='SWC-104', evidence=['S1'], location=['S1'])
        tokenizer = ByteTokenizer()
        remote = Responses(tokenizer, value)
        result = self.run_direct(record=record, tokenizer=tokenizer, transport=remote)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['prediction'], value)
        self.assertEqual(len(remote.requests), 1)
        prompt = json.loads(remote.requests[0]['messages'][1]['content'])
        self.assertEqual(prompt['source_files'][0]['source'], record['source'])

    def test_invalid_predictions_fail_once_without_protocol_repair(self):
        invalid = [dict(label='SWC-104', evidence=['R1'], location=['S1']),
            dict(label='SWC-104', evidence=['S1'], location=[]),
            dict(label='SWC-104', evidence=['S1'], location=['S999']),
            dict(label='SWC-104', evidence=['S1'], location=['S1:3-3']),
            dict(label='SWC-104', evidence=['S1'], location=['S2']),
            dict(label='SWC-104', evidence=['S1', 'S1'], location=['S1']),
            dict(label='SWC-104', evidence=['S1'], location=['S1', 'S1']),
            dict(label='no_target', evidence=[], location=[]),
            dict(label='no_target', evidence=['S1'], location=['S1']),
            dict(label=None, evidence=['S1'], location=[]),
            dict(label=None, evidence=[], location=['S1']),
            dict(label='unknown', evidence=['S1'], location=['S1']),
            dict(label='SWC-104', evidence=['S1'], location=['S1'], extra='forbidden')]
        for value in invalid:
            with self.subTest(value=value):
                tokenizer = ByteTokenizer()
                remote = Responses(tokenizer, value)
                result = self.run_direct(tokenizer=tokenizer, transport=remote)
                self.assertEqual(result['status'], 'failed')
                self.assertIsNone(result['prediction'])
                self.assertEqual(len(remote.requests), 1)
                self.assertEqual(result['usage']['output_tokens'], 37)

    def test_invalid_sources_or_tokenizer_fail_before_transport(self):
        for changes in ({'source': ''}, {'source': None}, {'dependencies': []},
                        {'dependencies': {'bad.sol': None}}, {'dependencies': {'bad.sol': ''}},
                        {'dependencies': {'label_reentrancy_123.sol': 'duplicate main path'}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.run_direct(dict(sample(), **changes), dry_run=True)
        for count in (-1, True, 1.5):
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.run_direct(tokenizer=FixedTokenizer(count), dry_run=True)
        tokenizer = ByteTokenizer()
        tokenizer.fingerprint = None
        with self.assertRaises(ValueError):
            self.run_direct(tokenizer=tokenizer, dry_run=True)


if __name__ == '__main__':
    unittest.main()
