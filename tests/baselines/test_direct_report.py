"""Complete source reports and durable accounting, using no remote model."""
import copy
import importlib.util
import json
import unittest
from unittest.mock import patch

from contract_evidence.evaluations.evaluation import inference_coverage
from contract_evidence.evaluations.report_evaluation import evaluate_reports
from contract_evidence.runtime.workflow import JOINT_LABELS
from tests.baselines.test_direct_baseline import ByteTokenizer, FixedTokenizer, sample


def finding(category='SWC-104', **changes):
    value = dict(category=category, evidence=['S1'], location=['S1'],
                 reason='The return value of to.call is not checked. 未检查返回值。')
    value.update(changes)
    return value


class Responses:
    def __init__(self, tokenizer, value=None, mutate=None, before=None):
        self.tokenizer = tokenizer
        self.value = {'findings': [finding()]} if value is None else value
        self.mutate, self.before = mutate, before
        self.requests = []

    def __call__(self, url, payload, timeout):
        if self.before:
            self.before(url, payload, timeout)
        self.requests.append(copy.deepcopy(payload))
        count = self.tokenizer.count(payload['messages'])
        result = dict(model=payload['model'], usage=dict(prompt_tokens=count,
            completion_tokens=37, total_tokens=count + 37), choices=[dict(
            finish_reason='stop', message=dict(content=json.dumps(self.value, ensure_ascii=False)))])
        if self.mutate:
            self.mutate(result)
        return result


class DirectReportTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.baselines.direct_report'),
                             'The complete source-only report entry point is missing')
        from contract_evidence.baselines.direct_report import analyze_direct_report, project_direct_report
        self.analyze, self.project = analyze_direct_report, project_direct_report

    def run_direct(self, record=None, tokenizer=None, transport=None, **kwargs):
        tokenizer = tokenizer or ByteTokenizer()
        return self.analyze(sample() if record is None else record, tokenizer,
            'fixed-14B', 'http://unused/v1', transport=transport or Responses(tokenizer), **kwargs)

    def test_unsorted_label_scope_has_canonical_new_schema_and_replays(self):
        labels = {'SWC-106': 'Selfdestruct', 'SWC-104': 'Unchecked', 'no_target': 'None'}
        row = self.run_direct(labels=labels)
        self.assertEqual(row['status'], 'ok')
        enum = row['response_format']['json_schema']['schema']['properties']['findings']['items']['properties']['category']['enum']
        self.assertEqual(enum, ['SWC-104', 'SWC-106'])
        self.assertEqual(self.project(row)['findings'][0]['category'], 'SWC-104')

    def test_historical_schema_enum_order_replays_without_relaxing_its_domain(self):
        from contract_evidence.common.schema import digest
        labels = {'SWC-104': 'Unchecked', 'SWC-106': 'Selfdestruct', 'no_target': 'None'}
        row = self.run_direct(labels=labels)
        def with_order(order):
            historical = copy.deepcopy(row)
            properties = historical['response_format']['json_schema']['schema']['properties']['findings']['items']['properties']
            properties['category']['enum'] = order
            payload = dict(model=historical['model'], messages=historical['messages'],
                max_tokens=historical['output_limit'], temperature=0, response_format=historical['response_format'])
            historical['request_sha256'] = digest(payload)
            historical['ledger'][0].update(response_format=copy.deepcopy(historical['response_format']),
                request_sha256=historical['request_sha256'])
            historical.pop('temperature', None)
            historical['ledger'][0].pop('temperature', None)
            return historical
        self.assertEqual(self.project(with_order(['SWC-106', 'SWC-104']))['findings'], row['findings'])
        for order in (['SWC-104'], ['SWC-104', 'SWC-104'], ['SWC-104', 'SWC-105'],
                      ['SWC-104', 'SWC-106', 'no_target']):
            with self.subTest(order=order), self.assertRaises(ValueError):
                self.project(with_order(order))

    def test_multiple_and_identical_findings_keep_independent_ids_and_score_complete_report(self):
        tokenizer = ByteTokenizer()
        values = [finding(), finding('SWC-107'), finding()]
        row = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer, {'findings': values}))
        self.assertEqual(row['status'], 'ok')
        self.assertIsNone(row['prediction'])
        self.assertEqual(row['findings'], [dict(id=f'D{i}', **v) for i, v in enumerate(values, 1)])
        projected = self.project(row)
        score = evaluate_reports([dict(id=sample()['id'], truth_labels=['SWC-104', 'SWC-107'])],
                                 [projected], JOINT_LABELS)
        self.assertEqual(score['contract_metrics']['counts'], dict(TP=1, FP=0, FN=0))
        self.assertEqual(score['per_sample'][0]['raw_findings'], 3)
        self.assertEqual(score['standard_metrics']['per_class']['SWC-104']['predicted'], 1)
        projected['findings'][0]['reason'] = 'changed'
        self.assertEqual(row['findings'][0]['reason'], values[0]['reason'])

    def test_empty_report_is_successful_but_not_a_safety_proof(self):
        tokenizer = ByteTokenizer()
        row = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer, {'findings': []}))
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['findings'], [])
        self.assertIsNone(row['prediction'])
        score = evaluate_reports([dict(id=sample()['id'], truth='SWC-104')],
                                 [self.project(row)], JOINT_LABELS)
        self.assertEqual(score['contract_metrics']['counts'], dict(TP=0, FP=0, FN=1))

    def test_complete_sources_and_only_shared_policy_enter_payload(self):
        tokenizer = ByteTokenizer()
        remote = Responses(tokenizer)
        original = sample()
        with (patch('contract_evidence.collection.candidates.align_candidates', side_effect=AssertionError('alignment')),
              patch('contract_evidence.source.context.build_shared_context', side_effect=AssertionError('context'))):
            row = self.run_direct(original, tokenizer, remote)
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(len(remote.requests), 1)
        payload = remote.requests[0]
        prompt = json.loads(payload['messages'][1]['content'])
        self.assertEqual(set(prompt), {'labels', 'report_policy', 'source_files'})
        self.assertEqual(prompt['source_files'], [
            dict(id='S1', file='source_1.sol', source=original['source']),
            dict(id='S2', file='source_2.sol', source=next(iter(original['dependencies'].values())))])
        wire = json.dumps(payload, ensure_ascii=False)
        for secret in ('SENTINEL', original['id'], original['filename'], *original['dependencies']):
            self.assertNotIn(secret, wire)
        self.assertEqual(payload['temperature'], 0)
        self.assertEqual(payload['max_tokens'], 4096)
        self.assertEqual(row['upstream_cost'], {'calls': 0, 'usage': {'input_tokens': 0, 'output_tokens': 0}})
        self.assertEqual(original, sample())
        schema = payload['response_format']['json_schema']['schema']
        self.assertFalse(schema['additionalProperties'])
        items = schema['properties']['findings']['items']
        self.assertFalse(items['additionalProperties'])
        self.assertEqual(set(items['required']), {'category', 'evidence', 'location', 'reason'})
        self.assertNotIn('no_target', items['properties']['category']['enum'])
        self.assertEqual(items['properties']['location']['items']['enum'], ['S1', 'S2'])
        self.assertEqual(items['properties']['reason'], {'type': 'string', 'maxLength': 512})
        self.assertNotIn('maxItems', schema['properties']['findings'])

    def test_metadata_rename_and_dependency_order_do_not_change_request(self):
        original = sample()
        original['dependencies']['other.sol'] = 'contract Other {}'
        revised = copy.deepcopy(original)
        revised.update(id='changed', filename='other_label.sol', truth='new', truth_labels=['new'],
                       evidence=None, tool_runs={'arbitrary': True}, compiler_ast=['ignored'])
        revised['dependencies'] = {'renamed_a.sol': 'contract Other {}',
            'renamed_b.sol': next(iter(original['dependencies'].values()))}
        first, second = self.run_direct(original, dry_run=True), self.run_direct(revised, dry_run=True)
        for key in ('messages', 'request_sha256', 'source_material_sha256'):
            self.assertEqual(first[key], second[key])
        revised['source'] += '\n'
        self.assertNotEqual(first['source_material_sha256'],
                            self.run_direct(revised, dry_run=True)['source_material_sha256'])

    def test_capacity_boundary_keeps_complete_sources_and_zero_calls_when_too_large(self):
        for window, total, calls in ((150, 150, 1), (149, 150, 0), (150, 149, 0)):
            with self.subTest(window=window, total=total):
                tokenizer = FixedTokenizer(100)
                remote = Responses(tokenizer)
                row = self.run_direct(tokenizer=tokenizer, transport=remote,
                    context_window=window, total_budget=total, max_output_tokens=50)
                self.assertEqual(row['calls'], calls)
                self.assertEqual(len(remote.requests), calls)
                self.assertEqual(json.loads(row['messages'][1]['content'])['source_files'][0]['source'], sample()['source'])
                self.assertEqual(row['status'], 'ok' if calls else 'incomplete')
                self.assertEqual(row['all_calls_total_tokens'], 137 if calls else 0)
                self.assertEqual(row['budget']['charged_tokens'], 137 if calls else 0)

    def test_dry_run_exposes_schema_without_a_call(self):
        remote = Responses(ByteTokenizer())
        row = self.run_direct(transport=remote, dry_run=True)
        self.assertEqual(row['status'], 'prepared')
        self.assertEqual(row['calls'], 0)
        self.assertEqual(remote.requests, [])
        self.assertEqual(row['ledger'], [])
        self.assertEqual(self.project(row)['findings'], [])
        self.assertIn('json_schema', row['response_format'])

    def test_pending_is_published_before_transport_with_unknown_cost_and_reservation(self):
        published, tokenizer = [], FixedTokenizer(100)
        def before(url, payload, timeout):
            self.assertEqual(timeout, 1200)
            self.assertEqual(len(published), 1)
            row = published[0]
            self.assertEqual(row['calls'], 1)
            self.assertIsNone(row['usage'])
            self.assertIsNone(row['all_calls_total_tokens'])
            self.assertEqual(row['findings'], [])
            entry = row['ledger'][0]
            self.assertEqual(entry['status'], 'pending')
            self.assertEqual(entry['reservation'], 4196)
            self.assertEqual(entry['messages'], payload['messages'])
            self.assertEqual(entry['response_format'], payload['response_format'])
            self.assertEqual(entry['api_base'], url)
            self.assertNotIn('response', entry)
        row = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer, before=before),
                              on_progress=published.append)
        self.assertEqual(row['usage'], dict(input_tokens=100, output_tokens=37))
        self.assertEqual(row['budget']['charged_tokens'], 137)
        self.assertEqual(published[0]['ledger'][0]['status'], 'pending')
        self.assertEqual(published[-1]['ledger'][0]['status'], 'ok')

    def test_failed_pending_publication_prevents_transport(self):
        remote = Responses(ByteTokenizer())
        def fail(row):
            raise OSError('disk full')
        with self.assertRaisesRegex(OSError, 'disk full'):
            self.run_direct(transport=remote, on_progress=fail)
        self.assertEqual(remote.requests, [])

    def test_unknown_usage_and_transport_failures_preserve_one_charged_attempt(self):
        for response in (None, {}, {'usage': []}, {'usage': {'prompt_tokens': True, 'completion_tokens': 1}}):
            with self.subTest(response=response):
                seen = []
                def remote(url, payload, timeout):
                    seen.append(payload)
                    if response is None:
                        raise RuntimeError('transport closed after sending')
                    return response
                row = self.run_direct(transport=remote)
                self.assertEqual(row['status'], 'failed')
                self.assertEqual(len(seen), 1)
                self.assertEqual(row['calls'], 1)
                self.assertIsNone(row['usage'])
                self.assertIsNone(row['all_calls_total_tokens'])
                self.assertEqual(row['budget']['charged_tokens'], row['input_tokens'] + 4096)
                self.assertEqual(row['ledger'][0]['status'], 'failed')
                self.assertEqual(self.project(row)['findings'], [])

    def test_rejected_server_response_retains_actual_usage_and_raw_content(self):
        mutations = [lambda r: r.update(model='wrong'),
            lambda r: r['usage'].update(prompt_tokens=r['usage']['prompt_tokens'] + 1),
            lambda r: r['usage'].update(completion_tokens=4097),
            lambda r: r['usage'].update(total_tokens=-1),
            lambda r: r['choices'][0].update(finish_reason='length'),
            lambda r: r['choices'].append(copy.deepcopy(r['choices'][0])),
            lambda r: r['choices'][0]['message'].update(content=None),
            lambda r: r['choices'][0]['message'].update(content='{"findings":[],"findings":[]}')]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                tokenizer = ByteTokenizer()
                remote = Responses(tokenizer, mutate=mutate)
                row = self.run_direct(tokenizer=tokenizer, transport=remote)
                self.assertEqual(row['status'], 'failed')
                self.assertEqual(row['findings'], [])
                self.assertIsNotNone(row['usage'])
                self.assertEqual(row['usage']['output_tokens'], row['ledger'][0]['response']['usage']['completion_tokens'])
                self.assertEqual(row['budget']['charged_tokens'], sum(row['usage'].values()))
                self.assertEqual(len(remote.requests), 1)

    def test_truncation_counts_as_model_inference_but_no_accepted_findings(self):
        tokenizer = ByteTokenizer()
        row = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer,
            mutate=lambda r: r['choices'][0].update(finish_reason='length')))
        self.assertEqual(inference_coverage([row], 'fixed-14B')['validated_response_samples'], 1)
        self.assertEqual(self.project(row)['findings'], [])

    def test_schema_violations_reject_entire_report_without_repair(self):
        invalid = [finding(category='no_target'), finding(category=None), finding(category='unknown'),
            finding(evidence=[]), finding(evidence=['S9']), finding(evidence=['S1', 'S1']),
            finding(location=[]), finding(location=['S2']), finding(location=['S1:3']),
            finding(location=['S1', 'S1']), finding(reason=None), finding(reason='x' * 513),
            finding(extra=True), {k: v for k, v in finding().items() if k != 'reason'}]
        values = [{'findings': [finding(), f]} for f in invalid]
        values += [{'findings': None}, {'findings': [], 'safe': True}, [], {'findings': [None]}]
        for value in values:
            with self.subTest(value=value):
                tokenizer = ByteTokenizer()
                remote = Responses(tokenizer, value)
                row = self.run_direct(tokenizer=tokenizer, transport=remote)
                self.assertEqual(row['status'], 'failed')
                self.assertEqual(row['findings'], [])
                self.assertEqual(row['usage']['output_tokens'], 37)
                self.assertEqual(len(remote.requests), 1)

    def test_no_category_count_cap_and_unicode_reason_boundary(self):
        tokenizer = ByteTokenizer()
        values = [finding(reason='好' * 512, evidence=['S2'], location=['S2'])] * 12
        row = self.run_direct(tokenizer=tokenizer, transport=Responses(tokenizer, {'findings': values}))
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(len(row['findings']), 12)
        self.assertEqual(row['findings'][-1]['id'], 'D12')

    def test_projection_rejects_forged_findings_and_unaccepted_raw_response(self):
        original = self.run_direct()
        changes = [lambda r: r['findings'][0].update(category='SWC-107'),
            lambda r: r['findings'][0].update(id='D2'),
            lambda r: r['findings'][0].update(reason='forged'),
            lambda r: r['findings'].clear(),
            lambda r: r['ledger'][0].update(status='failed'),
            lambda r: r['ledger'][0]['response'].update(model='wrong'),
            lambda r: r.update(labels_sha256='wrong'),
            lambda r: r.update(source_material_sha256='wrong'),
            lambda r: r.update(request_sha256='wrong'),
            lambda r: r.update(usage=None),
            lambda r: r.update(status='failed')]
        for change in changes:
            with self.subTest(change=change):
                row = copy.deepcopy(original)
                change(row)
                with self.assertRaises(ValueError):
                    self.project(row)

    def test_projection_accepts_empty_runner_exception_wrapper_without_faking_usage(self):
        for calls, usage in ((0, {'input_tokens': 0, 'output_tokens': 0}), (1, None)):
            row = dict(id='broken', status='failed', execution_state='terminal', findings=[],
                       calls=calls, usage=usage, reason='preparation or callback failure', ledger=[])
            projected = self.project(row)
            self.assertEqual(projected['findings'], [])
            self.assertEqual(projected['usage'], usage)
            self.assertEqual(projected['calls'], calls)

    def test_invalid_inputs_fail_before_transport(self):
        for changes in ({'source': ''}, {'dependencies': []}, {'dependencies': {'bad.sol': None}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.run_direct(record=dict(sample(), **changes), dry_run=True)
        for kwargs in ({'max_output_tokens': True}, {'total_budget': 0}, {'context_window': 0},
                       {'timeout': float('inf')}, {'timeout': float('nan')}, {'dry_run': 1},
                       {'labels': {'no_target': 'nothing'}}, {'on_progress': 'bad'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.run_direct(**kwargs)
        for count in (-1, True, 1.5):
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.run_direct(tokenizer=FixedTokenizer(count), dry_run=True)

    @unittest.skipUnless(importlib.util.find_spec('vllm'), 'Optional deployed vLLM dependency')
    def test_schema_is_accepted_by_deployed_structured_output_backend(self):
        from vllm.sampling_params import SamplingParams, StructuredOutputsParams
        from vllm.v1.structured_output.backend_xgrammar import validate_xgrammar_grammar
        row = self.run_direct(dry_run=True)
        validate_xgrammar_grammar(SamplingParams(structured_outputs=StructuredOutputsParams(
            json=row['response_format']['json_schema']['schema'])))


if __name__ == '__main__':
    unittest.main()
