"""End-to-end protocol and budget boundaries, without paid model calls."""
import copy
import importlib.util
import json
import unittest

from contract_evidence.common.schema import source_digest


class TestTokenizer:
    name = 'test-only-byte-tokenizer'
    fingerprint = 'test-only'

    def count(self, messages):
        return len(json.dumps(messages).encode())


def sample():
    source = 'contract V { uint balance; function pay(address to) public { to.call(""); balance = 0; } }'
    return dict(id='v', source=source, evidence=[dict(
        id='r', source='s', snapshot_id=source_digest(source), category='SWC-107',
        function='pay', quotes=['to.call("")'], description='call before balance update')],
        tool_runs=[dict(id='s', tool='slither', status='ok', supports=['SWC-107'],
                        scope=dict(files=['contract.sol']))],
        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))


class Responses:
    def __init__(self, mutate=None, verdict='supported'):
        self.requests = []
        self.mutate = mutate
        self.verdict = verdict

    def __call__(self, url, payload, timeout):
        self.requests.append(copy.deepcopy(payload))
        data = json.loads(payload['messages'][-1]['content'])
        if data['phase'] == 'verify':
            value = dict(checks=[dict(candidate_id=c['id'], verdict=self.verdict,
                        evidence=[c['record_ids'][0]], reason='Checked code and guards')
                        for c in data['candidates']], requests=[])
        else:
            value = dict(label='no_target' if self.verdict == 'refuted' else 'SWC-107',
                         evidence=['r'], location=[data['candidates'][0]['id']])
        response = dict(model=payload['model'], usage=dict(
            prompt_tokens=TestTokenizer().count(payload['messages']), completion_tokens=25),
            choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        if self.mutate:
            self.mutate(response, data)
        return response


class WorkflowTests(unittest.TestCase):
    def test_native_route_boundary_includes_reserved_output_and_is_in_pending_ledger(self):
        class FixedTokenizer(TestTokenizer):
            def count(self, messages):
                return 1000
        for capacity, expected in [(1256, 'http://native/v1'), (1255, 'http://extended/v1')]:
            with self.subTest(capacity=capacity):
                routes, pending = [], []
                def transport(url, payload, timeout):
                    routes.append(url)
                    response = Responses()(url, payload, timeout)
                    response['usage']['prompt_tokens'] = 1000
                    return response
                def progress(row):
                    if row['ledger'] and row['ledger'][-1]['status'] == 'pending':
                        pending.append(dict(row['ledger'][-1]))
                result = self.run_workflow(tokenizer=FixedTokenizer(), transport=transport,
                    api_base='http://extended/v1', native_api_base='http://native/v1',
                    native_context_window=capacity, max_output_tokens=256, on_progress=progress)
                self.assertEqual(result['status'], 'ok')
                self.assertEqual(routes, [expected, expected])
                self.assertEqual([r['api_base'] for r in pending], [expected, expected])
                self.assertEqual([r['endpoint_mode'] for r in pending],
                    ['native' if capacity == 1256 else 'extended'] * 2)
                self.assertEqual(result['usage'], dict(input_tokens=2000, output_tokens=50))
                self.assertEqual(result['budget']['charged_tokens'], 2050)

    def test_native_transport_failure_is_not_retried_on_extended_endpoint(self):
        routes = []
        def transport(url, payload, timeout):
            routes.append(url)
            raise OSError('Lost response; actual usage unknown')
        result = self.run_workflow(transport=transport, api_base='http://extended/v1',
            native_api_base='http://native/v1', native_context_window=30000, max_repairs=1)
        self.assertEqual(routes, ['http://native/v1'])
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result['calls'], 1)
        self.assertIsNone(result['usage'])
        self.assertEqual(result['ledger'][0]['api_base'], 'http://native/v1')

    def test_invalid_native_routing_configuration_makes_no_calls(self):
        for options in (dict(native_api_base=''), dict(native_api_base=123),
                        dict(native_api_base='http://native/v1', native_context_window=0),
                        dict(native_api_base='http://native/v1', native_context_window=True)):
            with self.subTest(options=options):
                transport = Responses()
                with self.assertRaises(ValueError):
                    self.run_workflow(transport=transport, **options)
                self.assertEqual(transport.requests, [])

    def test_unreviewed_expansion_request_never_becomes_no_target(self):
        record = sample()
        record['source'] = ('library L { function value() internal pure returns(uint) { return 1; } } '
                            'contract V { function pay(address to) public { uint n = L.value(); to.call(""); } }')
        record['evidence'][0]['snapshot_id'] = source_digest(record['source'])
        def mutate(response, data):
            if data['phase'] == 'verify':
                value = json.loads(response['choices'][0]['message']['content'])
                value['requests'] = [data['available_expansions'][0]['id']]
                response['choices'][0]['message']['content'] = json.dumps(value)
        for verdict in ('refuted', 'supported'):
            result = self.run_workflow(record=record, transport=Responses(mutate, verdict=verdict), max_rounds=0)
            self.assertEqual(result['status'], 'incomplete')
            self.assertIsNone(result['prediction'])
            self.assertEqual(result['calls'], 1)
            self.assertEqual(len(result['unreviewed_expansion_ids']), 1)

    def test_exhausted_supplement_budget_keeps_reserved_later_group(self):
        record = sample()
        record['source'] = ('library L { function value() internal pure returns(uint) { return 1; } } '
            'contract C { function a(address to) public { uint n = L.value(); to.call(""); } '
            'function b(address to) public { to.call(""); } }')
        record['evidence'] = [dict(record['evidence'][0], id='r'+name, function=name,
            category=category, snapshot_id=source_digest(record['source']))
            for name, category in [('a', 'SWC-107'), ('b', 'SWC-104')]]
        planned = self.run_workflow(record=record, dry_run=True, max_output_tokens=256)
        def respond(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content'])
            if data['phase'] == 'verify':
                c = data['candidates'][0]
                unknown = c['category'] == 'SWC-107'
                value = dict(checks={c['id']: dict(evidence=[c['record_ids'][0]],
                    reason='Need library body' if unknown else 'Unchecked return',
                    verdict='insufficient' if unknown else 'supported')},
                    requests=[data['available_expansions'][0]['id']] if unknown else [])
            else:
                c = next(c for c in data['candidates'] if c['category'] == 'SWC-104')
                value = dict(label='SWC-104', evidence=['rb'], location=[c['id']])
            return dict(model='test', usage=dict(prompt_tokens=TestTokenizer().count(payload['messages']),
                completion_tokens=25), choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = self.run_workflow(record=record, transport=respond, max_output_tokens=256,
                                   total_budget=planned['initial_reservation'])
        self.assertEqual(result['status'], 'ok')
        self.assertEqual([c['phase'] for c in result['ledger']], ['verify', 'verify', 'classify'])
        self.assertEqual(len(result['checks']), 2)
        self.assertEqual(len(result['unresolved_candidate_ids']), 1)
        self.assertLessEqual(result['budget']['charged_tokens'], planned['initial_reservation'])

    def test_unknown_early_group_does_not_block_later_supported_finding(self):
        record = sample()
        record['evidence'].append(dict(record['evidence'][0], id='r2', category='SWC-104'))
        seen = []
        def respond(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content'])
            seen.append(data)
            if data['phase'] == 'verify':
                value = dict(checks={c['id']: dict(evidence=[c['record_ids'][0]],
                    reason='Return ignored' if c['category'] == 'SWC-104' else 'Missing caller constraints',
                    verdict='supported' if c['category'] == 'SWC-104' else 'insufficient')
                    for c in data['candidates']}, requests=[])
            else:
                c = next(c for c in data['candidates'] if c['category'] == 'SWC-104')
                value = dict(label='SWC-104', location=[c['id']], evidence=['r2'])
                if importlib.util.find_spec('jsonschema'):
                    import jsonschema
                    jsonschema.validate(value, payload['response_format']['json_schema']['schema'])
                    with self.assertRaises(jsonschema.ValidationError):
                        jsonschema.validate(dict(label='no_target', location=[], evidence=[]),
                                            payload['response_format']['json_schema']['schema'])
            return dict(model='test', usage=dict(prompt_tokens=TestTokenizer().count(payload['messages']),
                completion_tokens=25), choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = self.run_workflow(record=record, transport=respond, max_output_tokens=256)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['prediction']['label'], 'SWC-104')
        self.assertEqual([c['phase'] for c in result['ledger']], ['verify', 'verify', 'classify'])
        unknown = next(c for c in result['checks'] if c['verdict'] == 'insufficient')
        self.assertEqual(result['unresolved_candidate_ids'], [unknown['candidate_id']])

    def run_workflow(self, record=None, transport=None, **kwargs):
        from contract_evidence.runtime.workflow import analyze
        options = dict(record=record or sample(), tokenizer=TestTokenizer(), model='test',
                       api_base='http://unused', total_budget=100000, context_window=30000,
                       max_output_tokens=1000, transport=transport or Responses(), max_repairs=0)
        options.update(kwargs)
        return analyze(**options)

    def test_joint_verification_then_one_final_label_with_all_costs(self):
        transport = Responses()
        result = self.run_workflow(transport=transport)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['prediction']['label'], 'SWC-107')
        self.assertEqual(result['calls'], 2)
        self.assertEqual([c['phase'] for c in result['ledger']], ['verify', 'classify'])
        self.assertEqual(result['usage']['output_tokens'], 50)
        self.assertNotIn('truth', ''.join(m['content'] for p in transport.requests for m in p['messages']))

    def test_refuted_candidate_can_classify_as_no_target(self):
        result = self.run_workflow(transport=Responses(verdict='refuted'))
        self.assertEqual(result['prediction']['label'], 'no_target')

    def test_insufficient_evidence_does_not_force_classification(self):
        transport = Responses(verdict='insufficient')
        result = self.run_workflow(transport=transport)
        self.assertEqual(result['status'], 'incomplete')
        self.assertIsNone(result['prediction'])
        self.assertEqual(result['calls'], 1)

    def test_missing_candidate_verdict_and_forged_evidence_fail(self):
        for value in (dict(checks=[], requests=[]), dict(checks=[dict(
                candidate_id='fake', verdict='supported', evidence=['r'], reason='fake')], requests=[])):
            def mutate(response, data):
                response['choices'][0]['message']['content'] = json.dumps(value)
            result = self.run_workflow(transport=Responses(mutate))
            self.assertEqual(result['status'], 'failed')
            self.assertIsNone(result['prediction'])
            self.assertEqual(result['calls'], 1)

    def test_unknown_usage_stops_and_is_not_recorded_as_zero(self):
        def mutate(response, data):
            response.pop('usage')
        result = self.run_workflow(transport=Responses(mutate))
        self.assertEqual(result['status'], 'failed')
        self.assertIsNone(result['usage'])
        self.assertEqual(result['calls'], 1)
        self.assertGreater(result['budget']['charged_tokens'], 0)

    def test_small_budget_and_context_make_no_calls(self):
        for options in (dict(total_budget=5), dict(context_window=5)):
            result = self.run_workflow(**options)
            self.assertEqual(result['status'], 'incomplete')
            self.assertEqual(result['calls'], 0)
            self.assertIsNone(result['prediction'])

    def test_upstream_cost_is_in_total_and_unknown_blocks_calls(self):
        record = sample()
        record['upstream_cost']['usage']['input_tokens'] = 99999
        result = self.run_workflow(record=record)
        self.assertEqual(result['calls'], 0)
        record.pop('upstream_cost')
        result = self.run_workflow(record=record)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['calls'], 0)
        self.assertIsNone(result['all_calls_total_tokens'])

    def test_dry_run_never_calls_model_and_contains_group_plan(self):
        result = self.run_workflow(dry_run=True)
        self.assertEqual(result['status'], 'prepared')
        self.assertEqual(result['calls'], 0)
        self.assertGreater(result['planned_calls'], 0)

    def test_final_reservation_survives_first_call(self):
        from contract_evidence.runtime.workflow import TokenBudget
        budget = TokenBudget(100, 100)
        self.assertFalse(budget.can_call(50, 20, reserve=31))
        self.assertTrue(budget.can_call(50, 20, reserve=30))
        budget.start('verify', [], 50, 20)
        budget.finish(dict(input_tokens=50, output_tokens=10))
        self.assertEqual(budget.charged, 60)
        self.assertTrue(budget.can_call(30, 10))
        self.assertFalse(budget.can_call(30, 11))

    def test_pending_callback_is_written_before_request(self):
        seen = []
        transport = Responses()
        def progress(result):
            seen.append((result['calls'], result['ledger'][-1]['status'] if result['ledger'] else 'empty',
                         len(transport.requests)))
        self.run_workflow(transport=transport, on_progress=progress)
        self.assertIn((1, 'pending', 0), seen)
        self.assertIn((2, 'pending', 1), seen)

    def test_pending_ledger_includes_complete_request_identity_before_transport(self):
        seen = []
        def progress(result):
            if result['ledger'] and result['ledger'][-1]['status'] == 'pending':
                seen.append(result['ledger'][-1])
        result = self.run_workflow(on_progress=progress)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(row.get('request_sha256') and row.get('response_format') for row in seen))

    def test_ungrounded_candidate_cannot_be_declared_safe(self):
        record = sample()
        record['evidence'][0]['snapshot_id'] = 'stale'
        result = self.run_workflow(record=record, transport=Responses(verdict='refuted'))
        self.assertEqual(result['status'], 'incomplete')
        self.assertIsNone(result['prediction'])

    def test_no_candidate_requires_actual_known_source_scope(self):
        for scope in (None, dict(files=[]), dict(files=['missing.sol'])):
            record = sample()
            record['evidence'] = []
            record['tool_runs'][0]['scope'] = scope
            result = self.run_workflow(record=record)
            self.assertEqual(result['status'], 'incomplete')
            self.assertEqual(result['calls'], 0)
        record['tool_runs'][0].update(supports=['unrelated-category'], scope=dict(files=['contract.sol']))
        self.assertEqual(self.run_workflow(record=record)['calls'], 0)

    def test_output_capacity_splits_many_candidates(self):
        record = sample()
        record['evidence'] = [dict(record['evidence'][0], id='r'+str(i)) for i in range(20)]
        result = self.run_workflow(record=record, dry_run=True, total_budget=1000000,
                                   context_window=200000, max_output_tokens=1024)
        self.assertEqual(result['status'], 'prepared')
        self.assertGreater(len(result['groups']), 1)

    def test_final_stateless_request_has_claims_and_verification_reasons(self):
        transport = Responses()
        self.run_workflow(transport=transport)
        final = json.loads(transport.requests[-1]['messages'][-1]['content'])
        self.assertEqual(final['checks'][0]['reason'], 'Checked code and guards')
        self.assertEqual(final['risk_evidence'][0]['claim'], 'call before balance update')
        self.assertIn('to.call', json.dumps(final['source_excerpts']))

    def test_shared_risk_excerpts_are_not_repeated_per_report(self):
        record = sample()
        record['evidence'].append(dict(record['evidence'][0], id='r2'))
        transport = Responses()
        result = self.run_workflow(record=record, transport=transport)
        self.assertEqual(result['status'], 'ok')
        final = json.loads(transport.requests[-1]['messages'][-1]['content'])
        pointers = final['source_excerpts']
        identities = [(p['file'], p['start'], p['end']) for p in pointers]
        self.assertEqual(len(identities), len(set(identities)))
        first = json.loads(transport.requests[0]['messages'][-1]['content'])
        self.assertNotIn('quote', first['risk_evidence'][0]['source_pointers'][0])

    def test_local_model_requests_are_json_constrained(self):
        transport = Responses()
        self.run_workflow(transport=transport)
        for request in transport.requests:
            self.assertEqual(request['response_format']['type'], 'json_schema')

    def test_supplement_rechecks_full_context_and_preserves_prior_cost(self):
        source = '''library L { function value(uint n) internal pure returns(uint) { return n + 1; } }
contract V { function pay(address to) public { uint n = L.value(3); to.call(""); } }'''
        record = sample()
        record['source'] = source
        record['evidence'][0].update(snapshot_id=source_digest(source))
        seen = []
        def mutate(response, data):
            seen.append(data)
            if len(seen) == 1:
                value = json.loads(response['choices'][0]['message']['content'])
                value['checks'][0]['verdict'] = 'insufficient'
                value['requests'] = [data['available_expansions'][0]['id']]
                response['choices'][0]['message']['content'] = json.dumps(value)
        result = self.run_workflow(record=record, transport=Responses(mutate))
        self.assertEqual(result['status'], 'ok')
        self.assertEqual([c['phase'] for c in result['ledger']], ['verify', 'supplement', 'classify'])
        self.assertEqual(result['usage']['output_tokens'], 75)
        self.assertTrue(any('return n + 1' in c['text'] for c in seen[1]['context']['code']))

    def test_one_bounded_protocol_repair_is_counted(self):
        calls = []
        def mutate(response, data):
            calls.append(data['phase'])
            if len(calls) == 1:
                response['choices'][0]['message']['content'] = json.dumps(dict(checks=[], requests=[]))
        result = self.run_workflow(transport=Responses(mutate), max_repairs=1)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual([c['phase'] for c in result['ledger']], ['verify', 'repair', 'classify'])
        self.assertEqual(result['usage']['output_tokens'], 75)
        self.assertIn('validation_error', result['ledger'][0])

    def test_contradiction_is_rechecked_from_source_not_flipped_by_code(self):
        seen = []
        def mutate(response, data):
            seen.append(data)
            if data['phase'] == 'verify':
                value = json.loads(response['choices'][0]['message']['content'])
                value['checks'][0].update(verdict='refuted', reason='External call before balance update')
                response['choices'][0]['message']['content'] = json.dumps(value)
            elif data['phase'] == 'reconcile':
                cid = data['candidates'][0]['id']
                value = dict(checks={cid:dict(evidence=['r'],reason='External call before balance update',verdict='supported')},
                             requests=[], prediction=dict(label='SWC-107', evidence=['r'], location=[cid]))
                response['choices'][0]['message']['content'] = json.dumps(value)
        result = self.run_workflow(transport=Responses(mutate), max_repairs=1)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual([c['phase'] for c in result['ledger']], ['verify', 'classify', 'reconcile'])
        self.assertIn('to.call', json.dumps(seen[-1]['context']['code']))
        self.assertEqual(result['checks'][0]['verdict'], 'supported')
        self.assertEqual(result['prediction']['label'], 'SWC-107')

    def test_unknown_usage_never_triggers_repair(self):
        def mutate(response, data):
            response.pop('usage')
        result = self.run_workflow(transport=Responses(mutate), max_repairs=1)
        self.assertEqual(result['calls'], 1)
        self.assertIsNone(result['usage'])

    def test_supplement_cannot_authorize_another_candidates_library(self):
        record = sample()
        source = ('library L { function value() internal pure returns(uint) { return 1; } } '
                  'contract C { function a(address to) public { uint n = L.value(); '
                  '(bool ok,) = to.call(""); require(ok); } '
                  'function b(address to) public { to.call(""); } }')
        record['source'] = source
        record['evidence'] = [dict(record['evidence'][0], id='r'+name, function=name,
                                  category='SWC-104', snapshot_id=source_digest(source)) for name in ('a', 'b')]
        seen, expansion = [], []
        def mutate(response, data):
            seen.append(data)
            if data['phase'] == 'classify':
                value = dict(label='no_target', evidence=[], location=[])
            else:
                by_report = {c['record_ids'][0]: c['id'] for c in data['candidates']}
                if len(seen) == 1:
                    expansion.append(data['available_expansions'][0]['id'])
                    value = dict(checks={
                        by_report['ra']: dict(evidence=['ra'], reason='Need helper body', verdict='insufficient'),
                        by_report['rb']: dict(evidence=['rb'], reason='Return ignored', verdict='supported')},
                        requests=expansion)
                else:
                    self.assertNotIn(expansion[0], data['allowed_evidence'][by_report['rb']])
                    value = dict(checks={
                        by_report['ra']: dict(evidence=['ra'], reason='Call return checked', verdict='refuted'),
                        by_report['rb']: dict(evidence=expansion, reason='Helper returns safely', verdict='refuted')},
                        requests=[])
            response['choices'][0]['message']['content'] = json.dumps(value)
        result = self.run_workflow(record=record, transport=Responses(mutate))
        self.assertEqual(result['status'], 'failed')
        self.assertIsNone(result['prediction'])
        self.assertEqual(result['calls'], 2)

    def test_large_reconciliation_is_rejected_before_an_undersized_call(self):
        record = sample()
        record['evidence'] = [dict(record['evidence'][0], id='r'+str(i)) for i in range(8)]
        def mutate(response, data):
            if data['phase'] == 'classify':
                response['choices'][0]['message']['content'] = json.dumps(
                    dict(label='no_target', evidence=[], location=[]))
        result = self.run_workflow(record=record, transport=Responses(mutate), max_repairs=1,
                                   total_budget=1000000, context_window=200000)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['reason'], 'reconciliation_output_capacity_exceeded')
        self.assertNotIn('reconcile', [c['phase'] for c in result['ledger']])


if __name__ == '__main__':
    unittest.main()
