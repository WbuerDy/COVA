"""Full-method evidence must reach inference, with reversible source sharing."""
import copy
import importlib.util
import json
import unittest

from contract_evidence.common.schema import source_digest
from tests.runtime.test_workflow import TestTokenizer


LABELS = {'SWC-104': 'Unchecked call return', 'SWC-107': 'Reentrancy',
          'no_target': 'No target found in the analyzed scope'}


def protected_record():
    source = '''library L {
 /// @pre amount must be positive
 function twice(uint amount) internal pure returns(uint) {
  require(amount < 100); return amount * 2;
 }
}
contract V {
 uint balance; bool locked;
 modifier lock() { require(!locked); locked = true; _; locked = false; }
 function deposit(uint n) public { balance = n; }
 function pay(address to) public lock {
  uint n = L.twice(balance); (bool ok,) = to.call(""); require(ok); balance = n;
 }
}'''
    return dict(id='protected', filename='Vault.sol', source=source,
        evidence=[dict(id='raw-report', source='slither', category='SWC-107',
                       snapshot_id=source_digest(source), function='pay', quotes=['to.call("")'],
                       description='Analyzer reports a call before balance update', tool_run_id='run')],
        tool_runs=[dict(id='run', tool='slither', status='ok', supports=None,
                        scope=dict(files=['Vault.sol']))],
        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))


class FullResponses:
    def __init__(self):
        self.requests = []

    def __call__(self, url, payload, timeout):
        self.requests.append(copy.deepcopy(payload))
        data = json.loads(payload['messages'][-1]['content'])
        if data['phase'] == 'verify':
            value = dict(checks={c['id']: dict(verdict='refuted', reason='The lock precedes the call',
                evidence=['S1']) for c in data['candidates']}, requests=[])
        else:
            value = dict(label='no_target', evidence=['S1'], location=[])
        return dict(model=payload['model'], usage=dict(
            prompt_tokens=TestTokenizer().count(payload['messages']), completion_tokens=40),
            choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])


class FullMethodTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec('vllm'), 'Optional deployed vLLM dependency')
    def test_full_schema_is_accepted_by_deployed_structured_output_backend(self):
        from vllm.sampling_params import SamplingParams, StructuredOutputsParams
        from vllm.v1.structured_output.backend_xgrammar import validate_xgrammar_grammar
        transport = FullResponses()
        result = self.run_full(transport=transport)
        self.assertEqual(result['status'], 'ok')
        for request in transport.requests:
            schema = request['response_format']['json_schema']['schema']
            validate_xgrammar_grammar(SamplingParams(structured_outputs=StructuredOutputsParams(json=schema)))

    def full_module(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.source.full_method'),
                             'The full evidence projection is not implemented')
        from contract_evidence.source import full_method
        return full_method

    def run_full(self, record=None, **overrides):
        self.full_module()
        from contract_evidence.runtime.workflow import analyze
        options = dict(record=record or protected_record(), tokenizer=TestTokenizer(), model='test',
            api_base='http://unused', total_budget=1000000, context_window=400000,
            max_output_tokens=4096, labels=LABELS, taxonomy_review=True,
            full_method=True, transport=FullResponses())
        options.update(overrides)
        return analyze(**options)

    def test_every_phase_retains_scoped_guards_library_conditions_state_and_tool_status(self):
        module = self.full_module()
        record = protected_record()
        record['tool_runs'][0]['status'] = 'timeout'
        transport = FullResponses()
        result = self.run_full(record, transport=transport)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['reason'], 'opaque_evidence_gap')
        self.assertIsNone(result['prediction'])
        self.assertGreaterEqual(len(transport.requests), 2)
        for request in transport.requests:
            data = json.loads(request['messages'][-1]['content'])
            evidence = module.expand_view(data, result['full_method_audit'])
            self.assertEqual(evidence['tool_runs'][0]['status'], 'timeout')
            self.assertIsNone(evidence['tool_runs'][0]['supports'])
            report = next(r for r in evidence['risk_evidence'] if r['id'] == 'raw-report')
            self.assertEqual(report['claim'], 'Analyzer reports a call before balance update')
            self.assertEqual(report['tool_run_id'], 'run')
            context = evidence['context']
            self.assertEqual(context, result['shared_context'])
            application = next(g for g in context['guards'] if g['kind'] == 'modifier_application')
            self.assertEqual(application['name'], 'lock')
            self.assertEqual(application['application_order'], 0)
            self.assertEqual(application['applicability'], 'not_proven')
            self.assertEqual(application['alternatives'][0]['segments'][0]['phase'], 'before_placeholder')
            summary = context['summaries'][0]
            self.assertEqual(summary['preconditions'][0]['status'], 'assumption_not_verified')
            self.assertTrue(summary['checks'])
            self.assertTrue(summary['conditional_effects'])
            for candidate in data['candidates']:
                if candidate.get('origin') == 'source_review':
                    aliases = {v: k for k, v in result['full_method_audit']['canonical_ids'].items()}
                    self.assertIn(aliases[application['id']], module.allowed_evidence(data)[candidate['id']])
                    self.assertIn(aliases[summary['id']], module.allowed_evidence(data)[candidate['id']])
            relation = next(r for r in context['state_relations']
                            if r['kind'] == 'state_dependency' and r['state']['name'] == 'balance')
            self.assertTrue(relation['readers'])
            self.assertTrue(relation['writers'])
            self.assertTrue(any(row['observation'] == 'reported'
                                for rows in evidence['tool_matrix'].values() for row in rows))
            self.assertEqual(data['source_files'][0]['source'], record['source'])
            self.assertEqual(request['messages'][-1]['content'].count(json.dumps(record['source'])[1:-1]), 1)

    def test_timeout_blocks_no_target_after_all_candidates_are_refuted(self):
        for status in ('timeout', 'ok'):
            with self.subTest(tool_status=status):
                record = protected_record()
                record['tool_runs'][0]['status'] = status
                transport = FullResponses()
                result = self.run_full(record, transport=transport)
                self.assertEqual([json.loads(request['messages'][-1]['content'])['phase']
                                  for request in transport.requests], ['verify', 'classify'])
                self.assertTrue(result['checks'])
                self.assertTrue(all(check['verdict'] == 'refuted' for check in result['checks']))
                self.assertEqual(result['tool_runs'][0]['status'], status)
                if status == 'timeout':
                    self.assertEqual(result['status'], 'incomplete')
                    self.assertEqual(result['reason'], 'opaque_evidence_gap')
                    self.assertIsNone(result['prediction'])
                else:
                    self.assertEqual(result['status'], 'ok', result.get('reason'))
                    self.assertEqual(result['prediction']['label'], 'no_target')

    def test_no_alerts_and_unlocated_reports_still_make_real_workflow_calls(self):
        for evidence in ([], [dict(id='stale', source='s', category='SWC-104',
                                  snapshot_id='outdated', quotes=['to.call("")'])]):
            record = protected_record()
            record.update(evidence=evidence, truth='NEVER_SEND_THIS_TRUTH')
            transport = FullResponses()
            result = self.run_full(record, transport=transport)
            self.assertEqual(result['status'], 'ok', result.get('reason'))
            self.assertGreaterEqual(result['calls'], 2)
            self.assertTrue(any(c.get('origin') == 'source_review' for c in result['candidates']))
            self.assertNotIn('NEVER_SEND_THIS_TRUTH', json.dumps(transport.requests))

    def test_native_taxonomy_keeps_original_unmapped_alerts_and_bindings(self):
        module = self.full_module()
        record = protected_record()
        record['evidence'][0]['category'] = 'SWC-104'
        labels = {'solidifi_unchecked_send': 'Unchecked send',
                  'solidifi_unhandled_exceptions': 'Unhandled exceptions', 'no_target': 'No target'}
        transport = FullResponses()
        result = self.run_full(record, labels=labels, transport=transport)
        self.assertEqual(result['status'], 'ok', result.get('reason'))
        view = json.loads(transport.requests[0]['messages'][-1]['content'])
        evidence = module.expand_view(view, result['full_method_audit'])
        self.assertEqual(evidence['risk_evidence'][0]['category'], 'SWC-104')
        self.assertEqual(evidence['original_candidates'][0]['record_ids'], ['raw-report'])
        self.assertEqual({c['category'] for c in result['candidates']}, set(labels) - {'no_target'})
        self.assertTrue(evidence['taxonomy_mapping']['unmapped_report_ids'])

    def test_projection_round_trip_keeps_duplicate_sparse_and_cross_file_references(self):
        module = self.full_module()
        source = 'a\nb\nc\nd\n'
        sources = [dict(id='S1', file='source_1.sol', source=source),
                   dict(id='S2', file='source_2.sol', source='甲\n乙\n')]
        metadata = dict(code=[dict(id='long-canonical-code-id', file='Main.sol', snapshot_id=source_digest(source),
            start=0, end=6, text='a\nb\nc\n', lines=[1, 2, 3])],
            facts=[dict(kind='unknown', source_refs=[dict(file='Main.sol', start=0, end=6,
                snapshot_id=source_digest(source), lines=[1, 1, 3]),
                dict(file='Helper.sol', start=0, end=2, quote='甲\n', lines=[1])])]*130,
            literal='$s0', alias_like_literal='E1', ordinary={'columns': ['user'], 'rows': [[1]]},
            ordered_numbers=[1, 2, 3, 4, 8, 8, 8, 8, 0, -2, -4, -6], negative_scalar=-23,
            booleans=[True, False])
        view, audit = module.project_metadata(metadata, sources, {'Main.sol': 'S1', 'Helper.sol': 'S2'})
        restored = module.expand_metadata(view, sources, audit)
        self.assertEqual(restored, metadata)
        self.assertLess(len(json.dumps(view)), len(json.dumps(metadata)) // 2)

    def test_large_shared_citation_sets_are_lossless_without_repetition_per_question(self):
        module = self.full_module()
        self.assertTrue(hasattr(module, 'compact_allowed_evidence'))
        allowed = {f'Q{i}': ['S1'] + [f'E{n}' for n in range(400)] for i in range(20)}
        view = module.compact_allowed_evidence(allowed)
        self.assertEqual(module.allowed_evidence(view), allowed)
        self.assertLess(len(json.dumps(view)), len(json.dumps(allowed)) // 5)

    def test_large_repeated_alert_indexes_use_lossless_columns(self):
        module = self.full_module()
        metadata = dict(reports=[dict(id=f'E{i + 1}', report_id=f'E{i + 1001}',
            source_refs=[i], name='uncertain_call', status='unknown',
            extra='only some rows' if i % 10 == 0 else None) for i in range(500)])
        packed = module._pack(metadata)
        self.assertEqual(module._unpack(packed), metadata)
        self.assertIn('$column_table', json.dumps(packed))
        self.assertLess(len(json.dumps(packed)), 5000)

    def test_column_defaults_and_repeats_preserve_boolean_and_number_types(self):
        module = self.full_module()
        from contract_evidence.common.schema import dumps
        metadata = dict(values=[True, 1, 1.0, True],
                        rows=[dict(value=value) for value in [True, 1, 1.0, True]])
        self.assertEqual(dumps(module._unpack(module._pack(metadata))), dumps(metadata))

    def test_source_derived_call_geometry_and_names_are_exact(self):
        module = self.full_module()
        source = 'add(x, mul(y, 3)); value; add("ignored )", x);'
        refs = [dict(file='Main.sol', start=0, end=17), dict(file='Main.sol', start=19, end=24),
                dict(file='Main.sol', start=26, end=45), dict(file='Main.sol', start=1, end=3)]
        metadata = dict(context=dict(state_relations=[], deferred_call_facts=[dict(id='c1', name='add',
            source_code_id='fn', source_refs=[refs[0]], page_id='P1', resolution='unresolved')]), refs=refs,
            facts=[dict(source_refs=refs)]*5)
        sources = [dict(id='S1', source=source)]
        packed, audit = module.project_metadata(metadata, sources, {'Main.sol':'S1'})
        self.assertEqual(module.expand_metadata(packed,sources,audit),metadata)
        self.assertIn('end_rule',json.dumps(packed))
        self.assertIn('$name_from_ref',json.dumps(packed))
        self.assertEqual({row.get('end_rule') for row in module._unpack(packed)['source_references']},
                         {'call','identifier',None})

    def test_indexed_matrix_preserves_report_order_and_duplicates(self):
        module = self.full_module()
        self.assertTrue(hasattr(module,'_matrix_from_runs'))
        from contract_evidence.collection.candidates import _observation
        candidate=dict(id='c',category='SWC-107',file='a.sol',record_ids=['r1','r2'])
        run=dict(id='t',tool='x',status='ok',supports=None,scope={})
        reports=[dict(id=i,tool_run_id='t',polarity='support') for i in ['r2','other','r1','r2']]
        metadata=dict(original_candidates=[candidate],tool_runs=[run],risk_evidence=reports)
        self.assertEqual(module._matrix_from_runs(metadata),{'c':[_observation(run,candidate,reports)]})

    def test_call_page_order_is_recoverable_from_model_visible_numeric_aliases(self):
        module = self.full_module()
        source='add(x);'
        calls=[dict(id=f'call-{i:03}',source_code_id=f'code-{i:03}',source_refs=[dict(file='Main.sol',start=0,end=6)],
                    name='add',resolution='unresolved',page_id='P'+str(i//32+1)) for i in range(64)]
        metadata=dict(context=dict(state_relations=[],deferred_call_facts=calls))
        sources=[dict(id='S1',source=source)]
        packed,audit=module.project_metadata(metadata,sources,{'Main.sol':'S1'})
        aliases={canonical:alias for alias,canonical in audit['canonical_ids'].items()}
        restored=module.expand_metadata(packed,sources,dict(audit,canonical_ids={}))
        self.assertEqual({row['id']:row['page_id'] for row in restored['context']['deferred_call_facts']},
                         {aliases[row['id']]:row['page_id'] for row in calls})

    def test_paired_source_hash_and_dependency_bytes_match_direct_arm(self):
        from contract_evidence.baselines.direct_baseline import source_material, source_material_sha256
        record = protected_record()
        record['dependencies'] = {'B.sol': 'contract B {}', 'A.sol': 'contract A {}'}
        result = self.run_full(record, dry_run=True)
        self.assertEqual(result['status'], 'prepared', result.get('reason'))
        self.assertEqual(result['source_material_sha256'], source_material_sha256(record))
        self.assertEqual(result['model_full_view']['source_files'], source_material(record))

    def test_full_method_refuses_source_first_and_preserves_context_budget_boundary(self):
        with self.assertRaises(ValueError):
            self.run_full(source_first=True)
        result = self.run_full(context_window=100)
        self.assertEqual(result['calls'], 0)
        self.assertEqual(result['status'], 'incomplete')
        self.assertIn('does_not_fit', result['reason'])

    def test_requested_metadata_page_is_consumed_and_carried_into_classification(self):
        module = self.full_module()
        record = protected_record()
        record['source'] = record['source'].replace('uint n = L.twice(balance);',
            'uint n = L.twice(balance); mystery(balance);')
        record['evidence'][0]['snapshot_id'] = source_digest(record['source'])
        record['evidence'].append(dict(record['evidence'][0], id='auxiliary', category='unknown',
                                      description='Auxiliary claim ' * 250))
        class PagedTokenizer(TestTokenizer):
            # A faithful bounded-token adapter with an intentionally costly
            # complete dictionary exercises pagination on a small fixture.
            def count(self, messages):
                data = json.loads(messages[-1]['content'])
                return 200000 if ('full_evidence' in data and 'metadata_coverage' not in data) else 1000
        seen = []
        def transport(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content']); seen.append(data)
            if data['phase'] == 'verify':
                page = next((p['id'] for p in data['available_expansions'] if p['kind'] == 'analyzer_claims'), None)
                value = dict(checks={c['id']: dict(evidence=['S1'], reason='Reviewing source and requested facts',
                    verdict='insufficient' if page else 'refuted') for c in data['candidates']},
                    requests=[page] if page else [])
            else:
                value = dict(label='no_target', evidence=['S1'], location=[])
            return dict(model='test', usage=dict(prompt_tokens=1000, completion_tokens=30),
                choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = self.run_full(record, tokenizer=PagedTokenizer(), context_window=50000, transport=transport)
        self.assertEqual(result['status'], 'incomplete', result.get('reason'))
        self.assertEqual(result['reason'], 'opaque_evidence_gap')
        self.assertIsNone(result['prediction'])
        self.assertGreater(result['semantic_alignment']['unresolved_gap_count'], 0)
        self.assertEqual([entry['phase'] for entry in result['ledger']], ['verify', 'supplement', 'classify'])
        initial = module.expand_view(seen[0], result['full_method_audit'])
        final = module.expand_view(seen[-1], result['full_method_audit'])
        self.assertNotIn('claim', next(r for r in initial['risk_evidence'] if r['id'] == 'auxiliary'))
        self.assertEqual(next(r for r in final['risk_evidence'] if r['id'] == 'auxiliary')['claim'],
                         'Auxiliary claim ' * 250)
        self.assertTrue(result['unread_metadata_page_ids'])
        every_page = [page['id'] for page in result['full_method_audit']['metadata_pages']]
        complete = module.render_view(result['model_full_view'], result['full_method_audit'], every_page)
        self.assertEqual(module.expand_view(complete, result['full_method_audit']),
                         result['full_method_audit']['complete_metadata'])
        for data in seen:
            self.assertEqual(data['source_files'][0]['source'], record['source'])
            self.assertTrue(module.expand_view(data, result['full_method_audit'])['context']['guards'])

    def test_unavailable_bound_withdrawal_modifier_cannot_be_refuted_by_model(self):
        record = protected_record()
        record['source'] = ('import "Owner.sol"; contract V { function pay(address payable to) public onlyOwner '
                            '{ to.transfer(address(this).balance); } }')
        record['evidence'][0].update(category='SWC-105', snapshot_id=source_digest(record['source']),
                                    quotes=['to.transfer(address(this).balance)'])
        transport = FullResponses()
        result = self.run_full(record, labels={'SWC-105': 'Unprotected withdrawal', 'no_target': 'No target'},
                               transport=transport)
        self.assertNotEqual(result['status'], 'ok')
        self.assertIsNone(result['prediction'])
        self.assertFalse(any(check['verdict'] == 'refuted' for check in result['checks']
                             if check['candidate_id'] in result['model_full_view']['insufficient_ids']))
        self.assertIn('Unresolved withdrawal modifier', result['reason'])

    def test_individually_fitting_pages_cannot_accumulate_past_final_window(self):
        record = protected_record()
        record['source'] = record['source'].replace('uint n = L.twice(balance);',
            'uint n = L.twice(balance); mystery(balance);')
        record['evidence'][0]['snapshot_id'] = source_digest(record['source'])
        record['evidence'].append(dict(record['evidence'][0], id='aux', category='unknown', description='Auxiliary'))
        class CapacityTokenizer(TestTokenizer):
            def count(self, messages):
                data = json.loads(messages[-1]['content'])
                if not isinstance(data, dict): return 10
                coverage = data.get('metadata_coverage')
                return 10000 if coverage is None else 10 + 300 * len(coverage['included_page_ids'])
        tokenizer = CapacityTokenizer()
        seen = []
        def transport(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content']); seen.append(data)
            if data['phase'] == 'verify':
                page = next(iter(data['available_expansions']), None)
                value = dict(checks={c['id']: dict(evidence=['S1'], reason='Checking available source',
                    verdict='insufficient' if page else 'refuted') for c in data['candidates']},
                    requests=[page['id']] if page else [])
            else: value = dict(label='no_target', evidence=['S1'], location=[])
            return dict(model='test', usage=dict(prompt_tokens=tokenizer.count(payload['messages']), completion_tokens=30),
                choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = self.run_full(record, tokenizer=tokenizer, context_window=1400, max_output_tokens=256,
                               transport=transport)
        self.assertEqual(result['status'], 'incomplete', result.get('reason'))
        self.assertEqual(result['reason'], 'opaque_evidence_gap')
        self.assertIsNone(result['prediction'])
        self.assertGreater(result['semantic_alignment']['unresolved_gap_count'], 0)
        self.assertEqual(len(result['metadata_page_preflight']), 2)
        self.assertTrue(all(page['fits'] for page in result['metadata_page_preflight']))
        self.assertEqual(len(result['included_metadata_page_ids']), 1)
        self.assertTrue(all(len(data['metadata_coverage']['included_page_ids']) <= 1 for data in seen))
        self.assertTrue(all(entry['input_tokens'] + entry['output_limit'] <= 1400 for entry in result['ledger']))

    def test_repair_cannot_merge_two_requests_past_one_page_limit(self):
        record = protected_record()
        record['source'] = record['source'].replace('uint n = L.twice(balance);',
            'uint n = L.twice(balance); mystery(balance);')
        record['evidence'][0]['snapshot_id'] = source_digest(record['source'])
        record['evidence'].append(dict(record['evidence'][0], id='aux', category='unknown', description='Auxiliary'))
        class PagedTokenizer(TestTokenizer):
            def count(self, messages):
                data = json.loads(messages[-1]['content'])
                return 200000 if isinstance(data, dict) and 'full_evidence' in data and 'metadata_coverage' not in data else 1000
        seen = []
        def transport(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content']); seen.append(data)
            repaired = 'validation_feedback' in data
            value = dict(checks={c['id']: dict(evidence=[], verdict='insufficient',
                reason='' if not repaired and c == data['candidates'][-1] else 'Need the advertised detail')
                for c in data['candidates']}, requests=[data['available_expansions'][1 if repaired else 0]['id']])
            return dict(model='test', usage=dict(prompt_tokens=1000, completion_tokens=30),
                choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = self.run_full(record, tokenizer=PagedTokenizer(), context_window=50000, transport=transport)
        self.assertEqual(result.get('reason'), 'metadata_page_request_limit_exceeded')
        self.assertEqual(len(seen), 2)
        self.assertIsNone(result['prediction'])

    def test_bounded_reason_cannot_hide_json_escaping_or_multibyte_input_cost(self):
        for reason in ('Quoted "condition"', 'Backslash \\ detail', '权限检查'):
            def transport(url, payload, timeout):
                response = FullResponses()(url, payload, timeout)
                value = json.loads(response['choices'][0]['message']['content'])
                if 'checks' in value:
                    for check in value['checks'].values(): check['reason'] = reason
                    response['choices'][0]['message']['content'] = json.dumps(value)
                return response
            result = self.run_full(transport=transport, max_repairs=0)
            self.assertNotEqual(result['status'], 'ok')
            self.assertIsNone(result['prediction'])

    def test_reconciliation_retains_compact_candidate_citation_sets(self):
        module = self.full_module()
        seen = []
        def transport(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content']); seen.append(data)
            allowed = module.allowed_evidence(data)
            self.assertTrue(all('S1' in ids for ids in allowed.values()))
            if data['phase'] == 'classify':
                value = dict(label='SWC-107', evidence=['S1'], location=['S1'])
            else:
                value = dict(checks={c['id']: dict(verdict='refuted', evidence=['S1'],
                    reason='The complete lock protects this call') for c in data['candidates']}, requests=[])
                if data['phase'] == 'reconcile':
                    value['prediction'] = dict(label='no_target', evidence=['S1'], location=[])
            return dict(model='test', usage=dict(prompt_tokens=TestTokenizer().count(payload['messages']), completion_tokens=30),
                choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = self.run_full(transport=transport)
        self.assertEqual(result['status'], 'ok', result.get('reason'))
        self.assertEqual([data['phase'] for data in seen], ['verify', 'classify', 'reconcile'])
        self.assertEqual(result['prediction']['label'], 'no_target')


if __name__ == '__main__':
    unittest.main()
