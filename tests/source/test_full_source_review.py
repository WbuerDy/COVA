"""Full source, real inference routing and honest provenance for missing tool locations."""
import copy
import json
import unittest

from tests.runtime.test_workflow import sample, TestTokenizer

LABELS = {'SWC-104': 'Unchecked call return', 'SWC-107': 'Reentrancy', 'no_target': 'No target in scope'}


class SourceResponses:
    def __init__(self, insufficient=False):
        self.requests = []
        self.insufficient = insufficient

    def __call__(self, url, payload, timeout):
        self.requests.append(copy.deepcopy(payload))
        data = json.loads(payload['messages'][-1]['content'])
        if data['phase'] == 'verify':
            value = dict(checks={c['id']: dict(evidence=[data['allowed_evidence'][c['id']][0]],
                reason='Actual source requires review', verdict='insufficient' if self.insufficient else
                'supported' if c['category'] == 'SWC-104' else 'refuted') for c in data['candidates']}, requests=[])
        else:
            c = next(c for c in data['candidates'] if c['category'] == 'SWC-104')
            value = dict(label='SWC-104', evidence=[data['allowed_evidence'][c['id']][0]], location=[c['id']])
        return dict(model=payload['model'], usage=dict(prompt_tokens=TestTokenizer().count(payload['messages']),
                    completion_tokens=30), choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])


class FullSourceTests(unittest.TestCase):
    def test_forced_taxonomy_review_covers_native_classes_despite_grounded_alerts(self):
        labels = dict(LABELS, native_exception='Native benchmark exception category')
        result = self.run_review(sample(), labels=labels, taxonomy_review=True, dry_run=True)
        self.assertEqual(result['status'], 'prepared')
        self.assertEqual({c['category'] for c in result['candidates']},
                         {'SWC-104', 'SWC-107', 'native_exception'})
        self.assertEqual(len([c for c in result['candidates'] if c['alignment'] == 'aligned']), 1)

    def test_grounded_candidate_survives_unlocated_sibling_and_retains_evidence(self):
        record = sample()
        record['evidence'].append(dict(record['evidence'][0], id='unlocated', category='SWC-104',
                                      snapshot_id='stale'))
        transport = SourceResponses()
        result = self.run_review(record, transport)
        grounded = [c for c in result['candidates'] if c.get('alignment') == 'aligned']
        self.assertEqual(len(grounded), 1)
        self.assertEqual(grounded[0]['record_ids'], ['r'])
        self.assertEqual({c['category'] for c in result['candidates'] if c.get('origin') == 'source_review'},
                         {'SWC-104'})
        self.assertEqual(result['status'], 'ok')
        first = json.loads(transport.requests[0]['messages'][-1]['content'])
        self.assertIn('r', first['allowed_evidence'][grounded[0]['id']])
        self.assertTrue(all('unlocated' not in refs for refs in first['allowed_evidence'].values()))
        self.assertIn(record['source'], [c['text'] for c in first['context']['code']])

    def test_unlocated_same_category_gets_review_without_discarding_grounded_site(self):
        record = sample()
        record['evidence'].append(dict(record['evidence'][0], id='stale', snapshot_id='stale'))
        result = self.run_review(record)
        self.assertEqual(len([c for c in result['candidates'] if c.get('alignment') == 'aligned']), 1)
        self.assertEqual({c['category'] for c in result['candidates'] if c.get('origin') == 'source_review'},
                         {'SWC-104', 'SWC-107'})

    def run_review(self, record, transport=None, **overrides):
        from contract_evidence.runtime.workflow import analyze
        options = dict(record=record, tokenizer=TestTokenizer(), model='test', api_base='http://unused',
                       total_budget=200000, context_window=100000, max_output_tokens=1024,
                       labels=LABELS, full_source_fallback=True, transport=transport or SourceResponses())
        options.update(overrides)
        return analyze(**options)

    def test_empty_alerts_unknown_tool_scope_still_review_every_target(self):
        record = sample()
        record['evidence'] = []
        record['truth'] = 'SHOULD_NEVER_ENTER_PROMPT'
        record['tool_runs'][0].update(supports=None, scope=None)
        before = copy.deepcopy(record)
        transport = SourceResponses()
        result = self.run_review(record, transport)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['calls'], 2)
        self.assertEqual({c['category'] for c in result['candidates']}, {'SWC-104', 'SWC-107'})
        self.assertEqual(result['analysis_route'], 'full_source_review')
        self.assertEqual(result['risk_evidence'], [])
        self.assertEqual(record, before)
        self.assertIsNone(result['tool_runs'][0]['scope'])
        messages = ''.join(m['content'] for p in transport.requests for m in p['messages'])
        self.assertNotIn('SHOULD_NEVER_ENTER_PROMPT', messages)
        self.assertTrue(all(c['origin'] == 'source_review' and not c['record_ids'] for c in result['candidates']))

    def test_rejected_warning_kept_but_not_used_as_grounded_model_evidence(self):
        record = sample()
        record['evidence'][0]['snapshot_id'] = 'stale'
        transport = SourceResponses()
        result = self.run_review(record, transport)
        self.assertEqual(result['status'], 'ok')
        self.assertGreater(result['calls'], 0)
        self.assertEqual(result['risk_evidence'][0]['location_status'], 'rejected')
        self.assertEqual(result['original_candidates'][0]['alignment'], 'rejected')
        self.assertEqual(result['prediction']['label'], 'SWC-104')
        first = json.loads(transport.requests[0]['messages'][-1]['content'])
        self.assertTrue(all('r' not in refs for refs in first['allowed_evidence'].values()))

    def test_complete_files_and_real_unresolved_facts_survive_selection(self):
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.source.source_review import build_source_review
        from contract_evidence.source.context import select_context
        record = sample()
        record['source'] = 'import "./Missing.sol"; contract V { function pay(address to) public onlyOwner { to.call(""); } }'
        record['evidence'] = []
        record['dependencies'] = {'Helper.sol': 'library Helper { function f() internal pure returns(uint) { return 7; } }'}
        aligned = align_candidates(record)
        candidates, context = build_source_review(aligned, LABELS)
        selected = select_context(context, [candidates[0]['id']])
        self.assertEqual({r['file']: r['text'] for r in selected['code']},
                         {'contract.sol': record['source'], 'Helper.sol': record['dependencies']['Helper.sol']})
        scope = selected['source_review_scope']
        self.assertEqual(set(scope['files']), {'contract.sol', 'Helper.sol'})
        self.assertIn('unresolved_import', {g['kind'] for g in scope['unresolved_facts']})
        self.assertIn('unresolved_modifier', {g['kind'] for g in scope['unresolved_facts']})
        code_ids = {r['id'] for r in selected['code']}
        for gap in scope['unresolved_facts']:
            for ref in gap.get('source_refs', []):
                if ref.get('code_id'):
                    self.assertIn(ref['code_id'], code_ids)

    def test_insufficient_full_source_review_never_forces_safe_classification(self):
        record = sample()
        record['evidence'] = []
        result = self.run_review(record, SourceResponses(insufficient=True))
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['calls'], 1)
        self.assertIsNone(result['prediction'])

    def test_grounded_candidates_keep_existing_route_when_fallback_enabled(self):
        from tests.runtime.test_workflow import Responses
        result = self.run_review(sample(), Responses())
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['analysis_route'], 'static_candidates')
        self.assertEqual(len(result['candidates']), 1)

    def test_unmapped_tool_rule_becomes_taxonomy_review_not_a_fabricated_target(self):
        record = sample()
        record['evidence'][0].update(category='unknown', description='UNMAPPED_STYLE_RULE_NOT_A_TARGET')
        transport = SourceResponses()
        result = self.run_review(record, transport)
        self.assertEqual(result['analysis_route'], 'full_source_review')
        self.assertEqual({c['category'] for c in result['candidates']}, {'SWC-104', 'SWC-107'})
        self.assertEqual(result['risk_evidence'][0]['claim'], 'UNMAPPED_STYLE_RULE_NOT_A_TARGET')
        messages = ''.join(m['content'] for p in transport.requests for m in p['messages'])
        self.assertNotIn('UNMAPPED_STYLE_RULE_NOT_A_TARGET', messages)
        self.assertIn('r', result['unmapped_report_ids'])

    def test_empty_target_taxonomy_cannot_be_declared_safe_without_review(self):
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.source.source_review import build_source_review
        with self.assertRaises(ValueError):
            build_source_review(align_candidates(sample()), {'no_target': 'No target'})

    def test_anchorless_function_keeps_missing_modifier_and_parent_definitions(self):
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.source.source_review import build_source_review
        record = sample()
        record['source'] = 'contract C is Missing { function f() public onlyOwner returns(uint) { return 1; } }'
        record['evidence'] = []
        _, context = build_source_review(align_candidates(record), LABELS)
        kinds = {g['kind'] for g in context['source_review_scope']['unresolved_facts']}
        self.assertIn('unresolved_modifier', kinds)
        self.assertIn('unresolved_inheritance', kinds)

    def test_nine_target_source_review_completes_with_production_output_capacity(self):
        from contract_evidence.runtime.workflow import JOINT_LABELS
        record = sample()
        record['evidence'] = []
        result = self.run_review(record, labels=JOINT_LABELS, max_output_tokens=4096,
                                 total_budget=1048576, context_window=98304)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['calls'], 2)
        self.assertEqual(len(result['checks']), 9)
        self.assertEqual({c['category'] for c in result['candidates']}, set(JOINT_LABELS) - {'no_target'})

    def test_unmapped_style_rule_does_not_replace_a_grounded_target_candidate(self):
        from tests.runtime.test_workflow import Responses
        record = sample()
        record['evidence'].append(dict(record['evidence'][0], id='style', category='unknown',
                                      description='UNMAPPED_STYLE_RULE'))
        transport = Responses()
        result = self.run_review(record, transport)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['analysis_route'], 'static_candidates')
        self.assertEqual(len(result['candidates']), 1)
        self.assertEqual(len(result['risk_evidence']), 2)
        self.assertEqual(result['unmapped_report_ids'], ['style'])
        self.assertNotIn('UNMAPPED_STYLE_RULE', ''.join(
            m['content'] for p in transport.requests for m in p['messages']))


if __name__ == '__main__':
    unittest.main()
