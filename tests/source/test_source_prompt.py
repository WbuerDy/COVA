import copy
import json
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.context import build_shared_context
from contract_evidence.common.schema import source_digest
from tests.runtime.test_workflow import sample, TestTokenizer


class SourcePromptTests(unittest.TestCase):
    def test_large_scope_dictionary_roundtrip_preserves_shared_cross_file_and_multi_refs(self):
        from contract_evidence.source import source_prompt
        self.assertTrue(hasattr(source_prompt, 'compact_scope_facts'))
        sources = [dict(id='S1', file='Main.sol', snapshot_id='main', source='a\nb\nc\n'),
                   dict(id='S2', file='Helper.sol', snapshot_id='helper', source='甲\n乙\n丙\n')]
        main = dict(source_id='S1', file='Main.sol', snapshot_id='main', start=0, end=4, lines=[1, 2])
        helper = dict(source_id='S2', file='Helper.sol', snapshot_id='helper', start=2, end=5, lines=[2, 3])
        facts = [dict(kind='unresolved_call', detail='Missing runtime target', source_refs=[main, helper]),
                 dict(kind='unresolved_call', detail='Missing runtime target', source_refs=[main]),
                 dict(kind='unresolved_import', detail='A distinct missing import', source_refs=[helper])]*80
        original = copy.deepcopy(facts)
        compact = source_prompt.compact_scope_facts(facts, sources)
        self.assertIsInstance(compact, dict)
        self.assertEqual(source_prompt.expand_scope_facts(compact, sources), original)
        self.assertEqual(facts, original)
        self.assertEqual(sources[1]['source'], '甲\n乙\n丙\n')
        self.assertLess(len(json.dumps(compact)), len(json.dumps(facts)) // 3)

    def test_compaction_retains_sparse_duplicate_and_non_derivable_reference_lines(self):
        from contract_evidence.source import source_prompt
        self.assertTrue(hasattr(source_prompt, 'compact_scope_facts'))
        sources = [dict(id='S1', file='Main.sol', snapshot_id='hash', source='a\nb\nc\nd\ne\n')]
        base = dict(source_id='S1', file='Main.sol', snapshot_id='hash', start=0, end=8)
        refs = [dict(base, lines=[1, 3]), dict(base, lines=[1, 1, 4]),
                dict(base, line_ranges=[[1, 2], [4, 4]]), dict(base, line_ranges=[[1, 4]]),
                dict(base), dict(base, snapshot_id='conflicting', lines=[9]),
                dict(source_id='S1', start=0, end=4, lines=[1, 2])]
        facts = [dict(kind='unknown', detail='Keep all original locations', source_refs=refs)]*140
        compact = source_prompt.compact_scope_facts(facts, sources)
        self.assertEqual(source_prompt.expand_scope_facts(compact, sources), facts)

    def test_small_scope_projection_stays_in_its_existing_representation(self):
        from contract_evidence.source import source_prompt
        self.assertTrue(hasattr(source_prompt, 'compact_scope_facts'))
        facts = [dict(kind='unresolved_call', detail='Missing target', source_refs=[])]
        self.assertEqual(source_prompt.compact_scope_facts(facts, []), facts)
        self.assertIsInstance(source_prompt.compact_scope_facts(facts, []), list)

    def test_build_view_compacts_large_scope_but_keeps_every_source_byte_and_fact(self):
        from contract_evidence.source import source_prompt
        record = sample()
        aligned = align_candidates(record)
        context = build_shared_context(aligned)
        path, file = next(iter(aligned['files'].items()))
        fact = dict(kind='unresolved_call', detail='An unresolved target', source_refs=[dict(
            file=path, snapshot_id=file['snapshot_id'], start=0, end=1, lines=[1])])
        context['source_review_scope'] = dict(unresolved_facts=[copy.deepcopy(fact) for _ in range(200)])
        view = source_prompt.build_view(aligned, aligned['candidates'], context)
        self.assertEqual(view['source_files'][0]['source'], record['source'])
        packed = view['source_review_scope']['unresolved_facts']
        self.assertIsInstance(packed, dict)
        restored = source_prompt.expand_scope_facts(packed, view['source_files'])
        self.assertEqual(len(restored), 200)
        self.assertTrue(all(item['source_refs'][0]['lines'] == [1] for item in restored))
        self.assertEqual(context['source_review_scope']['unresolved_facts'], [fact]*200)

    def test_large_line_lists_round_trip_without_dropping_discontinuous_lines(self):
        from contract_evidence.source.source_prompt import compact_line_reference
        lines = list(range(1, 4901)) + [6000, 6002, 6003]
        original = dict(file='contract.sol', snapshot_id='unchanged', start=0, end=99, lines=lines)
        result = compact_line_reference(original)
        restored = [line for first,last in result['line_ranges'] for line in range(first,last+1)]
        self.assertEqual(restored, lines)
        self.assertEqual(original['lines'], lines)
        self.assertNotIn('lines', result)
        self.assertEqual({k:v for k,v in result.items() if k!='line_ranges'},
                         {k:v for k,v in original.items() if k!='lines'})
        self.assertLess(len(json.dumps(result)), len(json.dumps(original)) // 10)

    @staticmethod
    def withdrawal_record(other_candidate=False):
        record = sample()
        record['source'] = ('import "./Owner.sol"; contract C { function pay(address payable to) public onlyOwner '
                            '{ to.transfer(address(this).balance); } }')
        record['evidence'][0].update(category='SWC-105', snapshot_id=source_digest(record['source']),
            quotes=['to.transfer(address(this).balance)'])
        if other_candidate:
            record['evidence'].append(dict(record['evidence'][0], id='other', category='SWC-104'))
        return record

    @staticmethod
    def response(payload, value):
        return dict(model='test', usage=dict(prompt_tokens=TestTokenizer().count(payload['messages']),
            completion_tokens=40), choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])

    def test_shared_state_sibling_modifier_does_not_block_unguarded_withdrawal(self):
        from contract_evidence.source.source_prompt import build_view
        record = sample()
        record['source'] = ('contract C { uint balance = 1; '
            'function pay(address payable to) public { to.transfer(balance); } '
            'function set(uint n) public onlyOwner { balance = n; } }')
        record['evidence'][0].update(category='SWC-105', snapshot_id=source_digest(record['source']),
            quotes=['to.transfer(balance)'])
        aligned = align_candidates(record)
        view = build_view(aligned, aligned['candidates'], build_shared_context(aligned))
        self.assertEqual(view['insufficient_ids'], [])
        missing = next(g for g in view['unresolved_facts'] if g['kind'] == 'unresolved_modifier')
        ref = missing['source_refs'][0]
        self.assertEqual(record['source'][ref['start']:ref['end']], 'onlyOwner')
        self.assertEqual(ref['source_id'], 'S1')

    def test_missing_candidate_file_still_stops_as_ungrounded(self):
        from contract_evidence.runtime.workflow import analyze
        record = sample()
        record['evidence'][0]['file'] = 'Missing.sol'
        try:
            result = analyze(record, TestTokenizer(), 'test', '', 100000, 30000,
                source_first=True, dry_run=True)
        except KeyError as error:
            self.fail('Source projection must preserve the ungrounded-candidate stop: ' + str(error))
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['reason'], 'ungrounded_candidates_require_source_evidence')
        self.assertEqual(result['calls'], 0)

    def test_source_review_unknowns_reach_model_without_forcing_category_questions(self):
        from contract_evidence.runtime.workflow import analyze
        record = self.withdrawal_record()
        record['evidence'] = []
        seen = []
        def respond(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content']); seen.append(data)
            return self.response(payload, dict(checks={c['id']: dict(evidence=['S1'],
                reason='Permission definition is unavailable', verdict='insufficient')
                for c in data['candidates']}, requests=[]))
        result = analyze(record, TestTokenizer(), 'test', 'http://unused', 200000, 100000,
            transport=respond, source_first=True, full_source_fallback=True, max_output_tokens=4096)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(seen[0]['insufficient_ids'], [])
        facts = seen[0].get('source_review_scope', {}).get('unresolved_facts', [])
        self.assertEqual({g['kind'] for g in facts}, {'unresolved_modifier', 'unresolved_import'})
        for fact in facts:
            self.assertEqual(fact['source_refs'][0]['source_id'], 'S1')
            self.assertNotIn('code_id', fact['source_refs'][0])

    def test_partial_check_repair_cannot_retain_a_forbidden_modifier_verdict(self):
        from contract_evidence.runtime.workflow import analyze
        for verdict in ('supported', 'refuted'):
            for repairs in (0, 1):
                with self.subTest(verdict=verdict, repairs=repairs):
                    seen = []
                    def respond(url, payload, timeout):
                        data = json.loads(payload['messages'][-1]['content']); seen.append(data)
                        if data['phase'] == 'classify':
                            c = next(c for c in data['candidates'] if c['category'] == 'SWC-105')
                            value = dict(label='SWC-105' if verdict == 'supported' else 'no_target',
                                         evidence=['S1'], location=[c['id']])
                        else:
                            repairing = 'validation_feedback' in data
                            value = dict(checks={c['id']: dict(evidence=['S1'],
                                reason='Modifier unavailable' if c['category'] == 'SWC-105' else
                                       'transfer reverts on failure' if repairing else '',
                                verdict=('insufficient' if repairing else verdict)
                                    if c['category'] == 'SWC-105' else 'refuted')
                                for c in data['candidates']}, requests=[])
                        return self.response(payload, value)
                    result = analyze(self.withdrawal_record(True), TestTokenizer(), 'test', 'http://unused',
                        200000, 100000, transport=respond, source_first=True, max_repairs=repairs)
                    constrained = set(result['model_source_view']['insufficient_ids'])
                    self.assertFalse(any(c['candidate_id'] in constrained and c['verdict'] != 'insufficient'
                                         for c in result['checks']))
                    self.assertIsNone(result['prediction'])
                    if repairs:
                        self.assertEqual(result['status'], 'incomplete')
                        self.assertEqual({c['category'] for c in seen[1]['candidates']}, {'SWC-104', 'SWC-105'})
                    else:
                        self.assertEqual(result['status'], 'failed')

    def test_reconciliation_schema_keeps_bound_modifier_insufficient(self):
        from contract_evidence.runtime.workflow import analyze
        schemas = []
        def respond(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content'])
            checks = {c['id']: dict(evidence=['S1'], reason='Permission definition is missing'
                if c['category'] == 'SWC-105' else 'A separate hypothesis is supported',
                verdict='insufficient' if c['category'] == 'SWC-105' else 'supported')
                for c in data['candidates']}
            if data['phase'] == 'verify':
                value = dict(checks=checks, requests=[])
            elif data['phase'] == 'classify':
                value = dict(label='no_target', evidence=[], location=[])
            else:
                cid = next(c['id'] for c in data['candidates'] if c['category'] == 'SWC-105')
                schemas.append(payload['response_format']['json_schema']['schema']['properties']
                    ['checks']['properties'][cid])
                principal = next(c['id'] for c in data['candidates'] if c['category'] == 'SWC-104')
                value = dict(checks=checks, requests=[], prediction=dict(label='SWC-104',
                    evidence=['S1'], location=[principal]))
            return self.response(payload, value)
        result = analyze(self.withdrawal_record(True), TestTokenizer(), 'test', 'http://unused',
            200000, 100000, transport=respond, source_first=True)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['prediction']['label'], 'SWC-104')
        self.assertEqual(len(schemas), 1)
        self.assertEqual([b['properties']['verdict']['enum'] for b in schemas[0]['anyOf']], [['insufficient']])

    def test_source_view_keeps_complete_files_and_locations_without_tool_claims_or_truth(self):
        from contract_evidence.source.source_prompt import build_view
        record = sample()
        record['truth'] = 'SECRET_EXPECTED_LABEL'
        record['evidence'][0]['description'] = 'UNTRUSTED_ANALYZER_CONCLUSION'
        record['dependencies'] = {'Helper.sol': 'library Helper { function x() internal {} }'}
        aligned = align_candidates(record)
        before = copy.deepcopy(aligned)
        view = build_view(aligned, aligned['candidates'], build_shared_context(aligned))
        self.assertEqual({s['file']: s['source'] for s in view['source_files']},
                         {'contract.sol': record['source'], 'Helper.sol': record['dependencies']['Helper.sol']})
        self.assertEqual(aligned, before)
        text = json.dumps(view)
        self.assertNotIn('SECRET_EXPECTED_LABEL', text)
        self.assertNotIn('UNTRUSTED_ANALYZER_CONCLUSION', text)
        candidate = view['candidates'][0]
        self.assertEqual(candidate['locations'][0]['quote'], 'to.call("")')
        self.assertNotIn('r', view['allowed_evidence'][candidate['id']])
        self.assertEqual(set(view['allowed_evidence'][candidate['id']]), {s['id'] for s in view['source_files']})

    def test_missing_withdrawal_modifier_remains_unknown_but_unrelated_import_does_not_force_it(self):
        from contract_evidence.source.source_prompt import build_view
        for modifier, expected in [('onlyOwner', True), ('', False)]:
            record = sample()
            record['source'] = ('import "./Owner.sol"; contract C { function pay(address payable to) public '
                                + modifier + ' { to.transfer(address(this).balance); } }')
            record['evidence'][0].update(category='SWC-105', snapshot_id=source_digest(record['source']),
                quotes=['to.transfer(address(this).balance)'])
            aligned = align_candidates(record)
            view = build_view(aligned, aligned['candidates'], build_shared_context(aligned))
            self.assertEqual(bool(view['insufficient_ids']), expected)

    def test_source_first_workflow_uses_source_citations_and_keeps_unknown_permission(self):
        from contract_evidence.runtime.workflow import analyze
        record = sample()
        record['source'] = ('import "./Owner.sol"; contract C { function pay(address payable to) public onlyOwner '
                            '{ to.transfer(address(this).balance); } }')
        record['evidence'][0].update(category='SWC-105', snapshot_id=source_digest(record['source']),
            quotes=['to.transfer(address(this).balance)'])
        seen = []
        def respond(url, payload, timeout):
            data = json.loads(payload['messages'][-1]['content']); seen.append(data)
            candidate = data['candidates'][0]
            schema = payload['response_format']['json_schema']['schema']
            branches = schema['properties']['checks']['properties'][candidate['id']]['anyOf']
            self.assertEqual([b['properties']['verdict']['enum'] for b in branches], [['insufficient']])
            value = dict(checks={candidate['id']: dict(evidence=[data['allowed_evidence'][candidate['id']][0]],
                reason='Permission modifier implementation is missing', verdict='insufficient')}, requests=[])
            return dict(model='test', usage=dict(prompt_tokens=TestTokenizer().count(payload['messages']),
                completion_tokens=25), choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        result = analyze(record, TestTokenizer(), 'test', 'http://unused', 100000, 30000,
                         transport=respond, source_first=True, max_repairs=0)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['calls'], 1)
        self.assertIsNone(result['prediction'])
        self.assertIn(record['source'], [s['source'] for s in seen[0]['source_files']])
        self.assertEqual(seen[0]['available_expansions'], [])

    def test_source_first_does_not_truncate_files_to_fit_a_small_window(self):
        from contract_evidence.runtime.workflow import analyze
        result = analyze(sample(), TestTokenizer(), 'test', '', 100000, 100,
                         source_first=True, dry_run=True)
        self.assertEqual(result['calls'], 0)
        self.assertEqual(result['status'], 'incomplete')


if __name__ == '__main__':
    unittest.main()
