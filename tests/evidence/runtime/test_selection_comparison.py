"""A supported claim is eligible, not automatically the best established premise."""
import copy
import json
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.runtime import evidence_selection as selection
from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence, output_constraint
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.evidence.model.test_evidence_packet import record
from tests.support.semantic_alignment import refresh_cloned_candidate_links

POLICY = 'premise_comparison_v1'
LABELS = {'SWC-101': 'Arithmetic', 'SWC-104': 'Unchecked call', 'no_target': 'None'}


def item():
    return record('contract C {uint n=2;function f(uint x,address a) public {'
                  'require(x < 100);n=x+1;a.call("");}}',
                  [('SWC-101', 'x+1'), ('SWC-104', 'a.call("")')])


def assessments(packet):
    checks = {}
    for c in packet['candidates']:
        checks.update(answer(select_packet(packet, [c['id']]))['checks'])
    return dict(checks=checks)


def comparison(checks, chosen='C2', states=('unverified', 'established')):
    return dict(comparisons={c['candidate_id']: dict(premise_status=s,
        observation='The supplied local mechanism has this premise.', evidence=c['evidence'][:1])
        for c, s in zip(checks, states)}, candidate_id=chosen)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.packet = prepare_evidence(item(), LABELS)['packet']
        self.checks, _ = grounded.parse_checks(json.dumps(assessments(self.packet)), self.packet, LABELS)

    def parse(self, value):
        return selection.parse_selection(json.dumps(value), self.packet, self.checks, LABELS,
                                         selection_policy=POLICY)

    def test_either_class_can_win_under_identical_generic_status_rules(self):
        before = copy.deepcopy((self.packet, self.checks))
        for states, chosen, label in [(('established', 'unverified'), 'C1', 'SWC-101'),
                                      (('unverified', 'established'), 'C2', 'SWC-104')]:
            with self.subTest(chosen=chosen):
                prediction = self.parse(comparison(self.checks, chosen, states))
                self.assertEqual(prediction, dict(label=label, location=[chosen],
                    evidence=self.checks[int(chosen[1:])-1]['evidence']))
                with self.assertRaisesRegex(ValueError, 'invalid_supported_candidate_comparison'):
                    self.parse(comparison(self.checks, 'C2' if chosen == 'C1' else 'C1', states))
        self.assertEqual((self.packet, self.checks), before)

    def test_all_unverified_and_multiple_established_allow_either_eligible_choice(self):
        for states in [('unverified', 'unverified'), ('established', 'established')]:
            for chosen in ('C1', 'C2'):
                self.assertEqual(self.parse(comparison(self.checks, chosen, states))['location'], [chosen])

    def test_exact_coverage_fields_printable_observation_and_unique_scoped_citations(self):
        valid = comparison(self.checks)
        invalid = [dict(candidate_id='C2')]
        for change in ({'premise_status': 'proven'}, {'observation': ''}, {'observation': 'x'*129},
                       {'observation': 'line\nbreak'}, {'observation': '\u00e9'},
                       {'evidence': []}, {'evidence': ['O999']}, {'evidence': ['R1']},
                       {'evidence': self.checks[0]['evidence'][:1]*2}, {'extra': True}):
            bad = copy.deepcopy(valid); bad['comparisons']['C1'].update(change); invalid.append(bad)
        bad = copy.deepcopy(valid); del bad['comparisons']['C1']; invalid.append(bad)
        bad = copy.deepcopy(valid); bad['comparisons']['C999'] = bad['comparisons']['C1']; invalid.append(bad)
        for bad in invalid:
            with self.subTest(value=bad), self.assertRaises(ValueError): self.parse(bad)
        duplicate = json.dumps(valid).replace('"C1": {', '"C1": {}, "C1": {', 1)
        with self.assertRaises(ValueError):
            selection.parse_selection(duplicate, self.packet, self.checks, LABELS, selection_policy=POLICY)
        valid['comparisons']['C1']['observation'] = 'Quoted "premise" with \\ path.'
        self.assertEqual(self.parse(valid)['location'], ['C2'])

    def test_scope_includes_visible_uncited_guard_but_not_private_or_unseen_facts(self):
        from contract_evidence.evidence.runtime.evidence_selection_comparison import request_contract, citation_scope
        source = ('contract C {function first(uint x) public returns(uint) {'
                  'require(x < 100);return x+1;}function second(address a) public {a.call("");}}')
        self.packet = prepare_evidence(record(source, [('SWC-101', 'x+1'), ('SWC-104', 'a.call("")')]), LABELS)['packet']
        self.checks, _ = grounded.parse_checks(json.dumps(assessments(self.packet)), self.packet, LABELS)
        data, schema, instruction = request_contract(self.packet, self.checks, LABELS)
        scope = citation_scope(self.packet, self.checks, data)
        candidate = next(c for c in self.packet['candidates'] if c['category']=='SWC-101')
        other = next(c for c in self.packet['candidates'] if c['category']=='SWC-104')
        cid = candidate['id']
        guard = next(f['id'] for f in data['evidence'] if f['kind'] == 'guard')
        self.assertNotIn(guard, next(c for c in self.checks if c['candidate_id']==cid)['evidence'])
        self.assertIn(guard, scope[cid])
        valid = comparison(self.checks); valid['comparisons'][cid]['evidence'] = [guard]
        self.parse(valid)
        own = candidate['evidence_ids']
        facts = {f['id']: f for f in self.packet['evidence']}
        private = next(k for k in other['evidence_ids'] if k not in own and facts[k]['kind']=='operation')
        bad = copy.deepcopy(valid); bad['comparisons'][cid]['evidence'] = [private]
        with self.assertRaises(ValueError): self.parse(bad)
        data['evidence'].append(dict(id='O999', kind='operation'))
        self.assertNotIn(private, scope[cid]); self.assertNotIn('O999', citation_scope(self.packet, self.checks, data)[cid])
        # A fact may be permitted by the packet but absent from the actual envelope.
        data['evidence'] = [f for f in data['evidence'] if f['id'] != guard]
        self.assertNotIn(guard, citation_scope(self.packet, self.checks, data)[cid])
        for key in ('premise_status', 'observation', 'evidence'):
            field = schema['json_schema']['schema']['properties']['comparisons']['properties'][cid]['properties'][key]
            self.assertIn(field['description'], instruction)

    def test_legacy_default_stays_id_only_and_unknown_policy_is_rejected(self):
        self.assertEqual(selection.parse_selection('{"candidate_id":"C1"}', self.packet, self.checks, LABELS)['label'], 'SWC-101')
        with self.assertRaises(ValueError):
            selection.parse_selection('{"candidate_id":"C1"}', self.packet, self.checks, LABELS, selection_policy='unknown')
        with self.assertRaises(ValueError): self.parse(dict(candidate_id='C1'))

    def test_actual_compact_grammar_accepts_complete_comparisons_and_rejects_bad_shapes(self):
        import xgrammar as xgr
        schema = selection.response_format(self.packet, LABELS, self.checks, selection_policy=POLICY)
        self.assertEqual(schema['json_schema']['name'], 'supported_candidate_comparison')
        wire = output_constraint(schema, 'compact_grammar')
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(
            xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
        encoded = lambda x: json.dumps(x, separators=(',', ':'))
        valid = comparison(self.checks)
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(encoded(valid)))
        escaped = copy.deepcopy(valid)
        escaped['comparisons']['C1']['observation'] = '"\\'*64
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(encoded(escaped)))
        for bad in [dict(candidate_id='C1'), dict(valid, comparisons={}),
                    dict(valid, candidate_id='C999')]:
            self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(encoded(bad)))

    def test_control_preflight_identifies_new_comparison_template_without_verdicts(self):
        import xgrammar as xgr
        from scripts.analysis.validate_evidence_controls import validate_control_grammars
        row = analyze_evidence(item(), Tokenizer(), 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', compact_output=True, dry_run=True)
        proofs = validate_control_grammars(row, LABELS, xgr.GrammarCompiler(xgr.TokenizerInfo([])))
        self.assertEqual(proofs[-1]['phase'], 'selection_template')
        self.assertEqual(proofs[-1]['selection_policy'], POLICY)
        self.assertEqual(row['checks'], [])

    def test_mixed_template_records_uncitable_hypotheses_without_blocking_preflight(self):
        import xgrammar as xgr
        from contract_evidence.evidence.runtime.evidence_selection_comparison import template_response_format
        from scripts.analysis.validate_evidence_controls import validate_control_grammars
        # An unlocated report has the same M/R-only scope as the real c113 C8.
        source = item(); source['evidence'][1]['quotes'] = []
        row = analyze_evidence(source, Tokenizer(), 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', compact_output=True, dry_run=True)
        before = copy.deepcopy(row)
        try: schema = template_response_format(row['evidence_packet'])
        except ValueError as error: self.fail('Uncitable hypotheses must not block a compatibility template: '+str(error))
        ids = list(schema['json_schema']['schema']['properties']['comparisons']['properties'])
        self.assertEqual(ids, ['C1'])
        proof = validate_control_grammars(row, LABELS, xgr.GrammarCompiler(xgr.TokenizerInfo([])))[-1]
        self.assertEqual(proof['phase'], 'selection_template')
        self.assertEqual(proof['represented_candidate_ids'], ['C1'])
        self.assertEqual(proof['unrepresented_candidate_ids'], ['C2'])
        self.assertEqual(proof['scope'], 'currently_citable_candidates_visible_packet_only')
        self.assertTrue(proof['compiled'])
        self.assertEqual(row, before)

    def test_all_uncitable_template_records_no_grammar_without_an_empty_enum(self):
        import xgrammar as xgr
        from contract_evidence.evidence.runtime.evidence_selection_comparison import template_response_format
        from scripts.analysis.validate_evidence_controls import validate_control_grammars
        source = item()
        for report in source['evidence']: report['quotes'] = []
        row = analyze_evidence(source, Tokenizer(), 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', compact_output=True, dry_run=True)
        try: schema = template_response_format(row['evidence_packet'])
        except ValueError as error: self.fail('All-uncitable templates must be recorded explicitly: '+str(error))
        self.assertIsNone(schema)
        proof = validate_control_grammars(row, LABELS, xgr.GrammarCompiler(xgr.TokenizerInfo([])))[-1]
        self.assertEqual(proof['phase'], 'selection_template')
        self.assertEqual(proof['represented_candidate_ids'], [])
        self.assertEqual(proof['unrepresented_candidate_ids'], ['C1','C2'])
        self.assertFalse(proof['compiled'])
        self.assertEqual(proof['reason'], 'no_current_semantic_citation_scope')
        self.assertNotIn('wire_sha256', proof)

    def test_actual_supported_schema_never_drops_an_empty_eligible_scope(self):
        from contract_evidence.evidence.runtime.evidence_selection_comparison import _format
        with self.assertRaisesRegex(ValueError, 'invalid_supported_candidate_comparison'):
            _format({'C1': ['O1'], 'C2': []})


class ComparisonRuntimeTests(unittest.TestCase):
    def run_case(self, reply, **kwargs):
        tok = Tokenizer(); calls = []; source = item()
        def remote(url, payload, timeout):
            calls.append(copy.deepcopy(payload)); data = json.loads(payload['messages'][1]['content'])
            value = reply(data, len(calls)) if 'group_checks' in data else assessments(expand_packet(data['evidence']))
            return dict(model='fixed14B', usage=dict(prompt_tokens=tok.count(payload['messages']), completion_tokens=100),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        row = analyze_evidence(source, tok, 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', transport=remote,
            on_progress=lambda r: validate_model_boundary(r, LABELS, record=source), **kwargs)
        return row, calls

    def test_runtime_corrects_inconsistent_choice_and_history_reconstructs_assessments(self):
        def reply(data, n):
            checks = [dict(candidate_id=k, **v) for k, v in data['group_checks'].items()]
            return comparison(checks, 'C1' if n == 2 else 'C2')
        row, calls = self.run_case(reply)
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row.get('selection_policy'), POLICY)
        self.assertEqual(row['prediction']['label'], 'SWC-104')
        data = json.loads(calls[1]['messages'][1]['content'])
        self.assertEqual(data['comparison_response_contract'], dict(type='object', required=['comparisons','candidate_id'],
            comparisons=dict(type='object', required=['C1','C2'], entry_fields=['premise_status','observation','evidence']),
            candidate_id=dict(type='string', enum=['C1','C2'])))
        self.assertEqual([e['status'] for e in row['ledger']], ['ok', 'invalid_semantic_response', 'ok'])
        self.assertEqual(json.loads(calls[-1]['messages'][1]['content'])['protocol_feedback'], 'invalid_supported_candidate_comparison')
        validate_model_boundary(row, LABELS, record=item())
        from contract_evidence.evidence.runtime.evidence_supplement import validate_history
        bad = copy.deepcopy(row)
        bad['ledger'][-1]['response']['choices'][0]['message']['content'] = '{"candidate_id":"C2"}'
        with self.assertRaises(ValueError): validate_history(bad, LABELS)
        bad = copy.deepcopy(row); bad['checks'][0]['assessment']['reason'] = 'Forged'
        with self.assertRaises(ValueError): validate_model_boundary(bad, LABELS, record=item())
        bad = copy.deepcopy(row); del bad['selection_policy']
        with self.assertRaises(ValueError): validate_model_boundary(bad, LABELS, record=item())

    def test_new_runtime_never_downgrades_to_id_only(self):
        row, calls = self.run_case(lambda *args: dict(candidate_id='C2'))
        self.assertEqual(row['status'], 'failed')
        self.assertEqual(len(calls), 3)
        self.assertIsNone(row['prediction'])
        self.assertEqual(len(row['checks']), 2)

    def test_bounded_output_reserve_does_not_silently_drop_candidates(self):
        from contract_evidence.evidence.runtime.evidence_selection_comparison import output_reserve
        # Replicate independent supported claims at the schema boundary: group packing
        # must never be mistaken for a bound on the global supported set.
        packet = prepare_evidence(item(), LABELS)['packet']
        checks, _ = grounded.parse_checks(json.dumps(assessments(packet)), packet, LABELS)
        c = packet['candidates'][0]; check = checks[0]
        for i in range(3, 65):
            packet['candidates'].append(dict(copy.deepcopy(c), id='C'+str(i)))
            checks.append(dict(copy.deepcopy(check), candidate_id='C'+str(i)))
        refresh_cloned_candidate_links(packet)
        schema = selection.response_format(packet, LABELS, checks, selection_policy=POLICY)
        self.assertEqual(len(schema['json_schema']['schema']['properties']['comparisons']['properties']), 64)
        self.assertGreater(output_reserve(schema) + 2048, 8192)

    def test_runtime_capacity_failure_preserves_all_accepted_checks_and_costs(self):
        source = item()
        source['evidence'] = [copy.deepcopy(report) for _ in range(12) for report in source['evidence']]
        for i, report in enumerate(source['evidence']): report['id'] = 'r'+str(i)
        tok = Tokenizer(); calls = []
        def remote(url, payload, timeout):
            calls.append(payload); data = json.loads(payload['messages'][1]['content'])
            self.assertNotIn('group_checks', data, 'Over-capacity selection reached transport')
            value = assessments(expand_packet(data['evidence']))
            return dict(model='fixed14B', usage=dict(prompt_tokens=tok.count(payload['messages']), completion_tokens=100),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        row = analyze_evidence(source, tok, 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', max_output_tokens=8192,
            thinking_token_budget=2048, transport=remote,
            on_progress=lambda r: validate_model_boundary(r, LABELS, record=source))
        self.assertEqual((row['status'], row['reason']), ('incomplete', 'selection_output_capacity_exceeded'))
        self.assertEqual(len(row['checks']), 24)
        self.assertTrue(all(c['verdict']=='supported' for c in row['checks']))
        self.assertEqual(row['calls'], len(calls)); self.assertGreater(row['usage']['output_tokens'], 0)
        self.assertIsNone(row['prediction'])
        self.assertEqual(row['selection_capacity']['thinking_reserve_tokens'], 2048)
        validate_model_boundary(row, LABELS, record=source)
        bad = copy.deepcopy(row); bad['selection_capacity']['answer_reserve_tokens'] = 0
        with self.assertRaises(ValueError): validate_model_boundary(bad, LABELS, record=source)


if __name__ == '__main__': unittest.main()
