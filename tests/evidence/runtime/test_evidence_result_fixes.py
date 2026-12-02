"""Regressions from the frozen 143-contract comparison, with literal expectations."""
import copy
import json
import unittest

from contract_evidence.evidence.protocol import evidence_steps
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence, output_constraint
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from scripts.analysis.validate_evidence_controls import controls, LABELS
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.model.test_evidence_groups import Tokenizer, record


class ResultProtocolTests(unittest.TestCase):
    def test_frozen_v4_checks_remain_replayable(self):
        from unittest.mock import patch
        from contract_evidence.evidence.protocol import evidence_steps_v4
        item=controls()[0][1];tok=Tokenizer()
        value=dict(checks={'C1':dict(returned_symbols=[],result_checks=[],intervening_writes=[],
            false_return_trace='Failure continues',false_return_effect='continue',verdict='supported',
            evidence=['O1'],reason='Ignored return',missing=[])})
        def remote(url,payload,timeout):
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=60),
                        choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        with patch('contract_evidence.evidence.protocol.evidence_steps',evidence_steps_v4):
            row=analyze_evidence(item,tok,'fixed14B','http://unused/v1',labels=LABELS,execution_steps=True,transport=remote)
        row['protocol_version']=4
        self.assertEqual(row['status'],'ok')
        validate_model_boundary(row,LABELS,record=item)

    def test_required_inventory_cannot_repeat_one_id_and_omit_another(self):
        # This catches the c030/c117 failure at the model's grammar boundary.
        import xgrammar as xgr
        packet = prepare_evidence(controls()[0][5], LABELS)['packet']
        guard = next(f for f in packet['evidence'] if f['kind'] == 'guard')
        extra = copy.deepcopy(guard); extra['id'] = 'G999'
        packet['evidence'].append(extra)
        packet['candidates'][0]['evidence_ids'].append('G999')
        value = dict(checks={'C1': dict(arithmetic_operations=[], operand_checks=['G1', 'G999'],
            library_summaries=['S1'], risk_condition='x below y', guard_effect='Need library body',
            risk_path_outcome='unknown', verdict='insufficient', evidence=['S1'], reason='Need body',
            missing=[dict(kind='library_body', evidence_id='S1')])})
        wire = output_constraint(evidence_steps.response_format(packet, LABELS), 'compact_grammar')
        grammar = xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar'])
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        encoded = lambda v: json.dumps(v, separators=(',', ':'))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(encoded(value)))
        value['checks']['C1']['operand_checks'] = ['G1', 'G1']
        self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(encoded(value)))

    def test_optional_repeated_citation_is_losslessly_normalized_after_scope_validation(self):
        packet = prepare_evidence(controls()[0][0], LABELS)['packet']
        value = dict(checks={'C1': dict(returned_symbols=['V1'], result_checks=['G1'], intervening_writes=[],
            false_return_trace='V1 false; require aborts', false_return_effect='revert', verdict='refuted',
            evidence=['O2', 'O2'], reason='False result reverts', missing=[])})
        checks, prediction = evidence_steps.parse_checks(json.dumps(value), packet, LABELS)
        self.assertEqual(checks[0]['evidence'], ['O2'])
        self.assertEqual(checks[0]['verdict'], 'refuted')
        self.assertEqual(prediction['label'], 'no_target')
        self.assertEqual(value['checks']['C1']['evidence'], ['O2', 'O2'])
        for invalid in (['O999', 'O999'], ['O2'] * 4):
            value['checks']['C1']['evidence'] = invalid
            with self.assertRaises(ValueError):
                evidence_steps.parse_checks(json.dumps(value), packet, LABELS)

    def test_one_supported_category_has_no_fallible_classification_call(self):
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        item = record(2); tok = Tokenizer(); calls = []
        def remote(url, payload, timeout):
            calls.append(payload)
            data = json.loads(payload['messages'][1]['content'])
            if 'group_checks' in data:
                value = dict(prediction=dict(label='SWC-104', evidence=['O2'], location=['C2']))
            else:
                packet = expand_packet(data['evidence'])
                value = dict(checks={c['id']: dict(returned_symbols=[], result_checks=[], intervening_writes=[],
                    false_return_trace='Failure continues', false_return_effect='continue', verdict='supported',
                    evidence=[next(f['id'] for f in packet['evidence'] if f['kind']=='operation' and f['id'] in c['evidence_ids'])],
                    reason='Ignored return', missing=[]) for c in packet['candidates']})
            return dict(model='fixed14B', usage=dict(prompt_tokens=tok.count(payload['messages']), completion_tokens=100),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        row = analyze_evidence(item, tok, 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, transport=remote,
            on_progress=lambda r: validate_model_boundary(r, LABELS, record=item))
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['prediction']['label'], 'SWC-104')
        self.assertEqual(row['prediction']['location'], ['C1'])
        self.assertEqual(len(calls), 1)
        self.assertEqual(row['prediction']['evidence'], row['checks'][0]['evidence'])

    def test_mixed_category_selection_is_only_a_supported_id_and_copies_its_witness(self):
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        import jsonschema
        item = record(3)
        for report, category in zip(item['evidence'], ('SWC-114','SWC-116','SWC-120')):
            report['category'] = category
        labels = {'SWC-114':'Ordering','SWC-116':'Time','SWC-120':'Randomness','no_target':'None'}
        tok = Tokenizer(); seen = []
        def remote(url, payload, timeout):
            data = json.loads(payload['messages'][1]['content']); seen.append(data)
            if 'group_checks' in data:
                value = dict(candidate_id='C2')
            else:
                packet = expand_packet(data['evidence']); checks = {}
                for c in packet['candidates']:
                    fact = next(f for f in packet['evidence'] if f['kind']=='operation' and f['id'] in c['evidence_ids'])
                    checks[c['id']] = dict(verdict='insufficient' if c['id']=='C3' else 'supported',
                        evidence=[fact['id']], reason='Candidate fact', missing=[dict(kind='control_flow', evidence_id=fact['id'])] if c['id']=='C3' else [])
                value = dict(checks=checks)
            return dict(model='fixed14B', usage=dict(prompt_tokens=tok.count(payload['messages']), completion_tokens=80),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        row = analyze_evidence(item, tok, 'fixed14B', 'http://unused/v1', labels=labels,
            execution_steps=True, transport=remote,
            on_progress=lambda r: validate_model_boundary(r, labels, record=item))
        self.assertEqual(row['status'], 'ok')
        # Candidate identities follow hypothesis identity ordering: C2 is the
        # randomness report; C3 is the timestamp report, left insufficient.
        self.assertEqual(row['prediction']['label'], 'SWC-120')
        self.assertEqual(row['prediction']['location'], ['C2'])
        self.assertEqual(row['prediction']['evidence'], row['checks'][1]['evidence'])
        schema = row['ledger'][-1]['response_format']['json_schema']['schema']
        jsonschema.validate(dict(candidate_id='C2'), schema)
        for value in (dict(candidate_id='C3'), dict(candidate_id='C999'),
                      dict(candidate_id='C2', evidence=['R1'])):
            with self.assertRaises(jsonschema.ValidationError): jsonschema.validate(value, schema)
        bad = copy.deepcopy(row); bad['prediction']['location']=['C1']
        with self.assertRaises(ValueError): validate_model_boundary(bad, labels, record=item)


if __name__ == '__main__':
    unittest.main()
