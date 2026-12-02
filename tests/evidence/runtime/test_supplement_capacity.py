"""Optional expansion must not erase accepted findings or starve other groups."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.common.schema import source_digest
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.protocol.test_evidence_grounded import answer, selection_answer


LABELS = {'SWC-101': 'Arithmetic', 'SWC-104': 'Unchecked call', 'no_target': 'None'}


def record():
    source = '''library L {
function sub(uint x,uint y) internal returns(uint){require(x>=y);return x-y;}}
contract C {
function f(uint a,uint b) public returns(uint){return L.sub(a,b);}
function g(address a) public {a.call("");}}'''
    return dict(id='supplement-capacity', source=source, evidence=[
        dict(id='r1', source='fixture', category='SWC-101',
             snapshot_id=source_digest(source), quotes=['L.sub(a,b)']),
        dict(id='r2', source='fixture', category='SWC-101',
             snapshot_id=source_digest(source), quotes=['L.sub(a,b)']),
        dict(id='r3', source='fixture', category='SWC-104',
             snapshot_id=source_digest(source), quotes=['a.call("")'])])


def expanded(packet, candidate):
    facts = [f for f in packet['evidence'] if f['id'] in candidate['evidence_ids']]
    libraries = {f['function_id'] for f in facts if f['kind'] == 'library_summary'}
    return any(f['kind'] == 'operation' and f['function_id'] in libraries for f in facts)


class CapacityTokenizer:
    """Deterministic token costs at the tokenizer boundary, without a model."""
    fingerprint = 'supplement-capacity-tokenizer'

    def __init__(self, expansion_tokens):
        self.expansion_tokens = expansion_tokens

    def count(self, messages):
        data = json.loads(messages[1]['content'])
        if 'group_checks' in data:
            return 100
        packet = expand_packet(data['evidence'])
        if any(c['id'] == 'C2' and expanded(packet, c) for c in packet['candidates']):
            return self.expansion_tokens
        return 100 * len(packet['candidates'])


class SupplementCapacityTests(unittest.TestCase):
    def run_case(self, *, expansion_tokens=6000, context_window=5000,
                 total_budget=20000, failure=None):
        item = record()
        tokenizer = CapacityTokenizer(expansion_tokens)
        calls = []
        snapshots = []

        def progress(row):
            validate_model_boundary(row, LABELS, record=item)
            snapshots.append(copy.deepcopy(row))

        def remote(url, payload, timeout):
            self.assertEqual(snapshots[-1]['ledger'][-1]['status'], 'pending')
            calls.append(copy.deepcopy(payload))
            data = json.loads(payload['messages'][1]['content'])
            if 'group_checks' in data:
                value = selection_answer(data, 'C1')
            else:
                packet = expand_packet(data['evidence'])
                candidate = packet['candidates'][0]
                if expanded(packet, candidate) and failure == 'transport':
                    raise OSError('Fixture transport failure')
                if candidate['category'] == 'SWC-101' and not expanded(packet, candidate):
                    summary = next(f for f in packet['evidence'] if f['kind'] == 'library_summary')
                    value = answer(packet, protection='unknown', verdict='insufficient', missing=[
                        dict(kind='library_body', evidence_id=summary['id'], affects='protection')])
                else:
                    value = answer(packet)
            usage = dict(prompt_tokens=tokenizer.count(payload['messages']), completion_tokens=100)
            if failure == 'unknown_usage' and snapshots[-1]['ledger'][-1]['phase'] == 'supplement_evidence':
                usage = None
            return dict(model='fixed14B', usage=usage,
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])

        row = analyze_evidence(item, tokenizer, 'fixed14B', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', max_output_tokens=1200,
            context_window=context_window, total_budget=total_budget,
            transport=remote, on_progress=progress)
        return row, calls

    def assert_retained_and_continued(self, row, calls):
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['prediction']['location'], ['C1'])
        self.assertEqual({c['candidate_id']: c['verdict'] for c in row['checks']},
                         {'C1': 'supported', 'C2': 'insufficient', 'C3': 'supported'})
        self.assertEqual([e['phase'] for e in row['ledger']],
                         ['group_evidence'] * 3 + ['supplement_evidence', 'selection'])
        self.assertEqual(len(calls), 5)
        self.assertEqual(row['supplements'][0]['status'], 'supplement_budget_or_context_exhausted')
        self.assertNotIn('to_version', row['supplements'][0])
        self.assertEqual(row['supplements'][1]['status'], 'rechecked')
        self.assertEqual(len(row['evidence_versions']), 2)
        final = row['final_evidence_packet']
        self.assertFalse(expanded(final, final['candidates'][1]))
        self.assertTrue(expanded(final, final['candidates'][2]))
        self.assertEqual(row['ledger'][3]['group_index'], 2)
        self.assertTrue(row['checks'][1]['missing'])
        self.assertLessEqual(row['budget']['charged_tokens'], row['budget']['limit'])
        for entry in row['ledger']:
            self.assertLessEqual(entry['input_tokens'] + entry['output_limit'],
                                 row['budget']['context_window'])

    def test_capacity_stop_records_request_proof_and_rejects_tampered_budget_or_message_binding(self):
        from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
        row,_=self.run_case()
        event=row['supplements'][0]
        self.assertIn('capacity',event)
        validate_versions(row,LABELS,record(),tokenizer=CapacityTokenizer(6000))
        for field,value in (('charged_tokens',0),('messages_sha256','f'*64),('input_tokens',7000),('ledger_length',len(row['ledger']))):
            bad=copy.deepcopy(row);bad['supplements'][0]['capacity'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                validate_versions(bad,LABELS,record(),tokenizer=CapacityTokenizer(6000))
        bad=copy.deepcopy(row)
        capacity=bad['supplements'][0]['capacity']
        capacity['ledger_length']=len(row['ledger'])
        capacity['charged_tokens']=sum(sum(e['usage'].values()) for e in row['ledger'])
        with self.assertRaises(ValueError):
            validate_versions(bad,LABELS,record(),tokenizer=CapacityTokenizer(6000))
        bad=copy.deepcopy(row);bad['supplements'][0].pop('capacity')
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=record())
        legacy=copy.deepcopy(bad);legacy.pop('supplement_capacity_policy')
        validate_model_boundary(legacy,LABELS,record=record())

    def test_capacity_stop_rederives_added_provider_observations(self):
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        row,_=self.run_case()
        row['supplements'][0]['outcomes'][0]['added_evidence_ids']=['O999999']
        row['candidate_diagnostics']=candidate_diagnostics(row)
        with self.assertRaises(ValueError):validate_model_boundary(row,LABELS,record=record())

    def test_context_blocked_expansion_keeps_findings_and_rechecks_later_group(self):
        row, calls = self.run_case()
        self.assert_retained_and_continued(row, calls)

    def test_budget_blocked_expansion_keeps_capacity_for_smaller_later_group(self):
        row, calls = self.run_case(expansion_tokens=9000, context_window=20000, total_budget=9000)
        self.assert_retained_and_continued(row, calls)

    def test_blocked_candidate_context_retains_the_packet_where_its_gap_is_valid(self):
        from tests.evidence.runtime.test_selective_supplements import item, LABELS as labels
        value = item()

        class ContextTokenizer:
            fingerprint = 'blocked-candidate-context'

            def count(self, messages):
                packet = expand_packet(json.loads(messages[1]['content'])['evidence'])
                return 6000 if any(c['category'] == 'SWC-107' and not c['deferred_evidence_ids']
                                   for c in packet['candidates']) else 100

        tokenizer = ContextTokenizer()
        calls = []

        def remote(url, payload, timeout):
            calls.append(copy.deepcopy(payload))
            packet = expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
            checks = {}
            for candidate in packet['candidates']:
                subset = select_packet(packet, [candidate['id']])
                if candidate['category'] == 'SWC-107':
                    report = next(f['id'] for f in subset['evidence'] if f['kind'] == 'report')
                    response = answer(subset, protection='unknown', verdict='insufficient', missing=[
                        dict(kind='candidate_context', evidence_id=report, affects='protection')])
                else:
                    response = answer(subset)
                checks.update(response['checks'])
            return dict(model='fixed14B', usage=dict(prompt_tokens=tokenizer.count(payload['messages']),
                                                   completion_tokens=100),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(dict(checks=checks))))])

        row = analyze_evidence(value, tokenizer, 'fixed14B', 'http://unused/v1', labels=labels,
            execution_steps=True, reasoning_method='grounded_evidence_v2', max_output_tokens=2200,
            context_window=5000, transport=remote,
            on_progress=lambda r: validate_model_boundary(r, labels, record=value))
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['prediction']['label'], 'SWC-104')
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(row['evidence_versions']), 1)
        self.assertEqual(row['final_evidence_packet'], row['evidence_packet'])
        self.assertNotIn('to_version', row['supplements'][0])
        self.assertEqual(row['checks'][1]['missing'][0]['kind'], 'candidate_context')
        validate_model_boundary(row, labels, record=value)

    def test_unknown_supplement_usage_still_stops_before_other_group(self):
        row, calls = self.run_case(expansion_tokens=100, failure='unknown_usage')
        self.assertEqual(row['status'], 'failed')
        self.assertIsNone(row['prediction'])
        self.assertIsNone(row['usage'])
        self.assertEqual(len(calls), 4)
        self.assertEqual(row['ledger'][-1]['status'], 'failed')

    def test_failed_supplement_transport_still_stops_before_other_group(self):
        row, calls = self.run_case(expansion_tokens=100, failure='transport')
        self.assertEqual(row['status'], 'failed')
        self.assertIsNone(row['prediction'])
        self.assertIsNone(row['usage'])
        self.assertEqual(len(calls), 4)
        self.assertEqual(row['reason'], 'Fixture transport failure')


if __name__ == '__main__':
    unittest.main()
