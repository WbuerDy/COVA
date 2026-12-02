"""Sampling identity is verified at the offline transport and replay boundaries."""
import copy
import inspect
import io
import json
import unittest
from unittest.mock import patch

from contract_evidence.baselines import direct_report
from contract_evidence.baselines import elsa_baseline
from contract_evidence.evidence.runtime import evidence_inference
from contract_evidence.common.schema import digest
from scripts.experiments import run_smartbugs_evidence as runner
from scripts.experiments import run_three_way_experiment as three_way
from tests.baselines import test_direct_report as direct_helpers
from tests.baselines import test_elsa_baseline as elsa_helpers
from tests.evidence.protocol import test_evidence_steps as step_helpers
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.experiments.test_smartbugs_evidence_runner import configuration, source_record, LABELS


class TemperatureProtocolTests(unittest.TestCase):
    def direct(self, temperature=1, **kwargs):
        self.assertIn('temperature', inspect.signature(direct_report.analyze_direct_report).parameters)
        tokenizer = direct_helpers.FixedTokenizer(20)
        remote = direct_helpers.Responses(tokenizer)
        row = direct_report.analyze_direct_report(direct_helpers.sample(), tokenizer, 'fixed',
            'http://unused/v1', temperature=temperature, transport=remote, **kwargs)
        return row, remote.requests

    def elsa(self, temperature=1, **kwargs):
        self.assertIn('temperature', inspect.signature(elsa_baseline.analyze_elsa_report).parameters)
        remote = elsa_helpers.Responses()
        row = elsa_baseline.analyze_elsa_report(elsa_helpers.record(), elsa_helpers.FixedTokenizer(),
            'fixed', 'http://unused/v1', temperature=temperature, transport=remote,
            tool_reports=elsa_helpers.reports(), author_assets=elsa_helpers.ASSETS, **kwargs)
        return row, remote.requests

    def ours(self, temperature=1, correction=False, **kwargs):
        self.assertIn('temperature', inspect.signature(evidence_inference.analyze_evidence).parameters)
        case = step_helpers.StepProtocolTests(); case.setUp()
        tokenizer, requests = Tokenizer(), []
        def remote(url, payload, timeout):
            requests.append(copy.deepcopy(payload))
            value = case.value()
            if correction and len(requests) == 1:
                value['checks']['C1']['reason'] = 'x' * 100
            return dict(model=payload['model'], usage=dict(prompt_tokens=tokenizer.count(payload['messages']),
                completion_tokens=90), choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
        row = evidence_inference.analyze_evidence(case.record, tokenizer, 'fixed', 'http://unused/v1',
            labels=step_helpers.LABELS, execution_steps=True, temperature=temperature, transport=remote, **kwargs)
        return row, requests

    def test_every_actual_request_and_pending_result_preserve_temperature_without_request_seed(self):
        for name in ('direct', 'elsa', 'ours'):
            with self.subTest(method=name):
                snapshots = []
                row, requests = getattr(self, name)(on_progress=snapshots.append)
                self.assertEqual(row['status'], 'ok')
                self.assertEqual(row['temperature'], 1)
                self.assertTrue(requests)
                for entry, payload in zip(row['ledger'], requests):
                    self.assertEqual(payload['temperature'], 1)
                    self.assertEqual(entry['temperature'], 1)
                    self.assertEqual(entry['request_sha256'], digest(payload))
                    self.assertNotIn('seed', payload)
                self.assertTrue(all(s['temperature'] == 1 for s in snapshots))

    def test_correction_retains_temperature(self):
        row, requests = self.ours(correction=True)
        self.assertEqual((row['status'], len(requests)), ('ok', 2))
        self.assertEqual([p['temperature'] for p in requests], [1, 1])

    def test_dry_run_records_temperature_and_performs_no_transport(self):
        for name in ('direct', 'elsa', 'ours'):
            with self.subTest(method=name):
                row, requests = getattr(self, name)(temperature=.7, dry_run=True)
                self.assertEqual(row['temperature'], .7)
                self.assertEqual((row['calls'], requests), (0, []))

    def test_supplement_and_selection_requests_retain_temperature(self):
        from tests.evidence.runtime.test_evidence_grounded_runtime import GroundedRuntimeTests
        from tests.evidence.runtime.test_evidence_supplement import library_record, LABELS as library_labels
        from tests.evidence.protocol.test_evidence_grounded import answer, selection_answer
        from tests.evidence.protocol.test_evidence_reasoning import ignored, LABELS as grounded_labels
        from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
        harness = GroundedRuntimeTests()
        def supplement(data, number):
            packet = expand_packet(data['evidence'])
            summary = next(f for f in packet['evidence'] if f['kind'] == 'library_summary')
            if number == 1:
                return answer(packet, protection='unknown', verdict='insufficient',
                    missing=[dict(kind='library_body', evidence_id=summary['id'], affects='protection')])
            return answer(packet)
        row, requests = harness.run_case(library_record(), supplement, library_labels, temperature=1)
        self.assertEqual(row['status'], 'ok')
        self.assertTrue(any(e['phase'] == 'supplement_evidence' for e in row['ledger']))
        self.assertEqual([p['temperature'] for p in requests], [1, 1])
        item = ignored(); item['evidence'].append(dict(item['evidence'][0], id='r2', category='SWC-107'))
        def selection(data, number):
            if 'group_checks' in data:
                return selection_answer(data, 'C2')
            packet = expand_packet(data['evidence']); checks = {}
            for candidate in packet['candidates']:
                checks.update(answer(select_packet(packet, [candidate['id']]))['checks'])
            return dict(checks=checks)
        row, requests = harness.run_case(item, selection, grounded_labels, temperature=1)
        self.assertEqual(row['status'], 'ok')
        self.assertTrue(any(e['phase'] == 'selection' for e in row['ledger']))
        self.assertEqual([p['temperature'] for p in requests], [1, 1])

    def test_invalid_sampling_values_are_rejected_before_transport(self):
        for name in ('direct', 'elsa', 'ours'):
            for value in (True, False, None, '1', float('nan'), float('inf'), -0.1, 2.01, 10**400):
                with self.subTest(method=name, value=value), self.assertRaisesRegex(ValueError, 'temperature'):
                    getattr(self, name)(temperature=value, dry_run=True)

    def test_http_request_serialization_retains_sampling_for_all_three_methods(self):
        tokenizer = direct_helpers.FixedTokenizer(20)
        case = step_helpers.StepProtocolTests(); case.setUp()
        seen = []
        def urlopen(request, timeout):
            payload = json.loads(request.data)
            seen.append(payload)
            if payload['messages'][0]['content'] == direct_report.INSTRUCTION:
                content = json.dumps(dict(findings=[]))
            elif payload['messages'][0]['content'] == case.mod.instruction(case.packet):
                content = json.dumps(case.value())
            else:
                content = ('Contract C.' if len(payload['messages']) == 2 else
                           'SWC-107: Vulnerability line number: 2')
            return io.BytesIO(json.dumps(dict(model=payload['model'],
                usage=dict(prompt_tokens=20, completion_tokens=7),
                choices=[dict(finish_reason='stop', message=dict(content=content))])).encode())
        with patch('contract_evidence.runtime.prediction.urllib.request.urlopen', side_effect=urlopen):
            direct = direct_report.analyze_direct_report(direct_helpers.sample(), tokenizer,
                'fixed', 'http://unused/v1', temperature=1)
            ours = evidence_inference.analyze_evidence(case.record, tokenizer, 'fixed',
                'http://unused/v1', labels=step_helpers.LABELS, execution_steps=True, temperature=1)
            elsa = elsa_baseline.analyze_elsa_report(elsa_helpers.record(), tokenizer,
                'fixed', 'http://unused/v1', tool_reports=elsa_helpers.reports(),
                author_assets=elsa_helpers.ASSETS, temperature=1)
        self.assertEqual([row['status'] for row in (direct, ours, elsa)], ['ok'] * 3)
        self.assertEqual(len(seen), sum(row['calls'] for row in (direct, ours, elsa)))
        self.assertTrue(all(p['temperature'] == 1 and 'seed' not in p for p in seen))

    def test_temperature_tampering_is_rejected_and_absent_legacy_temperature_is_zero(self):
        validators = dict(direct=direct_report.project_direct_report,
            elsa=elsa_baseline.project_elsa_report,
            ours=lambda row: runner.validate_model_boundary(row, step_helpers.LABELS))
        for name, validate in validators.items():
            with self.subTest(method=name):
                row, _ = getattr(self, name)()
                validate(row)
                for location in ('row', 'ledger'):
                    changed = copy.deepcopy(row)
                    (changed if location == 'row' else changed['ledger'][0])['temperature'] = 0
                    with self.assertRaises(ValueError):
                        validate(changed)
                legacy, _ = getattr(self, name)(temperature=0)
                legacy.pop('temperature')
                for entry in legacy['ledger']:
                    entry.pop('temperature')
                validate(legacy)
                legacy['temperature'] = 1
                with self.assertRaises(ValueError):
                    validate(legacy)

    def test_runner_passes_temperature_and_preflight_identity_cannot_mix_temperatures(self):
        config = dict(configuration(), temperature=1)
        tokenizer = Tokenizer()
        config['tokenizer_sha256'] = tokenizer.fingerprint
        record = source_record()
        row = runner.call_evidence(record, LABELS, tokenizer, config, dry_run=True)
        self.assertEqual(row.get('temperature'), 1)
        runner.validate_rows([record], [row], LABELS, config)
        with self.assertRaisesRegex(ValueError, 'temperature'):
            runner.validate_rows([record], [dict(row, temperature=0)], LABELS, config)
        self.assertEqual(three_way.call_args(config, tokenizer, LABELS)['temperature'], 1)
        self.assertEqual(runner.FIXED['temperature'], 1)
        with self.assertRaisesRegex(ValueError, 'temperature'):
            runner.validate_config(dict(config, temperature=True))

    def test_three_way_rejects_zero_temperature_as_temperature_one_even_without_calls(self):
        row, _ = self.direct(temperature=0, dry_run=True)
        row['execution_state'] = 'terminal'
        config = dict(model='fixed', temperature=1, tokenizer_sha256=row['tokenizer_sha256'],
            max_output_tokens=4096, context_window=98304, total_budget=1048576)
        with self.assertRaisesRegex(ValueError, 'temperature'):
            three_way.validate_terminal_row(row, direct_helpers.sample(), config)


if __name__ == '__main__':
    unittest.main()
