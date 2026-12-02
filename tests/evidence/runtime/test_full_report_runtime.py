"""All supported checks survive without a paid principal-selection phase."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary, validate_request_plan
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.evidence.protocol.test_evidence_reasoning import ignored, LABELS


class FullReportRuntimeTests(unittest.TestCase):
    def run_case(self, item, *, full_report=True, candidate_discovery=None, total_budget=1048576):
        calls = []; tokenizer = Tokenizer()
        def transport(url, payload, timeout):
            calls.append(copy.deepcopy(payload))
            data = json.loads(payload['messages'][1]['content'])
            self.assertNotIn('group_checks', data)
            packet = expand_packet(data['evidence'])
            checks = {}
            for c in packet['candidates']:
                checks.update(answer(select_packet(packet, [c['id']]))['checks'])
            return dict(model='fixed', usage=dict(prompt_tokens=tokenizer.count(payload['messages']), completion_tokens=100),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(dict(checks=checks))))])
        row = analyze_evidence(item, tokenizer, 'fixed', 'http://unused/v1', labels=LABELS,
            execution_steps=True, reasoning_method='grounded_evidence_v2', transport=transport,
            full_report=full_report, candidate_discovery=candidate_discovery, temperature=1,
            total_budget=total_budget,
            on_progress=lambda r: validate_model_boundary(r, LABELS, record=item))
        validate_request_plan(row, dict(total_budget=total_budget, context_window=98304, max_output_tokens=4096))
        return row, calls

    def test_multiple_categories_remain_supported_without_selection_or_reservation(self):
        item = ignored(); item['evidence'].append(dict(item['evidence'][0], id='r2', category='SWC-107'))
        row, calls = self.run_case(item)
        self.assertEqual(row['status'], 'ok')
        self.assertIsNone(row['prediction'])
        self.assertEqual(len(calls), 1)
        self.assertEqual(len([c for c in row['checks'] if c['verdict'] == 'supported']), 2)
        self.assertEqual(row['request_plan']['selection_reserve_tokens'], 0)
        self.assertEqual(row['planned_calls'], len(row['request_plan']['groups']))
        self.assertEqual(row['usage']['output_tokens'], 100)
        self.assertTrue(all(call['temperature'] == 1 for call in calls))
        bad = copy.deepcopy(row); bad['prediction'] = dict(label='SWC-104', location=['C1'], evidence=['O1'])
        with self.assertRaises(ValueError): validate_model_boundary(bad, LABELS, record=item)

    def test_discovery_enters_actual_strict_workflow_and_replay_checks_provenance(self):
        item = dict(ignored(), evidence=[])
        row, calls = self.run_case(item, candidate_discovery='source_patterns_v1')
        self.assertEqual(row['status'], 'ok')
        self.assertGreater(len(row['evidence_packet']['candidates']), 0)
        self.assertTrue(row['candidate_discovery_audit']['generated_reports'])
        self.assertNotIn(item['source'], json.dumps(calls))
        bad = copy.deepcopy(row); bad['candidate_discovery_audit']['generated_reports'] = []
        with self.assertRaises(ValueError): validate_model_boundary(bad, LABELS, record=item)

    def test_discovery_does_not_bypass_budget_or_invent_no_target(self):
        row, calls = self.run_case(dict(ignored(), evidence=[]), candidate_discovery='source_patterns_v1', total_budget=1)
        self.assertEqual(row['reason'], 'evidence_request_exceeds_budget')
        self.assertEqual(calls, [])
        self.assertIsNone(row['prediction'])

    def test_full_report_flag_is_not_silently_accepted_for_legacy_joint_protocol(self):
        with self.assertRaises(ValueError):
            analyze_evidence(ignored(), Tokenizer(), 'fixed', 'http://unused/v1',
                             labels=LABELS, full_report=True, dry_run=True)

    def test_runner_forwards_discovery_and_full_report_to_real_preflight(self):
        from scripts.experiments.run_smartbugs_evidence import call_evidence, FIXED
        config = dict(FIXED, api_base='http://unused/v1', timeout=30, execution_steps=True,
                      reasoning_method='grounded_evidence_v2', full_report=True,
                      candidate_discovery='source_patterns_v1')
        item = dict(ignored(), evidence=[], upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
        row = call_evidence(item, LABELS, Tokenizer(), config, dry_run=True)
        self.assertTrue(row.get('full_report'))
        self.assertTrue(row['candidate_discovery_audit']['generated_reports'])
        self.assertEqual(row['request_plan']['selection_reserve_tokens'], 0)
        self.assertEqual(row['temperature'], 1)

    def test_full_report_comparison_scores_all_supported_categories(self):
        from scripts.experiments.run_smartbugs_evidence import build_comparison, DATASETS
        item = dict(ignored(), id='sample', truth='SWC-104')
        item['evidence'].append(dict(item['evidence'][0], id='r2', category='SWC-107'))
        row, _ = self.run_case(item)
        config = dict(model='fixed', tokenizer_sha256=Tokenizer.fingerprint, temperature=1,
                      total_budget=1048576, context_window=98304, max_output_tokens=4096,
                      datasets=[DATASETS['SmartBugs-curated']], full_report=True,
                      evaluation_labels=LABELS,model_path='unused',api_base='http://unused/v1',
                      server_seed=42,mode='evidence_only')
        report = build_comparison([item], LABELS, config, {}, [row])
        self.assertEqual(report['evidence_only']['contract_metrics']['counts'], dict(TP=0, FP=1, FN=0))
        self.assertEqual(report['evidence_only']['ledger_cost']['calls'], 1)
        from contract_evidence.common.taxonomy import SMARTBUGS_LEGACY_UNION_FAMILY_POLICY
        config.update(output_policy='supported_families_v1', evaluation_policy='elsa_supported_family_v1',
                      family_policy=SMARTBUGS_LEGACY_UNION_FAMILY_POLICY)
        full = build_comparison([item], LABELS, config, {}, [row])
        self.assertEqual(full['primary_metric'], 'elsa_contract_f1')
        self.assertEqual(full['evidence_only']['elsa_contract_metrics']['counts'], dict(TP=0, FP=1, FN=0))
        self.assertEqual(full['evidence_only']['ledger_cost']['calls'], 1)
