"""Candidate-level stopping reasons must survive group-level aggregation."""
import copy
import unittest


def result_fixture():
    packet = dict(candidates=[
        dict(id='C1', category='A', evidence_ids=['O1', 'D1']),
        dict(id='C2', category='B', evidence_ids=['O1', 'D1'], deferred_evidence_ids=['O2']),
        dict(id='C3', category='C', evidence_ids=['O1']),
    ], evidence=[dict(id='O1', kind='operation'), dict(id='D1', kind='call_relation')])
    return dict(id='mixed', status='incomplete', reason='supplement_no_new_facts',
        evidence_packet=packet, final_evidence_packet=copy.deepcopy(packet),
        checks=[dict(candidate_id='C1', verdict='insufficient', evidence=['O1'],
                     missing=[dict(kind='risk_relation', evidence_id='O1')]),
                dict(candidate_id='C2', verdict='insufficient', evidence=[],
                     missing=[dict(kind='call_target', evidence_id='D1')])],
        supplements=[dict(group_index=0, round=1, from_version=0,
            status='supplement_no_new_facts', requests=[
                dict(candidate_id='C1', kind='risk_relation', evidence_id='O1'),
                dict(candidate_id='C2', kind='call_target', evidence_id='D1')], outcomes=[
                dict(candidate_id='C1', kind='risk_relation', evidence_id='O1',
                     status='no_new_facts', added_evidence_ids=[]),
                dict(candidate_id='C2', kind='call_target', evidence_id='D1',
                     status='unavailable', added_evidence_ids=[])])])


class CandidateDiagnosticsTests(unittest.TestCase):
    def diagnose(self, row):
        from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics
        return candidate_diagnostics(row)

    def test_mixed_group_outcomes_are_attributed_per_candidate_without_mutation(self):
        row = result_fixture()
        before = copy.deepcopy(row)
        a, b, unreviewed = self.diagnose(row)
        self.assertEqual(a['stop_reasons'], ['supplement_no_new_facts'])
        self.assertEqual(b['stop_reasons'], ['supplement_unavailable'])
        self.assertIn('review_existing_evidence', a['next_actions'])
        self.assertIn('inspect_dependency_binding', b['next_actions'])
        self.assertIn('inspect_deferred_context', b['next_actions'])
        self.assertEqual(unreviewed['verdict'], 'unreviewed')
        self.assertEqual(unreviewed['stop_reasons'], ['not_reviewed'])
        self.assertEqual(row, before)

    def test_one_candidate_can_have_both_no_new_facts_and_unavailable(self):
        row = result_fixture()
        event = row['supplements'][0]
        for item in event['requests'] + event['outcomes']:
            item['candidate_id'] = 'C1'
        a = self.diagnose(row)[0]
        self.assertEqual(a['stop_reasons'], ['supplement_no_new_facts', 'supplement_unavailable'])
        self.assertEqual(len(a['history']), 2)

    def test_round_limit_keeps_current_gaps_separate_from_historical_outcomes(self):
        row = result_fixture()
        row['supplements'].append(dict(group_index=0, round=2, status='supplement_round_limit',
            requests=[dict(candidate_id='C1', kind='state_binding', evidence_id='D1')], outcomes=[]))
        row['checks'][0]['missing'] = [dict(kind='state_binding', evidence_id='D1')]
        row['checks'][0]['assessment'] = dict(missing=[dict(kind='state_binding', evidence_id='D1', affects='protection')])
        a = self.diagnose(row)[0]
        self.assertEqual(a['stop_reasons'], ['supplement_round_limit'])
        self.assertEqual(a['missing'], [dict(kind='state_binding', evidence_id='D1', affects='protection')])
        self.assertEqual(a['history'][0]['provider_status'], 'no_new_facts')
        self.assertIsNone(a['history'][1]['provider_status'])
        self.assertIn('review_budget_or_round_limit', a['next_actions'])

    def test_unreviewed_proposal_does_not_consume_pending_context(self):
        for status in ('supplement_budget_or_context_exhausted', 'transport failed'):
            with self.subTest(status=status):
                row = result_fixture()
                old = copy.deepcopy(row['evidence_packet'])
                proposed = copy.deepcopy(old)
                proposed['candidates'][1]['deferred_evidence_ids'] = []
                proposed['candidates'][1]['evidence_ids'].append('O2')
                row['evidence_versions'] = [dict(packet=old), dict(packet=proposed)]
                row['final_evidence_packet'] = proposed
                row['supplements'][0].update(status=status, to_version=1)
                row['supplements'][0]['outcomes'][1].update(status='added', added_evidence_ids=['O2'])
                b = self.diagnose(row)[1]
                self.assertEqual(b['reviewed_evidence_version'], 0)
                self.assertEqual(b['deferred_evidence_count'], 1)
                self.assertFalse(b['history'][0]['rechecked'])
                self.assertEqual(b['stop_reasons'], [status])

    def test_selective_recheck_only_advances_the_reviewed_candidate(self):
        row = result_fixture()
        after = copy.deepcopy(row['evidence_packet'])
        after['candidates'][1]['deferred_evidence_ids'] = []
        row['evidence_versions'] = [dict(packet=row['evidence_packet']), dict(packet=after)]
        row['supplements'][0].update(status='rechecked', to_version=1, rechecked_candidate_ids=['C1'])
        a, b, _ = self.diagnose(row)
        self.assertEqual(a['reviewed_evidence_version'], 1)
        self.assertEqual(b['reviewed_evidence_version'], 0)
        self.assertEqual(b['deferred_evidence_count'], 1)
        self.assertEqual(a['stop_reasons'], ['unresolved_evidence'])

    def test_resolved_candidate_has_no_active_gaps_or_stops_but_keeps_history(self):
        row = result_fixture()
        row['checks'][0].update(verdict='supported', missing=[])
        a = self.diagnose(row)[0]
        self.assertEqual(a['verdict'], 'supported')
        self.assertEqual(a['missing'], [])
        self.assertEqual(a['stop_reasons'], [])
        self.assertEqual(a['next_actions'], [])
        self.assertEqual(len(a['history']), 1)

    def test_legacy_missing_requests_do_not_invent_a_root_cause(self):
        row = result_fixture()
        row.pop('supplements')
        row['checks'][0].pop('missing')
        a = self.diagnose(row)[0]
        self.assertEqual(a['missing'], [])
        self.assertEqual(a['stop_reasons'], ['unresolved_evidence'])
        self.assertEqual(a['next_actions'], ['inspect_supplement_provider'])

    def test_projection_keeps_supported_findings_and_exposes_unresolved_details(self):
        from contract_evidence.evaluations.report_evaluation import project_supported_report
        row = result_fixture()
        row['checks'][0].update(verdict='supported', missing=[])
        report = project_supported_report(row)
        self.assertEqual([f['id'] for f in report['findings']], ['C1'])
        self.assertEqual(report['insufficient_candidate_ids'], ['C2'])
        self.assertEqual(report['candidate_diagnostics'][1]['stop_reasons'], ['supplement_unavailable'])
        self.assertEqual(report['unfinished_candidate_ids'], ['C3'])

    def test_stored_diagnostics_are_optional_but_cannot_be_forged(self):
        from contract_evidence.evidence.runtime.evidence_diagnostics import validate_diagnostics
        row = result_fixture()
        validate_diagnostics(row)
        row['candidate_diagnostics'] = self.diagnose(row)
        validate_diagnostics(row)
        row['candidate_diagnostics'][1]['stop_reasons'] = ['supplement_no_new_facts']
        with self.assertRaisesRegex(ValueError, 'diagnostics'):
            validate_diagnostics(row)


if __name__ == '__main__':
    unittest.main()
