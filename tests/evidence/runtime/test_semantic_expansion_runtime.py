"""Runtime policy and unresolved coverage survive local rebuilds and replay."""
import contextlib
import copy
import io
import json
import unittest

from contract_evidence.common.schema import digest
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.evidence.runtime.evidence_supplement import EvidenceCache, validate_history, validate_versions
from tests.evidence.model.test_evidence_packet import record, LABELS
from tests.evidence.model.test_semantic_alignment_packet import canned_transport, Tokenizer
from tests.evidence.protocol.test_evidence_reasoning import ignored
from tests.evidence.runtime.test_evidence_supplement import library_record, LABELS as LIBRARY_LABELS


def failed_record(with_report=True):
    value = ignored()
    value['tool_runs'][0]['status'] = 'failed'
    if not with_report:
        value['evidence'] = []
    return value


class SemanticExpansionRuntimeTests(unittest.TestCase):
    def test_source_free_gap_count_is_strict_and_survives_candidate_restriction(self):
        from contract_evidence.evidence.model.evidence_groups import select_packet
        packet = prepare_evidence(failed_record(), LABELS)['packet']
        self.assertEqual(packet['coverage']['unassessed_opaque_region_count'], 0)
        self.assertEqual(packet['coverage']['unresolved_gap_count'], 1)
        restricted = select_packet(packet, [])
        self.assertEqual(restricted['coverage']['unresolved_gap_count'], 1)
        self.assertEqual(len(restricted['semantic_alignment']['coverage_markers']), 1)
        validate_packet(restricted)
        for bad in (True, -1, '1', 0):
            altered = copy.deepcopy(packet)
            altered['coverage']['unresolved_gap_count'] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_packet(altered)
        altered = copy.deepcopy(packet)
        altered['semantic_alignment']['coverage_markers'][0]['source'] = 'PRIVATE_SOURCE'
        with self.assertRaises(ValueError):
            validate_packet(altered)
        self.assertNotIn('PRIVATE_', json.dumps(packet))

    def test_nondefault_cap_survives_preparation_focus_and_rebuild(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence as grounded
        from contract_evidence.evidence.model.evidence_groups import select_packet
        for prepare in (prepare_evidence, grounded):
            with self.subTest(prepare=prepare.__module__):
                prepared = prepare(ignored(), LABELS, alignment_k_hop=0, max_ambiguity_sinks=2)
                packet = prepared['packet']
                self.assertEqual(packet['semantic_alignment']['max_ambiguity_sinks'], 2)
                self.assertEqual(packet['semantic_alignment']['k_hop'], 0)
                self.assertEqual(select_packet(packet, [])['semantic_alignment']['max_ambiguity_sinks'], 2)
                rebuilt = prepare(ignored(), LABELS, alignment_k_hop=0, max_ambiguity_sinks=2)
                self.assertEqual(packet, rebuilt['packet'])
                for bad in (True, 0, -1, 1.5, '2'):
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        prepare(ignored(), LABELS, max_ambiguity_sinks=bad)

    def test_library_supplement_cache_separates_effective_caps(self):
        from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence
        cache = EvidenceCache()
        for cap in (2, 5, 2):
            with self.subTest(cap=cap):
                prepared = prepare_evidence(library_record(), LIBRARY_LABELS, max_ambiguity_sinks=cap)
                packet = prepared['packet']
                summary = next(f for f in packet['evidence'] if f['kind'] == 'library_summary')
                request = dict(candidate_id=packet['candidates'][0]['id'], kind='library_body', evidence_id=summary['id'])
                added = supplement_evidence(library_record(), LIBRARY_LABELS, packet, prepared['audit']['id_maps'], [request], cache=cache)
                self.assertEqual(added['outcomes'][0]['status'], 'added')
                self.assertEqual(added['packet']['semantic_alignment']['max_ambiguity_sinks'], cap)
                repeated = supplement_evidence(library_record(), LIBRARY_LABELS, added['packet'], added['identity'], [request], cache=cache)
                self.assertEqual(repeated['packet'], added['packet'])
                self.assertEqual(repeated['outcomes'][0]['status'], 'no_new_facts')

    def test_grounded_supplement_shared_cache_rederives_each_cap(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence as grounded, supplement_evidence
        cache = EvidenceCache()
        for cap in (2, 5, 2):
            prepared = grounded(library_record(), LIBRARY_LABELS, max_ambiguity_sinks=cap)
            packet = prepared['packet']
            summary = next(f for f in packet['evidence'] if f['kind'] == 'library_summary')
            request = dict(candidate_id=packet['candidates'][0]['id'], kind='library_body', evidence_id=summary['id'])
            added = supplement_evidence(library_record(), LIBRARY_LABELS, packet, prepared['audit']['id_maps'], [request], cache=cache)
            self.assertEqual(added['outcomes'][0]['status'], 'added')
            self.assertEqual(added['packet']['semantic_alignment']['max_ambiguity_sinks'], cap)

    def test_discovery_and_live_runtime_preserve_nondefault_cap(self):
        from contract_evidence.collection.candidate_discovery import discover_candidates, POLICY
        _, audit = discover_candidates(ignored(), LABELS, max_ambiguity_sinks=2)
        self.assertEqual(audit['max_ambiguity_sinks'], 2)
        row = analyze_evidence(ignored(), Tokenizer(), 'offline', 'http://unused', labels=LABELS,
                               candidate_discovery=POLICY, max_ambiguity_sinks=2, dry_run=True)
        self.assertEqual(row['evidence_packet']['semantic_alignment']['max_ambiguity_sinks'], 2)
        self.assertEqual(row['candidate_discovery_audit']['max_ambiguity_sinks'], 2)
        validate_versions(row, LABELS, ignored(), cache=EvidenceCache())
        for bad in (True, 0, -1, '2'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                discover_candidates(ignored(), LABELS, max_ambiguity_sinks=bad)

    def test_failed_run_boundary_blocks_refuted_no_target_and_history(self):
        value = failed_record()
        packet = prepare_evidence(value, LABELS)['packet']
        row = analyze_evidence(value, Tokenizer(), 'offline', 'http://unused', labels=LABELS,
                               transport=canned_transport(packet, 'refuted'))
        self.assertEqual((row['status'], row['reason']), ('incomplete', 'opaque_evidence_gap'))
        self.assertIsNone(row['prediction'])
        self.assertTrue(row['checks'])
        self.assertTrue(all(c['verdict'] == 'refuted' for c in row['checks']))
        validate_history(row, LABELS)
        forged = copy.deepcopy(row)
        forged.update(status='ok', prediction=forged['groups'][0]['prediction'])
        with self.assertRaisesRegex(ValueError, 'opaque'):
            validate_history(forged, LABELS)

    def test_valid_supported_report_from_failed_run_stays_reportable(self):
        value = failed_record()
        packet = prepare_evidence(value, LABELS)['packet']
        row = analyze_evidence(value, Tokenizer(), 'offline', 'http://unused', labels=LABELS,
                               transport=canned_transport(packet, 'supported'))
        self.assertEqual((row['status'], row['prediction']['label']), ('ok', 'SWC-104'))
        self.assertEqual(row['evidence_audit']['original_reports'], value['evidence'])
        validate_history(row, LABELS)

    def test_boundary_without_candidates_stops_before_transport(self):
        def forbidden(*args):
            self.fail('Boundary-only record must not call the model')
        row = analyze_evidence(failed_record(False), Tokenizer(), 'offline', 'http://unused',
                               labels=LABELS, transport=forbidden)
        self.assertEqual((row['status'], row['reason'], row['calls']), ('incomplete', 'opaque_evidence_gap', 0))
        self.assertIsNone(row['prediction'])

    def test_noise_only_reports_are_retained_locally_without_transport(self):
        value = record('contract C {}')
        value['evidence'] = [dict(id='style', source='slither', tool_run_id='PRIVATE_RUN_CANARY',
                                  category='benchmark_other', detector='naming-convention')]
        archive_labels = dict(LABELS, benchmark_other='Other reviewed findings')
        def forbidden(*args):
            self.fail('Archive-only reports must not call the model')
        row = analyze_evidence(value, Tokenizer(), 'offline', 'http://unused', labels=archive_labels, transport=forbidden)
        self.assertEqual((row['reason'], row['calls']), ('no_candidate_evidence', 0))
        self.assertEqual(row['evidence_packet']['candidates'], [])
        self.assertEqual(row['evidence_audit']['original_reports'], value['evidence'])
        groups = row['evidence_audit']['aligned']['semantic_alignment']['groups']
        self.assertEqual(groups[0]['opaque_tier'], 'NOISE')
        self.assertEqual(groups[0]['routing_policy']['samples'], 0)
        self.assertIsNone(groups[0]['evidence_slice'])

    def test_history_rejects_cap_policy_rewrite_and_uses_bound_cap_on_reprepare(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence as grounded
        from tests.evidence.protocol.test_evidence_grounded import answer
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        def remote(url, payload, timeout):
            packet = expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
            return dict(model=payload['model'], usage=dict(prompt_tokens=Tokenizer().count(payload['messages']), completion_tokens=50),
                        choices=[dict(finish_reason='stop', message=dict(content=json.dumps(answer(packet))))])
        row = analyze_evidence(ignored(), Tokenizer(), 'offline', 'http://unused', labels=LABELS,
                               execution_steps=True, reasoning_method='grounded_evidence_v2',
                               max_ambiguity_sinks=2, transport=remote)
        self.assertEqual(row['status'], 'ok')
        cache = EvidenceCache()
        validate_versions(row, LABELS, ignored(), cache=cache)
        validate_history(row, LABELS, cache=cache)
        self.assertEqual(row['final_evidence_packet']['semantic_alignment'], grounded(ignored(), LABELS, max_ambiguity_sinks=2)['packet']['semantic_alignment'])
        altered = copy.deepcopy(row)
        altered['max_ambiguity_sinks'] = 5
        with self.assertRaisesRegex(ValueError, 'policy'):
            validate_history(altered, LABELS, cache=cache)
        rewritten = copy.deepcopy(row)
        rewritten['max_ambiguity_sinks'] = 5
        for packet in ([rewritten['evidence_packet'], rewritten['final_evidence_packet']]
                       + [v['packet'] for v in rewritten['evidence_versions']]):
            packet['semantic_alignment']['max_ambiguity_sinks'] = 5
        with self.assertRaisesRegex(ValueError, 'policy'):
            validate_history(rewritten, LABELS, cache=cache)
        altered = copy.deepcopy(row)
        altered['evidence_versions'][0]['packet']['semantic_alignment']['max_ambiguity_sinks'] = 5
        altered['evidence_versions'][0]['packet_sha256'] = digest(altered['evidence_versions'][0]['packet'])
        with self.assertRaises(ValueError):
            validate_versions(altered, LABELS, ignored(), cache=cache)

    def test_general_workflow_empty_boundary_and_nondefault_policy(self):
        from contract_evidence.runtime.workflow import analyze
        value = failed_record(False)
        value['upstream_cost'] = dict(calls=0, usage=dict(input_tokens=0, output_tokens=0))
        row = analyze(value, Tokenizer(), 'offline', 'http://unused', labels=LABELS,
                      total_budget=1000000, context_window=1000000,
                      max_ambiguity_sinks=2, transport=lambda *a: self.fail('Boundary-only transport'))
        self.assertEqual((row['status'], row['reason'], row['calls']), ('incomplete', 'opaque_evidence_gap', 0))
        self.assertEqual(row['semantic_alignment']['max_ambiguity_sinks'], 2)

    def test_general_workflow_refuted_candidates_cannot_close_failed_tool_boundary(self):
        from contract_evidence.runtime.workflow import analyze
        from tests.runtime.test_workflow import sample, Responses, TestTokenizer
        value = sample()
        value['tool_runs'][0]['status'] = 'failed'
        remote = Responses(verdict='refuted')
        def respond(url, payload, timeout):
            response = remote(url, payload, timeout)
            message = response['choices'][0]['message']
            content = json.loads(message['content'])
            if content.get('label') == 'no_target':
                content['location'] = []
                message['content'] = json.dumps(content)
            return response
        row = analyze(value, TestTokenizer(), 'offline', 'http://unused', labels=LABELS,
                      total_budget=1000000, context_window=1000000, transport=respond)
        self.assertEqual((row['status'], row['reason']), ('incomplete', 'opaque_evidence_gap'))
        self.assertIsNone(row['prediction'])
        self.assertTrue(all(check['verdict'] == 'refuted' for check in row['checks']))

    def test_taxonomy_projection_keeps_routed_candidate_inventory_consistent(self):
        from tests.evidence.model.test_evidence_packet import SOLIDIFI_LABELS
        prepared = prepare_evidence(ignored(), SOLIDIFI_LABELS, max_ambiguity_sinks=2)
        aligned = prepared['audit']['aligned']
        self.assertEqual(set(aligned['semantic_alignment']['routed_candidate_ids']),
                         {candidate['id'] for candidate in aligned['candidates']})
        self.assertEqual({candidate['category'] for candidate in prepared['packet']['candidates']},
                         {'solidifi_unchecked_send', 'solidifi_unhandled_exceptions'})

    def test_inspect_cli_exposes_effective_cap(self):
        import argparse
        from contract_evidence.runtime.joint_cli import add_commands, run_command
        parser = argparse.ArgumentParser()
        add_commands(parser.add_subparsers(dest='command'))
        args = parser.parse_args(['inspect', '--records', 'in', '--output', 'out', '--max-ambiguity-sinks', '2'])
        saved = {}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_command(args, lambda _: [ignored()], lambda path, data: saved.update(data=data)), 0)
        self.assertEqual(saved['data'][0]['semantic_alignment']['max_ambiguity_sinks'], 2)


if __name__ == '__main__':
    unittest.main()
