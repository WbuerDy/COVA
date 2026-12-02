"""Semantic grouping remains source-free and cannot erase opaque coverage gaps."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from tests.collection.test_semantic_alignment import CALL_SOURCE, compiled, report


LABELS = {'SWC-104': 'Unchecked call', 'SWC-105': 'Unprotected withdrawal',
          'SWC-107': 'Reentrancy', 'no_target': 'No supported target'}
ASSEMBLY_SOURCE = '''pragma solidity ^0.4.26;
contract PrivateContractCanary {
 function privateFunctionCanary(address recipientCanary) public {
  recipientCanary.call("");
  assembly { let privateAssemblyCanary := 1 }
 }
}
'''


class Tokenizer:
    fingerprint = 'semantic-alignment-offline-test'

    def count(self, messages):
        return len(json.dumps(messages))


def canned_transport(packet, verdict):
    """Replace only the external model; projection and validation stay real."""
    facts = {f['id']: f for f in packet['evidence']}
    checks = {}
    for candidate in packet['candidates']:
        operation = next(k for k in candidate['evidence_ids'] if facts[k]['kind'] == 'operation')
        checks[candidate['id']] = dict(verdict=verdict, evidence=[operation],
                                        reason='Reviewed the retained operation', missing=[])
    first = packet['candidates'][0]
    prediction = dict(label=first['category'] if verdict == 'supported' else 'no_target',
                      evidence=checks[first['id']]['evidence'],
                      location=[first['id']] if verdict == 'supported' else [])

    def respond(url, payload, timeout):
        value = dict(checks=checks, prediction=prediction)
        return dict(model=payload['model'],
                    usage=dict(prompt_tokens=Tokenizer().count(payload['messages']), completion_tokens=50),
                    choices=[dict(finish_reason='stop', message=dict(content=json.dumps(value)))])
    return respond


class SemanticAlignmentPacketTests(unittest.TestCase):
    def prepared(self, value, **kwargs):
        prepared = prepare_evidence(value, LABELS, **kwargs)
        self.assertIn('semantic_alignment', prepared['packet'],
                      'Public packets must preserve controlled semantic grouping metadata')
        validate_packet(prepared['packet'])
        return prepared

    def test_conflict_public_projection_preserves_both_report_categories_and_links(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        value = compiled(CALL_SOURCE,
                         [report(CALL_SOURCE, 'PrivateReportCanaryS', quote=quote),
                          report(CALL_SOURCE, 'PrivateReportCanaryM', 'mythril', 'SWC-105', quote)],
                         filename='PrivateFileCanary.sol', truth='PrivateTruthCanary')
        prepared = self.prepared(value)
        packet = prepared['packet']
        groups = packet['semantic_alignment']['groups']
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]['classification'], 'conflict')
        self.assertEqual(groups[0]['categories'], ['SWC-105', 'SWC-107'])
        self.assertEqual({c['category'] for c in packet['candidates']}, {'SWC-105', 'SWC-107'})
        reports = [f for f in packet['evidence'] if f['kind'] == 'report']
        self.assertEqual({r['category'] for r in reports}, {'SWC-105', 'SWC-107'})
        self.assertEqual(set(groups[0]['report_ids']), {r['id'] for r in reports})
        self.assertEqual(set(groups[0]['candidate_ids']), {c['id'] for c in packet['candidates']})
        self.assertTrue(all(c['alignment_metadata']['group_ids'] == [groups[0]['id']]
                            for c in packet['candidates']))
        wire = json.dumps(packet)
        for canary in ('Private', 'recipientCanary', 'privateFunctionCanary', '"compiler_ast":',
                       'location_range', 'source_byte_range', 'bytecode_location'):
            self.assertNotIn(canary, wire)
        self.assertIn('PrivateFileCanary.sol', json.dumps(prepared['audit']))

    def test_packet_rejects_raw_group_text_bad_links_and_fabricated_vote_types(self):
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 's', lines=[4])])
        packet = self.prepared(value)['packet']
        for change in (lambda p: p['semantic_alignment']['groups'][0].update(source='PrivateSourceCanary'),
                       lambda p: p['semantic_alignment']['groups'][0].update(classification='PrivateLabelCanary'),
                       lambda p: p['semantic_alignment']['groups'][0].update(independent_tool_count=True),
                       lambda p: p['semantic_alignment']['groups'][0].update(candidate_ids=['C999999']),
                       lambda p: p['candidates'][0]['alignment_metadata'].update(group_ids=['A999999'])):
            altered = copy.deepcopy(packet)
            change(altered)
            with self.assertRaises(ValueError):
                validate_packet(altered)

    def test_no_alert_assembly_is_visible_and_stops_without_model_call(self):
        value = compiled(ASSEMBLY_SOURCE)
        packet = self.prepared(value)['packet']
        self.assertEqual(packet['candidates'], [])
        self.assertEqual(packet['coverage']['unassessed_opaque_region_count'], 1)
        self.assertEqual(len(packet['semantic_alignment']['groups']), 1)
        calls = []

        def forbidden_transport(*args):
            calls.append(args)
            raise AssertionError('Opaque-only source must stop before a model call')

        row = analyze_evidence(value, Tokenizer(), 'offline-test', 'http://unused/v1',
                               labels=LABELS, transport=forbidden_transport)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'opaque_evidence_gap', 0))
        self.assertIsNone(row['prediction'])
        self.assertEqual(calls, [])

    def test_all_refuted_questions_do_not_close_an_unassessed_assembly_gap(self):
        value = compiled(ASSEMBLY_SOURCE,
                         [report(ASSEMBLY_SOURCE, 's', quote='recipientCanary.call("")')])
        packet = prepare_evidence(value, LABELS)['packet']
        row = analyze_evidence(value, Tokenizer(), 'offline-test', 'http://unused/v1',
                               labels=LABELS, transport=canned_transport(packet, 'refuted'))
        self.assertEqual(row['status'], 'incomplete')
        self.assertEqual(row['reason'], 'opaque_evidence_gap')
        self.assertIsNone(row['prediction'])
        self.assertTrue(row['checks'])
        self.assertTrue(all(c['verdict'] == 'refuted' for c in row['checks']))
        from contract_evidence.evidence.runtime.evidence_supplement import validate_history
        forged = copy.deepcopy(row)
        forged.update(status='ok', reason='completed', prediction=forged['groups'][0]['prediction'])
        with self.assertRaisesRegex(ValueError, 'opaque'):
            validate_history(forged, LABELS)

    def test_supported_finding_is_reportable_with_remaining_opaque_gap(self):
        value = compiled(ASSEMBLY_SOURCE,
                         [report(ASSEMBLY_SOURCE, 's', quote='recipientCanary.call("")')])
        packet = self.prepared(value)['packet']
        self.assertEqual(packet['coverage']['unassessed_opaque_region_count'], 1)
        row = analyze_evidence(value, Tokenizer(), 'offline-test', 'http://unused/v1',
                               labels=LABELS, transport=canned_transport(packet, 'supported'))
        self.assertEqual((row['status'], row['prediction']['label']), ('ok', 'SWC-107'))

    def test_assessed_generated_question_is_not_permanent_structural_gap(self):
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 'generated', 'source_patterns', lines=[4])])
        packet = self.prepared(value)['packet']
        self.assertEqual(packet['semantic_alignment']['groups'][0]['classification'], 'opaque')
        self.assertEqual(packet['coverage']['unassessed_opaque_region_count'], 0)
        row = analyze_evidence(value, Tokenizer(), 'offline-test', 'http://unused/v1',
                               labels=LABELS, transport=canned_transport(packet, 'refuted'))
        self.assertEqual((row['status'], row['reason']), ('incomplete', 'opaque_evidence_gap'))
        self.assertIsNone(row['prediction'])
        self.assertEqual(packet['coverage']['unresolved_gap_count'], 1)
        self.assertTrue(all(c['verdict'] == 'refuted' for c in row['checks']))

    def test_general_workflow_does_not_publish_no_target_over_structural_gap(self):
        from contract_evidence.runtime.workflow import analyze
        from tests.runtime.test_workflow import Responses, TestTokenizer
        value = compiled(ASSEMBLY_SOURCE,
                         [report(ASSEMBLY_SOURCE, 's', quote='recipientCanary.call("")')],
                         upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
        remote = Responses(verdict='refuted')

        def respond(url, payload, timeout):
            response = remote(url, payload, timeout)
            content = response['choices'][0]['message']
            answer = json.loads(content['content'])
            if answer.get('label') == 'no_target':
                answer['location'] = []
                answer['evidence'] = ['s']
                content['content'] = json.dumps(answer)
            return response

        row = analyze(value, TestTokenizer(), 'offline-test', 'http://unused/v1',
                      total_budget=1000000, context_window=1000000,
                      labels=LABELS, transport=respond)
        self.assertEqual((row['status'], row.get('reason')), ('incomplete', 'opaque_evidence_gap'))
        self.assertIsNone(row['prediction'])
        self.assertTrue(row['checks'])
        self.assertIn('semantic_alignment', row)
        self.assertTrue(row['semantic_alignment']['opaque_regions'])

    def test_prepare_k_validation_and_policy_survive_identity_preserving_rebuild(self):
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 's', lines=[4])])
        self.prepared(value)
        prepared = self.prepared(value, alignment_k_hop=0)
        self.assertEqual(prepared['packet']['semantic_alignment']['k_hop'], 0)
        rebuilt = self.prepared(value, alignment_k_hop=0, identity_maps=prepared['audit']['id_maps'])
        self.assertEqual(prepared['packet']['semantic_alignment'], rebuilt['packet']['semantic_alignment'])
        for k in (True, -1, '2', 1.5):
            with self.subTest(k=k), self.assertRaises(ValueError):
                prepare_evidence(value, LABELS, alignment_k_hop=k)

    def test_nondefault_k_survives_repeated_real_supplements(self):
        from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence
        from tests.evidence.runtime.test_evidence_supplement import library_record, LABELS as LIBRARY_LABELS
        value = library_record()
        prepared = prepare_evidence(value, LIBRARY_LABELS, alignment_k_hop=0)
        packet = prepared['packet']
        summary = next(f for f in packet['evidence'] if f['kind'] == 'library_summary')
        request = dict(candidate_id=packet['candidates'][0]['id'], kind='library_body', evidence_id=summary['id'])
        first = supplement_evidence(value, LIBRARY_LABELS, packet, prepared['audit']['id_maps'], [request])
        second = supplement_evidence(value, LIBRARY_LABELS, first['packet'], first['identity'], [request])
        self.assertEqual(first['packet']['semantic_alignment'], packet['semantic_alignment'])
        self.assertEqual(second['packet'], first['packet'])
        self.assertEqual(second['outcomes'][0]['status'], 'no_new_facts')

    def test_grounded_nondefault_k_preserves_group_policy(self):
        from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence as grounded
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 's', lines=[4])])
        packet = grounded(value, LABELS, alignment_k_hop=0)['packet']
        self.assertEqual(packet['semantic_alignment']['k_hop'], 0)
        validate_packet(packet)

    def test_actual_bytecode_pc_geometry_reaches_direct_packet_operation(self):
        from contract_evidence.collection.candidates import _source_files
        from contract_evidence.compiler.bytecode_locations import map_pc_location
        source = 'pragma solidity ^0.4.26; contract C { function f(address a) public { a.call(""); } }'
        value = compiled(source, include_bytecode=True)
        artifact = value['compiler_ast']
        phase = artifact['contracts']['contract.sol:C']['runtime']
        primary, files = _source_files(value)
        code = bytes.fromhex(phase['object'])
        pc, selected = 0, None
        start = source.index('a.call("")')
        while pc < len(code):
            location = dict(pc=pc, kind='runtime', contract='contract.sol:C', bytecode_sha256=phase['bytecode_sha256'])
            mapped = map_pc_location(artifact, location, files, primary)
            if mapped.get('start') == start and mapped.get('end') == start + len('a.call("")'):
                selected = location
                break
            opcode = code[pc]
            pc += 1 + (opcode - 0x5f if 0x60 <= opcode <= 0x7f else 0)
        self.assertIsNotNone(selected, 'Real compiler source map must expose the external call')
        value['evidence'] = [dict(id='pc', source='mythril', category='SWC-104', bytecode_location=selected,
                                 detector='Unchecked return value from external call.')]
        prepared = self.prepared(value)
        packet_report = next(f for f in prepared['packet']['evidence'] if f['kind'] == 'report')
        self.assertEqual(packet_report['direct_operation_ids'], packet_report['operation_ids'])
        self.assertTrue(packet_report['direct_operation_ids'])
        self.assertNotIn('location_range', prepared['audit']['original_reports'][0])
        normalized = prepared['audit']['aligned']['normalized_evidence'][0]
        self.assertEqual(normalized['location_range']['start'], start)


if __name__ == '__main__':
    unittest.main()
