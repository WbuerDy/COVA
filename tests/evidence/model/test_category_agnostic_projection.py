"""Uncertain category-agnostic associations expose only controlled metadata."""
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from tests.collection.test_category_agnostic_expansion import call_source
from tests.collection.test_semantic_alignment import compiled, report
from tests.evidence.model.test_semantic_alignment_packet import LABELS, Tokenizer, canned_transport


class CategoryAgnosticProjectionTests(unittest.TestCase):
    def test_native_same_sink_refutation_cannot_assess_unknown_expanded_warning(self):
        source = ('pragma solidity 0.8.33;\ncontract C { uint x;\n'
                  ' function f() public {\n x=1;\n }\n}')
        value = compiled(source, [report(source, 'unknown', category='unknown', lines=[3]),
                                  report(source, 'native', category='SWC-104', quote='x=1')],
                         version='0.8.33')
        alignment = align_candidates(value)['semantic_alignment']
        group = next(g for g in alignment['groups'] if g['record_ids'])
        self.assertEqual(group['record_ids'], ['native', 'unknown'])
        self.assertEqual(group['association_precisions'], ['category_agnostic_expansion', 'native_exact'])
        self.assertEqual(group['consensus_vote_count'], 1)
        self.assertTrue(group['native_precise_anchor']['ranges'])
        self.assertEqual(group['uncertain_association_count'], 1)
        packet = prepare_evidence(value, LABELS)['packet']
        validate_packet(packet)
        row = analyze_evidence(value, Tokenizer(), 'offline-test', 'http://unused/v1',
                               labels=LABELS, transport=canned_transport(packet, 'refuted'))
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'opaque_evidence_gap', 1))
        self.assertIsNone(row['prediction'])
        self.assertEqual(alignment['unresolved_gap_count'], 1)
        self.assertEqual(packet['coverage']['unresolved_gap_count'], 1)

    def test_expanded_unknown_category_cannot_publish_no_target(self):
        source = call_source(1)
        value = compiled(source, [report(source, 'r', category='unknown', lines=[3])], version='0.8.33')
        def forbidden_transport(*args):
            raise AssertionError('An unassessed unknown-category association has no proof question')
        row = analyze_evidence(value, Tokenizer(), 'offline-test', 'http://unused/v1',
                               labels=LABELS, transport=forbidden_transport)
        self.assertEqual((row['status'], row['reason'], row['calls']),
                         ('incomplete', 'opaque_evidence_gap', 0))
        self.assertIsNone(row['prediction'])

    def test_unknown_warning_projects_precision_without_native_coordinates_or_votes(self):
        source = call_source(3)
        value = compiled(source, [report(source, 'PrivateWarningCanary', category='unknown', lines=[3],
                                        detector='new-security-rule')], version='0.8.33')
        packet = prepare_evidence(value, LABELS)['packet']
        validate_packet(packet)
        groups = [g for g in packet['semantic_alignment']['groups']
                  if 'category_agnostic_expansion' in g['association_precisions']]
        self.assertEqual(len(groups), 3)
        for group in groups:
            self.assertEqual(group['association_precisions'], ['category_agnostic_expansion'])
            self.assertEqual(group['alignment_status'], 'OPAQUE_HIGH')
            self.assertEqual(group['consensus_vote_count'], 0)
            self.assertGreater(group['uncertain_association_count'], 0)
        wire = json.dumps(packet)
        for private in ('PrivateWarningCanary', 'location_range', 'source_byte_range', 'initial_sites', 'function_ast_id'):
            self.assertNotIn(private, wire)

