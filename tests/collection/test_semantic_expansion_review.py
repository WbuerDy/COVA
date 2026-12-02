"""Regression checks for independent native ownership of suppression anchors."""
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from tests.collection.test_semantic_alignment import CALL_SOURCE, CHAIN_SOURCE, compiled, report
from tests.evidence.model.test_semantic_alignment_packet import LABELS, Tokenizer, canned_transport


class NativeSuppressionOwnershipTests(unittest.TestCase):
    def test_generated_or_copy_exact_anchor_cannot_launder_coarse_native_coverage(self):
        quote='recipientCanary.call(\n   ""\n  )'
        for copied in (False, True):
            with self.subTest(copied=copied):
                native=report(CALL_SOURCE,'native',lines=[3])
                extra=report(CALL_SOURCE,'extra','mythril' if copied else 'source_patterns',quote=quote,
                             **({'parents':['native']} if copied else {}))
                value=compiled(CALL_SOURCE,[native,extra])
                alignment=align_candidates(value)['semantic_alignment']
                self.assertEqual(len(alignment['groups']),1)
                group=alignment['groups'][0]
                self.assertEqual(group['independent_tools'],['slither'])
                self.assertEqual(group['consensus_vote_count'],0)
                self.assertTrue(group['structural_pending'])
                self.assertEqual(alignment['suppressed_blind_hits'],[])
                self.assertEqual(alignment['unresolved_gap_count'],1)
                self.assertEqual(group['native_precise_anchor']['ranges'],[])
                # Exact source geometry remains inspectable, without native ownership.
                self.assertTrue(group['precise_anchor']['ranges'])
                packet=prepare_evidence(value,LABELS)['packet']
                row=analyze_evidence(value,Tokenizer(),'offline','http://unused',labels=LABELS,
                                     transport=canned_transport(packet,'refuted'))
                self.assertEqual((row['status'],row['reason']),('incomplete','opaque_evidence_gap'))
                self.assertIsNone(row['prediction'])
                self.assertTrue(all(c['verdict']=='refuted' for c in row['checks']))

    def test_remote_precise_native_vote_cannot_cover_generated_or_copy_sink(self):
        for copied in (False, True):
            with self.subTest(copied=copied):
                native=report(CHAIN_SOURCE,'native',quote='uint x = n')
                extra=report(CHAIN_SOURCE,'extra','mythril' if copied else 'source_patterns',quote='a.transfer(z)',
                             **({'parents':['native']} if copied else {}))
                alignment=align_candidates(compiled(CHAIN_SOURCE,[native,extra]))['semantic_alignment']
                self.assertEqual(len(alignment['groups']),1)
                group=alignment['groups'][0]
                self.assertEqual(group['consensus_vote_count'],1)
                self.assertEqual(group['matches'][0]['hops'],3)
                self.assertTrue(group['structural_pending'])
                self.assertEqual(alignment['suppressed_blind_hits'],[])
                self.assertEqual(alignment['unresolved_gap_count'],1)
                native_ids={n for span in group['native_precise_anchor']['ranges'] for n in span['node_ids']}
                initial=next(s['node_id'] for s in group['initial_sites'] if s['report_id']=='native')
                self.assertEqual(native_ids,{initial})
                self.assertFalse(native_ids & set(group['sink_ids']))
