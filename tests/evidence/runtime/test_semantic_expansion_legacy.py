"""The default live supplement provider must retain actual extraction policy."""
import json
import unittest
from unittest.mock import patch

from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.evidence.model.evidence_groups import expand_packet
from contract_evidence.evidence.protocol.evidence_supplement_legacy import supplement_evidence
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
from contract_evidence.evidence.runtime.evidence_supplement import validate_history, validate_versions
from tests.evidence.model.test_semantic_alignment_packet import Tokenizer
from tests.evidence.runtime.test_evidence_supplement import library_record, LABELS


class LegacySupplementPolicyTests(unittest.TestCase):
    def test_baseline_and_expanded_reprepare_use_effective_packet_policy(self):
        value=library_record()
        prepared=prepare_evidence(value,LABELS,alignment_k_hop=0,max_ambiguity_sinks=2)
        packet=prepared['packet']
        summary=next(f for f in packet['evidence'] if f['kind']=='library_summary')
        request=dict(candidate_id=packet['candidates'][0]['id'],kind='library_body',evidence_id=summary['id'])
        with patch('contract_evidence.evidence.model.evidence_packet.prepare_evidence',wraps=prepare_evidence) as spy:
            result=supplement_evidence(value,LABELS,packet,prepared['audit']['id_maps'],[request])
        self.assertEqual(result['outcomes'][0]['status'],'added')
        calls=[(c.kwargs.get('alignment_k_hop',3),c.kwargs.get('max_ambiguity_sinks',3)) for c in spy.call_args_list]
        self.assertEqual(calls,[(0,2),(0,2)])
        self.assertEqual(result['packet']['semantic_alignment'],packet['semantic_alignment'])
        # Repeat expansions preserve policy and fact permissions as well.
        with patch('contract_evidence.evidence.model.evidence_packet.prepare_evidence',wraps=prepare_evidence) as spy:
            repeated=supplement_evidence(value,LABELS,result['packet'],result['identity'],[request])
        self.assertEqual(repeated['outcomes'][0]['status'],'no_new_facts')
        self.assertEqual(repeated['packet'],result['packet'])
        self.assertEqual([(c.kwargs['alignment_k_hop'],c.kwargs['max_ambiguity_sinks']) for c in spy.call_args_list],[(0,2),(0,2)])

    def test_default_live_provider_and_history_reprepare_use_effective_policy(self):
        calls=[]
        def remote(url,payload,timeout):
            calls.append(payload)
            packet=expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
            candidate=packet['candidates'][0]
            summary=next(f for f in packet['evidence'] if f['kind']=='library_summary')
            expanded=any(f['kind']=='operation' and f['function_id']==summary['function_id'] for f in packet['evidence'])
            check=dict(evidence=[summary['id']],reason='Inspect library operations',
                       verdict='refuted' if expanded else 'insufficient',
                       missing=[] if expanded else [dict(kind='library_body',evidence_id=summary['id'])])
            answer=dict(checks={candidate['id']:check},prediction=dict(label='no_target',evidence=[summary['id']],location=[]) if expanded else None)
            return dict(model=payload['model'],usage=dict(prompt_tokens=Tokenizer().count(payload['messages']),completion_tokens=100),
                        choices=[dict(finish_reason='stop',message=dict(content=json.dumps(answer)))])
        with patch('contract_evidence.evidence.model.evidence_packet.prepare_evidence',wraps=prepare_evidence) as spy:
            row=analyze_evidence(library_record(),Tokenizer(),'offline','http://unused',labels=LABELS,
                alignment_k_hop=0,max_ambiguity_sinks=2,execution_steps=False,transport=remote)
        self.assertEqual(len(calls),2)
        self.assertEqual((row['status'],row['prediction']['label']),('ok','no_target'))
        self.assertEqual([(c.kwargs.get('alignment_k_hop',3),c.kwargs.get('max_ambiguity_sinks',3)) for c in spy.call_args_list],[(0,2),(0,2)])
        self.assertEqual(len(row['evidence_versions']),2)
        for version in row['evidence_versions']:
            policy=version['packet']['semantic_alignment']
            self.assertEqual((policy['k_hop'],policy['max_ambiguity_sinks']),(0,2))
        with patch('contract_evidence.evidence.model.evidence_packet.prepare_evidence',wraps=prepare_evidence) as spy:
            validate_history(row,LABELS)
            validate_versions(row,LABELS,library_record())
        self.assertTrue(spy.call_args_list)
        self.assertTrue(all((c.kwargs.get('alignment_k_hop',3),c.kwargs.get('max_ambiguity_sinks',3))==(0,2) for c in spy.call_args_list))

    def test_historical_packet_without_alignment_policy_uses_original_defaults(self):
        value=library_record()
        prepared=prepare_evidence(value,LABELS)
        packet=prepared['packet']
        packet.pop('semantic_alignment')
        for candidate in packet['candidates']:
            candidate.pop('alignment_metadata')
        for field in ('unassessed_opaque_region_count','unresolved_gap_count'):
            packet['coverage'].pop(field)
        summary=next(f for f in packet['evidence'] if f['kind']=='library_summary')
        request=dict(candidate_id=packet['candidates'][0]['id'],kind='library_body',evidence_id=summary['id'])
        with patch('contract_evidence.evidence.model.evidence_packet.prepare_evidence',wraps=prepare_evidence) as spy:
            result=supplement_evidence(value,LABELS,packet,prepared['audit']['id_maps'],[request])
        self.assertEqual(result['outcomes'][0]['status'],'added')
        self.assertEqual([(c.kwargs['alignment_k_hop'],c.kwargs['max_ambiguity_sinks']) for c in spy.call_args_list],[(3,3),(3,3)])
        self.assertNotIn('semantic_alignment',result['packet'])
