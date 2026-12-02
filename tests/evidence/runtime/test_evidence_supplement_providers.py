"""Local gap providers must add actual missing operations, never invented proof."""
from tests.support.paths import PROJECT_ROOT
import copy
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence
from contract_evidence.common.schema import source_digest
from tests.evidence.runtime.test_evidence_supplement import library_record, LABELS
from scripts.analysis.validate_evidence_controls import controls, LABELS as CONTROL_LABELS


def state_record():
    source='''pragma solidity ^0.4.26; contract C {uint balance;
function f(address a) public {a.call.value(balance)("");balance=0;}
function set(uint x,uint y) public {uint z=x+y; balance=z;}}'''
    return dict(id='state',source=source,filename='SOURCE_CANARY.sol',truth='TRUTH_CANARY',evidence=[
        dict(id='r'+str(i),source='fixture',category='SWC-107',snapshot_id=source_digest(source),
             quotes=['a.call.value(balance)("")']) for i in range(2)])


class LocalProviderTests(unittest.TestCase):
    def test_expansion_retains_new_expression_gaps(self):
        record=state_record();record['source']=record['source'].replace('x+y','x+uint8(bytes1(hex"ff"))')
        for report in record['evidence']:report['snapshot_id']=source_digest(record['source'])
        labels={'SWC-107':'Reentry','no_target':'None'};prepared=prepare_evidence(record,labels)
        packet=prepared['packet']
        self.assertFalse(any(f.get('missing_kind')=='expression_structure_unknown' for f in packet['evidence']))
        result=supplement_evidence(record,labels,packet,prepared['audit']['id_maps'],[
            dict(candidate_id='C1',kind='state_binding',evidence_id='D1')])
        new=result['packet'];gaps=[f for f in new['evidence'] if f.get('missing_kind')=='expression_structure_unknown']
        self.assertTrue(gaps, 'Unverified expanded expressions must retain their discovered gap')
        self.assertTrue(all(f['id'] in new['candidates'][0]['evidence_ids'] for f in gaps))
        self.assertEqual(new['candidates'][1],packet['candidates'][1])
        self.assertEqual({f['id']:f for f in packet['evidence']},
            {f['id']:f for f in new['evidence'] if f['id'] in {e['id'] for e in packet['evidence']}})

    def test_v4_batched_supplement_replays_with_original_id_allocation(self):
        import json
        from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
        fixture=json.loads((PROJECT_ROOT / 'tests/fixtures/legacy_v4_supplement.json').read_text())
        versions=validate_versions(fixture['row'],fixture['labels'],fixture['record'])
        self.assertEqual(len(versions),2)
        self.assertEqual(versions[-1],fixture['row']['final_evidence_packet'])

    def test_state_request_adds_missing_value_computation_only_to_requesting_candidate(self):
        labels={'SWC-107':'Reentry','no_target':'None'}; record=state_record()
        prepared=prepare_evidence(record,labels);packet=prepared['packet']
        request=dict(candidate_id='C1',kind='state_binding',evidence_id='D1')
        result=supplement_evidence(record,labels,packet,prepared['audit']['id_maps'],[request])
        self.assertEqual(result['outcomes'][0]['status'],'added')
        before={f['id']:f for f in packet['evidence']};after={f['id']:f for f in result['packet']['evidence']}
        self.assertEqual({key:after[key] for key in before},before)
        added=[after[key] for key in result['outcomes'][0]['added_evidence_ids']]
        self.assertTrue(any(f.get('operation')=='arithmetic' and f.get('function_id')=='F2' for f in added))
        self.assertTrue(any(f.get('operation')=='write' and f.get('function_id')=='F2' for f in added))
        self.assertEqual(result['packet']['candidates'][1],packet['candidates'][1])
        self.assertEqual(after['D1']['status'],'possible_dependency')
        validate_packet(result['packet'])
        again=supplement_evidence(record,labels,result['packet'],result['identity'],[request])
        self.assertEqual(again['outcomes'][0]['status'],'no_new_facts')
        self.assertEqual(again['packet'],result['packet'])

    def test_local_call_and_guard_requests_expand_their_bound_library(self):
        record=library_record();prepared=prepare_evidence(record,LABELS);packet=prepared['packet']
        for kind,eid in (('call_target','D1'),('control_flow','G1'),('expression_structure','S1')):
            with self.subTest(kind=kind):
                result=supplement_evidence(record,LABELS,packet,prepared['audit']['id_maps'],[
                    dict(candidate_id='C1',kind=kind,evidence_id=eid)])
                self.assertEqual(result['outcomes'][0]['status'],'added')
                facts={f['id']:f for f in result['packet']['evidence']}
                self.assertTrue(any(facts[key].get('operation')=='arithmetic'
                                    for key in result['outcomes'][0]['added_evidence_ids']))
                validate_packet(result['packet'])

    def test_known_modifier_returns_no_new_facts_but_unknown_modifier_stays_unavailable(self):
        for index,want in ((3,'no_new_facts'),(4,'unavailable')):
            with self.subTest(index=index):
                record=controls()[0][index];prepared=prepare_evidence(record,CONTROL_LABELS);packet=prepared['packet']
                modifier=next(f for f in packet['evidence'] if f.get('guard_kind')=='modifier_application')
                result=supplement_evidence(record,CONTROL_LABELS,packet,prepared['audit']['id_maps'],[
                    dict(candidate_id='C1',kind='modifier_binding',evidence_id=modifier['id'])])
                self.assertEqual(result['outcomes'][0]['status'],want)
                self.assertEqual(result['packet'],packet)

    def test_external_call_body_is_not_invented_from_caller_context(self):
        record=controls()[0][1];prepared=prepare_evidence(record,CONTROL_LABELS);packet=prepared['packet']
        call=next(f for f in packet['evidence'] if f['kind']=='call_relation')
        result=supplement_evidence(record,CONTROL_LABELS,packet,prepared['audit']['id_maps'],[
            dict(candidate_id='C1',kind='call_target',evidence_id=call['id'])])
        self.assertEqual(result['outcomes'][0]['status'],'unavailable')
        self.assertEqual(result['packet'],packet)

    def test_nonlibrary_provider_checks_original_source_and_request_permissions(self):
        record=state_record();labels={'SWC-107':'Reentry','no_target':'None'}
        prepared=prepare_evidence(record,labels)
        foreign=copy.deepcopy(record);foreign['source']='contract Other {}'
        with self.assertRaises(ValueError):
            supplement_evidence(foreign,labels,prepared['packet'],prepared['audit']['id_maps'],[
                dict(candidate_id='C1',kind='state_binding',evidence_id='D1')])
        wrong_identity=copy.deepcopy(prepared['audit']['id_maps'])
        wrong_identity['F']['F2']=wrong_identity['F']['F1']
        with self.assertRaises(ValueError):
            supplement_evidence(record,labels,prepared['packet'],wrong_identity,[
                dict(candidate_id='C1',kind='state_binding',evidence_id='D1')])


if __name__=='__main__':unittest.main()
