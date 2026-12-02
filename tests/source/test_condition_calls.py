"""Condition dependencies and ordinary return values must survive projection."""
import copy
import unittest
from contract_evidence.evidence.model.evidence_packet import prepare_evidence,validate_packet
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.common.schema import source_digest

LABELS={'SWC-104':'Unchecked return','no_target':'None'}
def prepare(body,extra=''):
    source='contract C {function f(address a) public {bool ok=a.call("");'+body+'}'+extra+'}'
    record=dict(source=source,filename='Control.sol',evidence=[dict(id='r',source='fixture',category='SWC-104',
                snapshot_id=source_digest(source),quotes=['a.call("")'])])
    return source,prepare_evidence(record,LABELS)

class ConditionCallTests(unittest.TestCase):
    def test_condition_call_is_linked_without_equating_argument_and_return(self):
        _,data=prepare('require(valid(ok));');p=data['packet']
        g=next(f for f in p['evidence'] if f['kind']=='guard')
        self.assertEqual(g.get('condition_dependency_ids'),['D2'])
        self.assertEqual(g['condition']['kind'],'call')
        self.assertEqual(g['operation_relations'][0]['value_relation'],'symbol_identity_only')
        self.assertEqual(next(f for f in p['evidence'] if f['id']=='D2')['resolution'],'unresolved')
        validate_packet(p)

    def test_message_argument_and_for_initialization_are_not_condition_dependencies(self):
        _,data=prepare('require(ok, message());')
        self.assertFalse(next(f for f in data['packet']['evidence'] if f['kind']=='guard').get('condition_dependency_ids'))
        source,data=prepare('for(init(); valid(ok); step()){}')
        g=next(f for f in data['packet']['evidence'] if f.get('guard_kind')=='for')
        ids=g.get('condition_dependency_ids',[]);self.assertEqual(len(ids),1)
        original=data['audit']['id_maps']['D'][ids[0]]
        relation=next(r for r in data['audit']['context']['state_relations'] if r['id']==original)
        ref=relation['source_refs'][0]
        self.assertEqual(source[ref['start']:ref['end']],'valid(ok)')

    def test_empty_invalid_guard_is_unknown_but_empty_for_condition_is_true(self):
        _,data=prepare('require();')
        g=next(f for f in data['packet']['evidence'] if f['kind']=='guard')
        self.assertEqual(g['condition']['kind'],'unknown_expression')
        _,data=prepare('for(;;){}')
        g=next(f for f in data['packet']['evidence'] if f.get('guard_kind')=='for')
        self.assertEqual(g['condition'],dict(kind='literal',literal_kind='boolean',value=True))

    def test_short_circuit_syntax_is_preserved_and_dependency_closure_does_not_grant_permission(self):
        _,data=prepare('require(ok || valid(ok));');p=data['packet']
        g=next(f for f in p['evidence'] if f['kind']=='guard')
        self.assertEqual(g.get('condition_dependency_ids'),['D2'])
        self.assertEqual(g['condition']['operator'],'||')
        p['candidates'][0]['evidence_ids'].remove('D2')
        subset=select_packet(p,['C1'])
        self.assertIn('D2',{f['id'] for f in subset['evidence']})
        self.assertNotIn('D2',subset['candidates'][0]['evidence_ids'])
        for ids in (['D999'],['O2'],['D2','D2']):
            bad=copy.deepcopy(data['packet'])
            next(f for f in bad['evidence'] if f['id']==g['id'])['condition_dependency_ids']=ids
            with self.assertRaises(ValueError):validate_packet(bad)

    def test_ordinary_helper_true_and_false_returns_are_distinguishable(self):
        packets=[]
        for literal in ('true','false'):
            _,data=prepare('require(valid(ok));','function valid(bool x) internal returns(bool){return '+literal+';}')
            p=data['packet'];ret=next(f for f in p['evidence'] if f.get('effect')=='function_return')
            self.assertEqual(ret.get('expression'),dict(kind='literal',literal_kind='boolean',value=literal=='true'))
            packets.append(p)
        self.assertNotEqual(*packets)
        _,data=prepare('return;')
        self.assertNotIn('expression',next(f for f in data['packet']['evidence'] if f.get('effect')=='function_return'))
