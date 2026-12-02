"""Compiler-bound aliases must preserve slot identity without inventing it."""
from tests.support.paths import PROJECT_ROOT
from pathlib import Path
import json
import tempfile
import unittest

from contract_evidence.evidence.model import evidence_packet as ep
from contract_evidence.verification.core.evidence_grounding import constraints
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record

LABELS=['SWC-107','SWC-104','SWC-114','SWC-116','no_target']


def compiled(source,reports,version='0.4.26'):
    root=PROJECT_ROOT
    with tempfile.TemporaryDirectory() as tmp:
        item=prepare_record(record('pragma solidity '+version+';'+source,reports),
            root/'.local-runtime/solcx',Path(tmp)/'compile',
            compiler=root/('.local-runtime/solcx/solc-v'+version))
    if item['compiler_ast']['status']!='ok':raise AssertionError(item['compiler_ast'])
    return item,ep.prepare_evidence(item,LABELS)['packet']


def wallet(binding='H storage a=A[msg.sender];',before='',after='a.balance-=n;'):
    return ('contract C{struct H{uint balance;}mapping(address=>H) A;'
        'function f(uint n,address other) public{'+binding+'if(a.balance>=n){'+before+
        'if(msg.sender.call.value(n)()){'+after+'}}}}')


class StorageIdentityTests(unittest.TestCase):
    def test_unrelated_sender_balance_debit_is_not_the_reported_guard_credit(self):
        source=wallet(before='B[msg.sender].balance-=n;',after='').replace('mapping(address=>H) A;',
                    'mapping(address=>H) A;mapping(address=>H) B;')
        _,p=compiled(source,[('SWC-107','msg.sender.call.value(n)()')])
        self.assertFalse(constraints(p,p['candidates'][0]).get('protection_obligations'))

    def test_pre_call_same_slot_debit_requires_an_explicit_protection_assessment(self):
        from contract_evidence.evidence.protocol import evidence_grounded as g
        from tests.evidence.protocol.test_evidence_grounded import answer
        source=wallet(before='a.balance-=n;',after='')
        item,_=compiled(source,[('SWC-107','msg.sender.call.value(n)()')])
        p=g.prepare_evidence(item,LABELS)['packet']
        with self.assertRaises(ValueError):g.parse_checks(json.dumps(answer(p)),p,LABELS)
        value=answer(p,protection='does_not_block')
        value['checks']['C1']['protection_evidence']=[f['id'] for f in p['evidence'] if f.get('operation')=='state_write']
        # The fact must be assessed; it does not certify safety or forbid a
        # different harmful callback mechanism.
        g.parse_checks(json.dumps(value),p,LABELS)

    def test_selection_preserves_compiler_bound_callback_premise(self):
        from contract_evidence.evidence.protocol import evidence_grounded as g
        from tests.evidence.protocol.test_evidence_grounded import answer
        item,_=compiled(wallet(),[('SWC-107','msg.sender.call.value(n)()')])
        p=g.prepare_evidence(item,LABELS)['packet'];value=answer(p)
        checks,_=g.parse_checks(json.dumps(value),p,LABELS)
        data=g.selection_data(p,checks,LABELS)
        self.assertEqual(data.get('conditional_risk',{}).get('C1'),constraints(p,p['candidates'][0])['conditional_risk'])
        ids={f['id'] for f in data['evidence']}
        self.assertTrue(set(data['conditional_risk']['C1'][0]['evidence'])<=ids)

    def test_legacy_compiler_inferred_storage_pointer_joins_real_guard_and_debit(self):
        legacy=json.loads((PROJECT_ROOT / 'tests/fixtures/storage_alias_legacy.json').read_text())
        item=record(legacy['source'],[('SWC-107','msg.sender.call.value(_am)()')],
            filename=legacy['filename'],compiler_ast=legacy['compiler_ast'])
        p=ep.prepare_evidence(item,LABELS)['packet']
        self.assertEqual([r['rule'] for r in constraints(p,p['candidates'][0])['conditional_risk']],
                         ['callback_before_same_balance_debit'])

    def test_alias_debit_and_guard_bind_to_same_storage_field(self):
        _,p=compiled(wallet(),[('SWC-107','msg.sender.call.value(n)()')])
        writes=[f for f in p['evidence'] if f.get('operation')=='state_write']
        self.assertEqual(len(writes),1)
        write=writes[0];left=write['expression']['operands'][0]
        self.assertEqual(left['kind'],'member')
        self.assertIn('member_id',left)
        self.assertNotIn('role',left)  # Struct.balance is not address.balance.
        self.assertEqual(left['base']['kind'],'index')
        self.assertEqual(left['base']['index'],{'kind':'builtin','role':'message_sender'})
        root=left['base']['base'];self.assertEqual(root['role'],'state')
        relation=next(f for f in p['evidence'] if f.get('kind')=='state_relation' and f['state_id']==root['id'])
        self.assertTrue(any(w['function_id']==write['function_id'] and write['order'] in w['orders']
                            for w in relation['writers']))
        rules=constraints(p,p['candidates'][0])
        self.assertEqual([r['rule'] for r in rules['conditional_risk']],['callback_before_same_balance_debit'])
        ep.validate_packet(p)

    def test_memory_copy_is_not_a_storage_debit(self):
        _,p=compiled(wallet(binding='H memory a=A[msg.sender];'),[('SWC-107','msg.sender.call.value(n)()')])
        self.assertFalse(any(f.get('operation')=='state_write' for f in p['evidence']))
        self.assertEqual(constraints(p,p['candidates'][0])['conditional_risk'],[])

    def test_different_slot_or_changed_alias_cannot_establish_same_balance(self):
        variants=[
            wallet(binding='H storage a=A[msg.sender];H storage b=A[other];',after='b.balance-=n;'),
            wallet(binding='H storage a=A[msg.sender];a=A[other];'),
            wallet(binding='address who=msg.sender;H storage a=A[who];who=other;'),
            wallet(binding='H storage a=A[msg.sender];H storage b=A[other];(a,b)=(b,a);'),
        ]
        for source in variants:
            _,p=compiled(source,[('SWC-107','msg.sender.call.value(n)()')])
            self.assertEqual(constraints(p,p['candidates'][0])['conditional_risk'],[])

    def test_pre_call_debit_is_not_late_debit_risk(self):
        _,p=compiled(wallet(before='a.balance-=n;',after=''),[('SWC-107','msg.sender.call.value(n)()')])
        self.assertTrue(any(f.get('operation')=='state_write' for f in p['evidence']))
        self.assertEqual(constraints(p,p['candidates'][0])['conditional_risk'],[])

    def test_mutually_exclusive_call_and_debit_are_not_one_callback_path(self):
        source='contract C{struct H{uint balance;}mapping(address=>H) A;function f(uint n) public{H storage a=A[msg.sender];if(a.balance>=n){msg.sender.call.value(n)();}else{a.balance-=n;}}}'
        _,p=compiled(source,[('SWC-107','msg.sender.call.value(n)()')])
        self.assertEqual(constraints(p,p['candidates'][0])['conditional_risk'],[])

    def test_implicit_old_compiler_storage_alias_is_resolved(self):
        _,p=compiled(wallet(binding='var a=A[msg.sender];'),[('SWC-107','msg.sender.call.value(n)()')])
        self.assertTrue(constraints(p,p['candidates'][0])['conditional_risk'])

    def test_branch_local_alias_is_not_assumed_to_dominate_other_context(self):
        source='contract C{struct H{uint balance;}mapping(address=>H) A;function f(uint n) public{if(n>0){H storage a=A[msg.sender];if(a.balance>=n){if(msg.sender.call.value(n)()){a.balance-=n;}}}}}'
        _,p=compiled(source,[('SWC-107','msg.sender.call.value(n)()')])
        self.assertEqual(constraints(p,p['candidates'][0])['conditional_risk'],[])

    def test_unexported_string_key_cannot_be_given_a_canonical_slot(self):
        for key in ('secret','123'):
            source='contract C{struct H{uint balance;}mapping(bytes32=>H) A;function f(uint n) public{H storage a=A["'+key+'"];if(msg.sender.call.value(n)()){a.balance-=n;}}}'
            _,p=compiled(source,[('SWC-107','msg.sender.call.value(n)()')])
            self.assertFalse(any(f.get('operation')=='state_write' for f in p['evidence']))


if __name__=='__main__':unittest.main()
