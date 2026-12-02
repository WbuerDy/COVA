"""Abort statements are transfers, not unknown Boolean predicates."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence,validate_packet
from contract_evidence.common.schema import source_digest

LABELS={'SWC-104':'Unchecked return','SWC-101':'Arithmetic','no_target':'None'}

def packet(source,category='SWC-104',quote='a.call("")'):
    record=dict(source=source,filename='Control.sol',evidence=[dict(id='r',source='fixture',category=category,
                snapshot_id=source_digest(source),quotes=[quote])])
    return prepare_evidence(record,LABELS)['packet']

class AbortFactTests(unittest.TestCase):
    def test_conditional_revert_is_a_transfer_with_its_enclosing_predicate(self):
        value=packet('contract C {function f(address a) public {bool ok=a.call("");if(!ok){revert();}}}')
        abort=next(f for f in value['evidence'] if f['id']=='G2')
        self.assertEqual(abort['kind'],'control_transfer')
        self.assertEqual(abort['effect'],'transaction_revert')
        self.assertNotIn('condition',abort)
        self.assertEqual(abort['control_path'],[dict(guard_id='G1',branch='true_branch')])
        guard=next(f for f in value['evidence'] if f['id']=='G1')
        self.assertEqual(guard['condition']['operator'],'!')
        validate_packet(value)

    def test_custom_error_revert_is_not_an_unknown_predicate(self):
        value=packet('contract C {error PRIVATE_ERROR_CANARY();function f(address a) public {bool ok=a.call("");if(!ok){revert PRIVATE_ERROR_CANARY();}}}')
        abort=next(f for f in value['evidence'] if f['id']=='G2')
        self.assertEqual(abort['kind'],'control_transfer')
        self.assertEqual(abort['effect'],'transaction_revert')
        self.assertNotIn('condition',abort)
        self.assertNotIn('PRIVATE_ERROR_CANARY',json.dumps(value))
        validate_packet(value)

    def test_library_summary_preserves_abort_check_but_rejects_return_as_a_check(self):
        value=packet('library L {function sub(uint x,uint y) internal returns(uint){if(x<y){revert();}return x-y;}}contract C {function f(uint a,uint b) public returns(uint){return L.sub(a,b);}}',
                     'SWC-101','L.sub(a,b)')
        summary=next(f for f in value['evidence'] if f['kind']=='library_summary')
        abort=next(f for f in value['evidence'] if f.get('effect')=='transaction_revert')
        self.assertIn(abort['id'],summary['check_ids'])
        validate_packet(value)
        bad=copy.deepcopy(value)
        next(f for f in bad['evidence'] if f['id']==abort['id'])['effect']='function_return'
        with self.assertRaises(ValueError):validate_packet(bad)
