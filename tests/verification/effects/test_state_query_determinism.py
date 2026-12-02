"""Frozen model inputs must not depend on prior solver queries or cache warmth."""
import json
import unittest

from tests.verification.execution.test_operation_protection_bindings import compiled,LABELS
from contract_evidence.verification.core import evidence_semantics as semantics
from contract_evidence.evidence.protocol.evidence_grounded import render,instruction
from contract_evidence.common.schema import digest


class StateQueryDeterminismTests(unittest.TestCase):
    def packet(self):
        return compiled('contract C{mapping(address=>uint)credit;function f()public payable{'
                        'if(msg.value>0.5 ether){credit[msg.sender]+=msg.value;}}}',
                        'SWC-101','credit[msg.sender]+=msg.value')

    def test_uncached_state_witness_is_independent_of_query_history(self):
        p=self.packet();c=p['candidates'][0]
        q=dict(semantics._state_guard_queries(p,c)[0]['query'],query='counterexample',other_guards=[])
        encoded=json.dumps(q,sort_keys=True,separators=(',',':'));values=[]
        for _ in range(5):
            semantics._state_guard_query.cache_clear()
            witness=semantics._state_guard_query(encoded)
            self.assertTrue(witness)
            values.append(witness)
        self.assertTrue(all(v==values[0] for v in values[1:]),values)
        assignments=values[0]['assignments']
        credit=next(a['value'] for a in assignments if a['expression']['kind']=='index')
        amount=next(a['value'] for a in assignments if a['expression'].get('role')=='message_value')
        self.assertGreater(amount,5*10**17)
        self.assertGreaterEqual(credit+amount,2**256)

    def test_model_message_hash_survives_cold_solver_rebuild(self):
        p=self.packet();hashes=[]
        for _ in range(4):
            semantics._state_guard_query.cache_clear()
            hashes.append(digest(render(p,LABELS,instruction(p))))
        self.assertEqual(len(set(hashes)),1,hashes)


if __name__=='__main__':unittest.main()
