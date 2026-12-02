import unittest

from contract_evidence.evidence.model.multiview_report import fuse_report


class MultiViewReportTests(unittest.TestCase):
    def setUp(self):
        self.material = dict(sources=[dict(file='F1',snapshot='digest',lines={'4':'value = next;'})],
                             cards={f:dict(observations=[]) for f in ('a','b','c')})

    def observations(self, family, *sources):
        self.material['cards'][family]['observations']=[
            dict(source=s,rule='rule',file='F1',lines=[4],category='subtype') for s in sources]

    def test_one_vote_per_distinct_tool_and_all_tied_families(self):
        self.observations('a','tool1','tool1','tool1','tool2')
        self.observations('b','tool1','tool2')
        self.observations('c','model_proposal','source_rule','tool1')
        result=fuse_report(self.material,['a'],dict(lead='b',line=4,observation='incorrect update'))
        self.assertEqual(result['retained'],['a','b'])
        self.assertEqual(result['agreement'],['a','b'])
        self.assertEqual(result['tool_counts'],dict(a=2,b=2,c=1))
        self.assertEqual(result['cited'],['a','b'])
        self.assertEqual(result['findings']['b']['citations'][0]['snapshot'],'digest')

    def test_disagreement_fallback_retains_both_and_marks_missing_citation(self):
        self.observations('c','tool1')
        out=fuse_report(self.material,['a','b'],dict(lead='b',line=4,observation='state mismatch'))
        self.assertEqual(out['disputed'],['a','b'])
        self.assertEqual(out['cited'],['b'])
        self.assertFalse(out['findings']['a']['citations'])
        self.assertEqual(out['findings']['a']['citation_status'],'insufficient')

    def test_zero_tool_votes_and_model_abstention(self):
        self.observations('a','model_proposal','source_rule')
        out=fuse_report(self.material,[],None)
        self.assertEqual(out['retained'],[])
        self.assertEqual(out['tool_leaders'],[])

    def test_strict_decisions_remain_independent(self):
        cluster=dict(candidate_ledger={f:dict(status='SUPPORTED' if f=='c' else 'PENDING') for f in 'abc'},
                     retained=['c'],findings={'c':[dict(status='SUPPORTED',witness={'operation':{'line':4}})]})
        out=fuse_report(self.material,['a'],dict(lead='a',line=4,observation='state mismatch'),cluster)
        self.assertEqual(out['retained'],['a'])
        self.assertEqual(out['strict_supported'],['c'])
        self.assertEqual(out['cluster_findings'],cluster['findings'])
