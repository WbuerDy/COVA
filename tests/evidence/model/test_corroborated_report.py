import unittest
from contract_evidence.evidence.model.corroborated_report import resolve_report


class CorroborationTests(unittest.TestCase):
    def setUp(self):
        self.m=dict(sources=[dict(file='F1',snapshot='snap',lines={'1':'check();','2':'write();'})],cards={'a':{},'b':{}})
        self.site=dict(file='F1',line=2,quote='write();')
        self.v=dict(tool_counts={'a':1,'b':1},agreement=[],disputed=['a','b'],retained=['a','b'],
                    findings={f:dict(votes=['source'],citations=[],cluster_status='PENDING') for f in ['a','b']})
        self.d=dict(reviews={'a':{},'b':{}},findings={'a':dict(operation=self.site,consequence=self.site,
                                                           cause='operation semantics',effect='actual effect')})

    def test_disputed_needs_bound_independent_witness(self):
        result=resolve_report(self.m,self.v,self.d)
        self.assertEqual(result['retained'],['a'])
        self.assertEqual(list(result['pending']),['b'])

    def test_can_accept_more_than_one_or_no_family(self):
        self.d['findings']={}
        self.assertEqual(resolve_report(self.m,self.v,self.d)['retained'],[])
        self.v.update(agreement=['a','b'],disputed=[])
        for finding in self.v['findings'].values():
            finding['citations']=[dict(self.site,snapshot='snap')]
        self.assertEqual(resolve_report(self.m,self.v,self.d)['retained'],['a','b'])

    def test_rejects_source_mismatch(self):
        self.d['findings']['a']['operation']=dict(self.site,quote='foreign')
        with self.assertRaises(ValueError):
            resolve_report(self.m,self.v,self.d)

    def test_confirmed_output_requires_a_real_witness_and_checks_local_counterevidence(self):
        self.v.update(agreement=['a','b'],disputed=[],cluster_findings={})
        assessments={'a':dict(status='REFUTED',witness=dict(operation=self.site)),'b':dict(status='INSUFFICIENT')}
        self.assertEqual(resolve_report(self.m,self.v,self.d,attestations=assessments)['retained'],[])
        assessments['a']['witness']['operation']=dict(file='F1',line=1,quote='check();')
        self.assertEqual(resolve_report(self.m,self.v,self.d,attestations=assessments)['retained'],['a'])

    def test_two_operations_on_one_line_do_not_share_a_refutation(self):
        self.m['sources'][0]['lines']['2']='write(); cleanup();'
        self.site['quote']='write(); cleanup();'
        self.v.update(agreement=['a','b'],disputed=[],cluster_findings={})
        assessments={'a':dict(status='REFUTED',witness=dict(operation=dict(file='F1',line=2,quote='cleanup()'))),
                     'b':dict(status='INSUFFICIENT')}
        self.assertEqual(resolve_report(self.m,self.v,self.d,attestations=assessments)['retained'],['a'])

    def test_third_independent_family_can_be_reported_with_matching_native_proof(self):
        self.m['cards']['c']={}
        self.v.update(agreement=['a','b'],disputed=[],tool_counts={'a':1,'b':1,'c':0})
        for finding in self.v['findings'].values():
            finding['citations']=[dict(self.site,snapshot='snap')]
        self.d['reviews']['c']={}
        self.d['findings']['c']=dict(relation='independent',operation=self.site,consequence=self.site)
        self.v['cluster_findings']={'c':[dict(status='SUPPORTED',witness=dict(operation=dict(file='F1',line=2,end_line=2)))]}
        report=resolve_report(self.m,self.v,self.d,include_independent=True)
        self.assertEqual(report['retained'],['a','b','c'])
