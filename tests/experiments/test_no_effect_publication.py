from copy import deepcopy
import unittest

from scripts.experiments.run_no_effect_review import prior_decision, merge_candidates, _release


class NoEffectPublicationTests(unittest.TestCase):
    def setUp(self):
        self.sites = {i:dict(site_id=i,file='F1',line=n,local_line=n,snapshot='hash',quote=i)
                      for n,i in enumerate(('a','b'),1)}
        self.cites = [dict(file=s['file'],line=s['line'],local_line=s['line'],snapshot=s['snapshot'],quote=s['quote'])
                      for s in self.sites.values()]
        self.w = [dict(origin='scoped_diagnostic',witness=dict(site_id=i,confirmation=dict(site_id=i)))
                  for i in self.sites]
        self.f = dict(basis='native_source_and_targeted_diagnostic',citations=self.cites,admissible_witnesses=self.w)

    def test_only_proved_locations_are_removed(self):
        left, removed=prior_decision(self.f,self.sites,{'a'})
        self.assertEqual(left['citations'],[self.cites[1]])
        self.assertEqual(removed,['a'])
        self.assertEqual(prior_decision(self.f,self.sites,{'a','b'}),(None,['a','b']))
        self.assertEqual(self.f['citations'],self.cites)

    def test_unmatched_citation_or_other_witness_prevents_retraction(self):
        for field in ('quote','snapshot','file','local_line'):
            f=deepcopy(self.f)
            f['citations'][0][field]='unknown'
            self.assertEqual(prior_decision(f,self.sites,{'a','b'}),(f,[]))
        f=deepcopy(self.f)
        f['admissible_witnesses'][0]['origin']='different_independent_source'
        self.assertEqual(prior_decision(f,self.sites,{'a','b'}),(f,[]))

    def test_retracted_evidence_leaves_candidate_and_other_findings_intact(self):
        old={'id':'anon','snapshots':['hash'],'retained':['other','SWC-135'],'findings':{'other':{'marker':1},'SWC-135':self.f},
             'unconfirmed':[],'pending':{}}
        before={'id':'anon','categories':[{'family':'other'},{'family':'SWC-135','entry_ids':['a','b'],'source_sites':[]}]}
        staged=dict(sites=[],keep=None,removed=['a','b'],intent={},source_rejections=[])
        row, final, _ = _release(before,old,{'sites':{},'confirmed':{}},staged,[])
        self.assertEqual(row,before)
        self.assertEqual(final['retained'],['other'])
        self.assertEqual(final['findings']['other'],old['findings']['other'])
        self.assertIn('SWC-135',final['unconfirmed'])
        self.assertIn('SWC-135',old['retained'])

    def test_existing_source_candidate_persists_new_native_anchor(self):
        row={'id':'anon','categories':[{'family':'SWC-135','entry_ids':['prior'],'source_sites':[{'signal_id':'prior'}]}]}
        site=dict(site_id='new',category='SWC-135',snapshot='snapshot',path='contract.sol',local_line=4,
                  start=5,end=8,column_start=1,column_end=4,quote=' abc;',native=[{}])
        merge_candidates(row,[site,site])
        card=row['categories'][0]
        self.assertEqual(card['entry_ids'],['prior','new'])
        self.assertEqual([s['signal_id'] for s in card['source_sites']],['prior','new'])
