from copy import deepcopy
import unittest

from scripts.experiments.run_certified_no_effect import publish_certified, object_digest


class CertifiedNoEffectTests(unittest.TestCase):
    def setUp(self):
        ss='a'*64
        self.site=dict(category='SWC-135',site_id='D1',file='F1',path='contract.sol',snapshot=ss,local_line=3,line=3,
                       display_quote='function fee() private {}',quote='function fee() private {}',start=40,end=63,
                       column_start=0,column_end=22,source_model=[],native=[])
        self.cert=dict(category='SWC-135',snapshot_id=ss,file='contract.sol',basis='solc:private_declaration_removal_certificate',
                       compiler_sha256='b'*64,original_output_sha256='c'*64,variant_output_sha256='d'*64,
                       original_surface_sha256='e'*64,variant_surface_sha256='e'*64,
                       original_input_sha256='f'*64,variant_input_sha256='0'*64,
                       removal_byte_range={'start':40,'length':25},source_byte_range={'start':40,'length':22},
                       removal_excerpt='function fee() private {}',effective_settings={},line=3)
        self.cert['site_id']='D1'
        self.cert['certificate_sha256']=object_digest(self.cert)
        self.site['native']=[self.cert]
        self.row=dict(id='file',categories=[dict(family='other')])
        self.base=dict(id='file',snapshots=[ss],retained=['other'],findings=dict(other={'fact':7}),pending={},unconfirmed=[])
        self.audit=dict(sites={},confirmed={})

    def decision(self,name):
        return {'D1':dict(decision=name,quote='function fee()',reason='The bound removal comparison is accepted.')}

    def test_native_certificate_and_bound_model_acceptance_are_both_required(self):
        c,r,a=publish_certified(self.row,self.base,self.audit,[self.site],self.decision('accept'))
        self.assertIn('SWC-135',r['retained'])
        self.assertEqual(r['findings']['SWC-135']['basis'],'verified_private_declaration_removal')
        self.assertEqual(r['findings']['other'],self.base['findings']['other'])
        self.assertEqual(len(self.row['categories']),1)
        for decision in ('insufficient','counterexample'):
            _,r,a=publish_certified(self.row,self.base,self.audit,[self.site],self.decision(decision))
            self.assertNotIn('SWC-135',r['retained'])
            self.assertEqual(a['removal_certificate_review']['decisions']['D1']['decision'],decision)

    def test_mismatched_compilation_surface_and_unbound_acceptance_cannot_publish(self):
        bad=deepcopy(self.site)
        bad['native'][0]['variant_surface_sha256']='f'*64
        with self.assertRaises(ValueError):
            publish_certified(self.row,self.base,self.audit,[bad],self.decision('accept'))
        wrong=self.decision('accept')
        wrong['D1']['quote']='a different function'
        with self.assertRaises(ValueError):
            publish_certified(self.row,self.base,self.audit,[self.site],wrong)
