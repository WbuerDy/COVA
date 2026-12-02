import json
import unittest

from contract_evidence.common.schema import digest
from contract_evidence.evidence.model import removal_review as review
from contract_evidence.evidence.model.family_report import numbered_source


def fixture():
    source = '    function hidden() private {}'
    snap = '1' * 64
    material = {'sources':[dict(file='F1', compiler='0.8.20', snapshot=snap,
                      lines={'1':'contract Example {', '3':source, '5':'    function check() public { hidden(); }', '6':'}'})],
                'cards':{'previous_model_vote':'private_verdict'}}
    site = dict(category='SWC-135', file='F1', path='Original.sol', line=3, local_line=3, quote=source,
                display_quote=source, column_start=4,column_end=30, snapshot=snap, site_id='DinternalSite',
                source_model=[{'reason':'private_model_nomination'}])
    cert = dict(basis='solc:private_declaration_removal_certificate',site_id=site['site_id'],
                category='SWC-135',file=site['path'], line=3, quote=source,snapshot_id=snap,
                declaration_name='hidden',declaration_kind='FunctionDefinition',compiler_version='0.8.20',
                metadata_hash_policy='metadata.bytecodeHash=none in both builds to exclude the source-dependent metadata hash.',
                effective_settings={'metadata':{'bytecodeHash':'none'}},
                observation='sensitive_native_narrative',
                source_byte_range={'start':24,'length':26},removal_byte_range={'start':24,'length':28},
                removal_excerpt=source.strip())
    for i,field in enumerate(('compiler_sha256','original_input_sha256','variant_input_sha256',
                              'original_output_sha256','variant_output_sha256','original_surface_sha256'),2):
        cert[field] = str(i)*64
    cert['variant_surface_sha256']=cert['original_surface_sha256']
    cert['certificate_sha256']=digest(cert)
    site['native']=[cert]
    return material,site


class RemovalReviewTests(unittest.TestCase):
    def test_request_shows_exact_closed_build_evidence_and_hides_prior_review(self):
        material,site=fixture()
        messages,schema=review.request(material,site)
        body=messages[1]['content']
        self.assertTrue(body.startswith(numbered_source(material)))
        for key in ('compiler_sha256','original_input_sha256','variant_input_sha256',
                    'original_output_sha256','variant_output_sha256','original_surface_sha256','certificate_sha256'):
            self.assertIn(site['native'][0][key],body)
        for hidden in ('Original.sol','DinternalSite','private_model_nomination','sensitive_native_narrative'):
            self.assertNotIn(hidden,body)
        self.assertIn('creation bytecode',str(messages))
        self.assertIn('storage',str(messages))
        self.assertEqual(schema['properties']['decision']['enum'],['accept','counterexample','insufficient'])

    def test_request_rejects_tampered_and_mismatched_certificates_even_when_resealed(self):
        for mismatch in ('checksum','variant_surface_sha256','site_id','snapshot_id','compiler_version'):
            mat,site=fixture()
            cert=site['native'][0]
            if mismatch=='checksum':
                cert['declaration_name']='other'
            else:
                cert[mismatch]='0'*64
                cert.pop('certificate_sha256')
                cert['certificate_sha256']=digest(cert)
            with self.subTest(mismatch=mismatch), self.assertRaises(ValueError):
                review.request(mat,site)

    def test_accept_requires_the_target_and_reference_requires_an_exact_countercitation(self):
        material,site=fixture()
        def check(decision,line,quote,reason='This concrete declaration or use binds to hidden.'):
            return review.parse(json.dumps(dict(decision=decision,line=line,quote=quote,reason=reason)),site,material)
        self.assertEqual(check('accept',3,'function hidden()')['decision'],'accept')
        self.assertEqual(check('accept',5,'hidden();')['decision'],'insufficient')
        self.assertEqual(check('accept',3,'private')['decision'],'insufficient')
        other=check('counterexample',5,'hidden();')
        self.assertEqual(other['countercitation'],dict(file='F1',line=5,quote='hidden();',snapshot=site['snapshot']))
        self.assertEqual(check('counterexample',5,'unknown();')['decision'],'insufficient')
        self.assertEqual(check('insufficient',0,'')['decision'],'insufficient')
        raw=json.dumps(dict(decision='counterexample',line=5,quote='hidden();',reason='Claims another binding.'))
        self.assertEqual(review.parse(raw,site)['decision'],'insufficient')
