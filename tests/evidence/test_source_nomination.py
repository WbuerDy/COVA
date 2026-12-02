import unittest

from contract_evidence.evidence.model import source_nomination as review


class SourceNominationTests(unittest.TestCase):
    def setUp(self):
        self.mat = {'sources': [{'file': 'F1', 'snapshot': 'snap', 'lines': {'2':'    uint a;'}}],
                    'cards': {'answer_from_tools': {}}}

    def test_prompt_uses_source_and_shared_catalog_only(self):
        messages, schema = review.request(self.mat)
        self.assertEqual(len(schema['properties']['sites']['items']['properties']['category']['enum']), 20)
        body = messages[1]['content']
        self.assertIn('2 |     uint a;', body)
        for private in ('snap','answer_from_tools','F1'):
            self.assertNotIn(private, body)

    def test_quotes_must_be_bound_and_duplicate_tokens_ambiguous(self):
        import json
        self.mat['sources'][0]['lines']['3'] = 'a(); a();'
        response = json.dumps({'sites': [dict(category='SWC-108',line=2,quote='uint a;'),
            dict(category='SWC-108',line=3,quote='a()'), dict(category='SWC-135',line=12,quote='a')]})
        sites, invalid = review.parse(response, self.mat)
        self.assertEqual([(s['category'],s['line'],s['quote']) for s in sites],[('SWC-108',2,'uint a;')])
        self.assertEqual(invalid, 2)

    def test_corroboration_rejects_neighbouring_operations_and_ambiguous_matches(self):
        site = dict(category='SWC-108',file='F1',snapshot='snap',line=2,
                    column_start=0,column_end=6,display_quote='uint a; uint b;',site_id='A')
        base = dict(category='SWC-108',line=2,file='F1',snapshot='snap')
        self.assertEqual(review.matching([dict(base,quote='uint b')],[site]),{})
        self.assertEqual(review.matching([dict(base,quote='int a')],[site]),{})
        self.assertEqual(review.matching([dict(base,quote='uint a')],[site,dict(site,site_id='B')]),{})
        self.assertEqual(list(review.matching([dict(base,quote='uint a')],[site])),['A'])
        self.assertEqual(review.matching([dict(base,quote='uint a',snapshot='other')],[site]),{})

    def test_native_receipt_must_have_confirmed_native_category_and_build(self):
        import hashlib
        source = 'uint a;\n'
        snapshot = hashlib.sha256(source.encode()).hexdigest()
        material = dict(sources=[dict(file='F1',offset=0,snapshot=snapshot,lines={'1':'uint a;'})])
        raw = dict(source=source,snapshot_id=snapshot,filename='a.sol',compiler_ast={'integrity_sha256':'build'})
        w = dict(category='SWC-108',file='a.sol',snapshot_id=snapshot,line=1,quote='uint a;',
                 source_byte_range=dict(start=0,length=6),observation='Default visibility',basis='solc:declaration',
                 compilation_id='build')
        def run(family, proofs):
            r = dict(findings={family:dict(admissible_witnesses=[
                dict(origin='scoped_diagnostic',witness={'native':proofs})])})
            return review.published_native_sites(raw,material,r)
        self.assertEqual(len(run('SWC-108',[w,w])),1)
        self.assertFalse(run('SWC-100',[w]))
        self.assertFalse(run('SWC-108',[dict(w,compilation_id='different')]))
        self.assertFalse(run('SWC-108',[dict(w,snapshot_id='different')]))

    def test_appendix_finding_remains_in_candidate_lifecycle(self):
        import sys
        import runpy
        from unittest.mock import patch
        from pathlib import Path
        from scripts.experiments.run_citation_review import _validate
        directory = Path(__file__).resolve().parents[2]/'work/dappscan-recall-20261121/source-review'
        with patch.object(sys,'path',[str(directory),*sys.path]):
            principal = runpy.run_path(str(directory/'publish.py'))['principal_appendix']
        proof = dict(admissible_witnesses=[dict(origin='verified_compiler_operation')])
        report = dict(id='item',findings={'SWC-108':proof},retained=['SWC-108'],unconfirmed=[],
                      pending={},snapshots=['snap'])
        principal(report,set())
        _validate(dict(categories=[dict(family='SWC-108')]), report, self.mat)
        self.assertEqual(report['appendix_findings']['SWC-108'],proof)
        self.assertEqual(report['unconfirmed'],['SWC-108'])
