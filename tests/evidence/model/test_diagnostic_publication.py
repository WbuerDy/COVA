import copy
import unittest

from contract_evidence.common.schema import source_digest
from contract_evidence.evidence.model.diagnostic_publication import assemble, publish


class DiagnosticPublicationTests(unittest.TestCase):
    def setUp(self):
        dep = 'pragma solidity 0.4.26;'
        source = 'contract T {\n    uint first; uint second; // 多字节\n}'
        self.sha = source_digest(source)
        self.raw = dict(id='a', filename='Main.sol', source=source, dependencies={'Dep.sol': dep})
        self.material = dict(sources=[
            dict(file='F1', offset=0, snapshot=source_digest(dep), lines={'1': dep}),
            dict(file='F2', offset=1, snapshot=self.sha,
                 lines={'2': 'contract T {', '3': '    uint first; uint second;       ', '4': '}'})])
        self.w = dict(file='Main.sol', line=2, quote=source.splitlines()[1], category='SWC-108',
                      source_byte_range=dict(start=source.index('uint first'), length=len('uint first')),
                      snapshot_id=self.sha, basis='solc:VariableDeclaration', observation='Implicit state.')
        self.ob = dict(file='F2', line=3, category='SWC-108', snapshot=self.sha,
                       quote='uint first;', reason='Implicit field visibility.')
        self.row = dict(id='a', categories=[], metadata='retain')
        self.report = dict(id='a', retained=[], findings={}, pending={}, unconfirmed=[],
                           snapshots=[source_digest(dep), self.sha], metadata='retain')

    def test_same_line_other_statement_and_ambiguous_substrings_stay_separate(self):
        for q in ('uint second;', 'uint', 'uint first; uint second;'):
            with self.subTest(quote=q):
                sites = assemble(self.raw, self.material, [self.w], [dict(self.ob, quote=q)])
                self.assertFalse(any(s['native'] and s['source_model'] for s in sites['SWC-108']))
                self.assertTrue(any(s['source_model'] for s in sites['SWC-108']))
        invalid = dict(self.w, snapshot_id='old')
        stale = dict(self.ob, snapshot='old')
        self.assertEqual(assemble(self.raw, self.material, [invalid], [stale]), {})

    def test_three_view_same_operation_is_required_to_publish(self):
        sites = assemble(self.raw, self.material, [self.w], [self.ob])
        site, = sites['SWC-108']
        self.assertEqual((site['file'],site['line'],site['local_line']), ('F2',3,2))
        self.assertEqual(site['quote'], self.w['quote'])
        confirmation = dict(site_id=site['site_id'], quote='uint first;', reason='No modifier.')
        for key, value in [('site_id', 'other'), ('quote','uint second;'), ('reason','')]:
            with self.subTest(key=key):
                row, report = publish(self.row, self.report, sites, {'SWC-108':[dict(confirmation, **{key:value})]})
                self.assertEqual([r['family'] for r in row['categories']], ['SWC-108'])
                self.assertEqual(report['retained'], [])
        row, report = publish(self.row, self.report, sites, {'SWC-108':[confirmation]})
        self.assertEqual(report['retained'], ['SWC-108'])
        self.assertEqual(set(report['findings']), {'SWC-108'})
        self.assertEqual(report['findings']['SWC-108']['citations'][0]['line'], 3)
        self.assertEqual(self.row['categories'], [])
        self.assertEqual(self.report['retained'], [])
        self.assertEqual(publish(row, report, sites, {'SWC-108':[confirmation]}), (row,report))

    def test_source_only_and_empty_rounds_preserve_old_rows(self):
        sites = assemble(self.raw,self.material,[],[self.ob])
        row, report = publish(self.row,self.report,sites,{})
        self.assertEqual(row['categories'][0]['family'], 'SWC-108')
        self.assertEqual(report['unconfirmed'], ['SWC-108'])
        self.assertEqual(report['retained'], [])
        self.assertEqual(publish(self.row,self.report,{},{}), (self.row,self.report))
        material = copy.deepcopy(self.material)
        material['sources'][1]['offset'] += 1
        with self.assertRaises(ValueError):
            assemble(self.raw,material,[self.w],[self.ob])
