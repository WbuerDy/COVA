import json
import unittest

from contract_evidence.evidence.model import diagnostic_confirmation as confirmation


class DiagnosticConfirmationTests(unittest.TestCase):
    material = {'sources': [
        {'file': 'F1', 'compiler': '0.6.12', 'snapshot': 'private snapshot',
         'lines': {'1': 'pragma solidity ^0.6.0;', '20': 'function data() internal view returns (bytes memory) {',
                   '21': '    this;              ', '22': '    return msg.data;', '23': '}'}},
        {'file': 'F2', 'compiler': '0.6.12', 'lines': {'101': 'contract Unrelated {}'}}
    ]}
    sites = [dict(site_id='D_private_opaque', file='F1', line=21, quote='    this; // annotation', display_quote='    this;              ',
                  native=[{'basis':'solc:diagnostic', 'observation':'Statement has no effect.',
                           'tool_report_id':'private tool id', 'category':'SWC-135'}],
                  source_model=[{'reason':'private model vote', 'quote':'private quotation'}])]
    category = 'SWC-135'

    def test_request_scopes_facts_and_does_not_disclose_upstream_selections(self):
        messages, schema = confirmation.request(self.material, self.category, self.sites)
        prompt = messages[1]['content']
        for wanted in ('this;', 'return msg.data', 'Statement has no effect.', '0.6.12', 'SWC-135'):
            self.assertIn(wanted, prompt)
        for secret in ('Unrelated', 'private', 'annotation', 'source_model', 'tool_report_id', 'SWC-102'):
            self.assertNotIn(secret, prompt)
        self.assertEqual(schema['properties']['supported']['items']['properties']['site_id']['enum'], ['S1'])
        self.assertIn('deliberate', str(messages).lower())
        self.assertEqual(schema['properties']['supported']['maxItems'], 1)

    def test_parse_requires_independent_quote_supported_on_the_same_visible_line(self):
        verified = dict(site_id='S1', quote='this;', reason='The receiver alone is an unused expression.')
        self.assertEqual(confirmation.parse(json.dumps({'supported':[verified]}), self.category, self.sites),
                         [dict(verified, site_id='D_private_opaque')])
        self.assertEqual(confirmation.parse('{"supported":[]}', self.category, self.sites), [])
        second = dict(self.sites[0], site_id='B', line=22, quote='    return msg.data;', display_quote='    return msg.data;')
        second_reply = dict(site_id='S2', quote='msg.data', reason='Independently reviewed.')
        for changed in (dict(verified, quote='annotation'), dict(verified, quote='msg.data'),
                        dict(verified, quote=';'), dict(verified, reason=' ')):
            with self.subTest(row=changed):
                rows = confirmation.parse(json.dumps({'supported':[changed, second_reply]}),
                                          self.category, [self.sites[0], second])
                self.assertEqual(rows, [dict(second_reply, site_id='B')])
        with self.assertRaises(ValueError):
            confirmation.parse(json.dumps({'supported':[dict(verified,site_id='foreign')]}), self.category, self.sites)

    def test_repeated_site_keeps_its_first_bound_quote_and_preserves_other_sites(self):
        sites = self.sites + [
            dict(site_id='other', file='F1', line=30, quote='    other;'),
            dict(site_id='unused', file='F1', line=34, quote='    unused;'),
        ]
        valid = dict(site_id='S1', quote='this;', reason='First grounded observation.')
        later = dict(valid, quote='this', reason='Another observation at the same site.')
        other = dict(site_id='S2', quote='other;', reason='Distinct source operation.')
        for first, retained in [(valid, valid), (dict(valid, quote='missing'), later)]:
            with self.subTest(first=first):
                rows = confirmation.parse(json.dumps({'supported': [first, later, other]}), self.category, sites)
                self.assertEqual(rows, [dict(retained, site_id=sites[0]['site_id']), dict(other, site_id='other')])

    def test_validates_file_coordinates_and_batch(self):
        for site in (dict(self.sites[0],file='F2'), dict(self.sites[0],display_quote='not this source')):
            with self.assertRaises(ValueError):
                confirmation.request(self.material,self.category,[site])
        with self.assertRaises(ValueError):
            confirmation.request(self.material,self.category,[])
        with self.assertRaises(ValueError):
            confirmation.request(self.material,self.category,self.sites*9)

    def test_substring_must_overlap_the_named_operation_on_a_shared_line(self):
        site = dict(site_id='A', file='F1', line=1, quote='left; right;', display_quote='left; right;',
                    column_start=6, column_end=12)
        rows = lambda quote: json.dumps({'supported':[dict(site_id='S1', quote=quote, reason='Unused value.')]})
        self.assertEqual(confirmation.parse(rows('left;'), self.category, [site]), [])
        self.assertTrue(confirmation.parse(rows('right;'), self.category, [site]))
