import json
import unittest

from contract_evidence.evidence.model import scoped_diagnostics as diag


class ScopedDiagnosticsTests(unittest.TestCase):
    material = {'sources': [{'file': 'F1', 'offset': 0, 'snapshot': 'snap', 'compiler': '0.7.6',
                             'lines': {'1': 'pragma solidity ^0.7.0;', '3': 'contract C {}'}}], 'cards': {}}

    def test_request_only_includes_checks_in_the_declared_audit_scope(self):
        self.assertEqual(diag.active_checks(['SWC-104', 'SWC-107']), [])
        self.assertEqual(diag.active_checks(['SWC-104', 'SWC-103']), ['SWC-103'])
        messages, _ = diag.source_request(self.material, ['SWC-103'])
        self.assertIn('SWC-103', messages[1]['content'])
        self.assertNotIn('SWC-108', messages[1]['content'])

    def test_source_nominations_must_quote_the_same_nonblank_line(self):
        row = dict(category='SWC-103', line=1, quote='^0.7.0', reason='More than one version is allowed.')
        raw = json.dumps({'observations': [row, dict(row, line=3), dict(row, category='SWC-104')]})
        result = diag.parse_source(raw, self.material, ['SWC-103'])
        self.assertEqual(len(result['observations']), 1)
        self.assertEqual(result['observations'][0]['snapshot'], 'snap')
        self.assertEqual(len(result['rejected']), 2)
