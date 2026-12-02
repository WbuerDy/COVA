"""Taxonomy integration must preserve subtype meaning and the evidence boundary."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from scripts.data.collect_elsa143 import CATEGORY_MAPS, collect_sample
from tests.evidence.model.test_evidence_packet import record


class SmartBugsTaxonomyTests(unittest.TestCase):
    def test_short_address_survives_projection_without_source_or_gold(self):
        source = 'contract SOURCE_CANARY { function sendCoin(address to, uint n) public {} }'
        value = record(source, [('short_address', 'sendCoin(address to, uint n)')],
                       truth='PRIVATE_GOLD', native_category='PRIVATE_NATIVE')
        labels = {'short_address': 'Short address', 'no_target': 'No target'}
        packet = prepare_evidence(value, labels)['packet']
        validate_packet(packet)
        self.assertEqual([c['category'] for c in packet['candidates']], ['short_address'])
        self.assertNotIn('CANARY', json.dumps(packet))
        self.assertNotIn('PRIVATE_', json.dumps(packet))
        altered = copy.deepcopy(value)
        altered['truth'] = 'SWC-109'
        self.assertEqual(prepare_evidence(altered, labels)['packet'], packet)

    def test_missing_native_reports_never_create_short_address_candidate(self):
        value = record('contract Empty {}', truth='short_address')
        labels = {'short_address': 'Short address', 'no_target': 'No target'}
        packet = prepare_evidence(value, labels)['packet']
        self.assertEqual(packet['candidates'], [])

    def test_legacy_other_does_not_expand_based_on_truth(self):
        value = record('contract Empty {}', [('benchmark_other', 'contract Empty')], truth='SWC-109')
        labels = {'benchmark_other': 'Legacy', 'SWC-109': 'Storage',
                  'short_address': 'Short address', 'no_target': 'No target'}
        packet = prepare_evidence(value, labels)['packet']
        self.assertEqual([c['category'] for c in packet['candidates']], ['benchmark_other'])

    def test_native_reports_keep_storage_and_gas_subtypes_through_collector(self):
        # Replayed export envelopes exercise the production parser, filter and
        # evidence projection. Actual detector behavior is checked separately.
        exports = {
            'slither': json.dumps({'success': True, 'results': {'detectors': [
                {'check': 'uninitialized-storage', 'description': 'storage pointer',
                 'elements': [{'type': 'node', 'source_mapping': {'lines': [2]}}]},
                {'check': 'uninitialized-state', 'description': 'different issue'},
                {'check': 'costly-loop', 'description': 'optimization warning'}]}}),
            'smartcheck': 'ruleId: SOLIDITY_GAS_LIMIT_IN_LOOPS\nline: 2\ncontent: for\n'
                          'ruleId: SOLIDITY_EXTRA_GAS_IN_LOOPS\nline: 2\ncontent: for\n',
        }
        with tempfile.TemporaryDirectory() as directory:
            specs = []
            for tool, output in exports.items():
                path = Path(directory) / (tool + '.py')
                path.write_text('print(' + repr(output) + ')\n')
                specs.append(dict(tool=tool, format=tool, version={}, requires_compiler=False,
                                  argv=[sys.executable, str(path)], category_map=CATEGORY_MAPS[tool]))
            value = collect_sample(dict(id='control', source='pragma solidity ^0.4.19;\ncontract C {}'),
                                   Path(directory) / 'archive', specs, 2)
        self.assertEqual([e['category'] for e in value['evidence']],
                         ['SWC-109', 'unknown', 'unknown', 'SWC-128', 'unknown'])
        packet = prepare_evidence(value, {'SWC-109': 'Storage', 'SWC-128': 'Gas'})['packet']
        self.assertEqual({c['category'] for c in packet['candidates']}, {'SWC-109', 'SWC-128'})

    def test_tx_origin_is_not_ether_withdrawal(self):
        self.assertEqual(CATEGORY_MAPS['slither'].get('tx-origin'), 'SWC-115')
        self.assertEqual(CATEGORY_MAPS['smartcheck'].get('SOLIDITY_TX_ORIGIN'), 'SWC-115')

    def test_category_allowlist_does_not_accept_arbitrary_short_address_strings(self):
        with self.assertRaises(ValueError):
            prepare_evidence(record('contract C {}'), {'short_address_SOURCE_CANARY': 'Bad'})
