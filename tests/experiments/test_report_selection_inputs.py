import unittest

from scripts.experiments.report_selection_inputs import extract


class InputTests(unittest.TestCase):
    def test_compiler_diagnostic_anchor_keeps_its_own_provenance(self):
        source = 'pragma solidity ^0.8.0;'
        raw = dict(id='a', snapshot_id='s', filename='contract.sol', source=source, evidence=[])
        site = dict(snapshot_id='s', file='contract.sol', lines=[1], quote=source, rule='scoped_diagnostic')
        card = dict(family='SWC-103', source_sites=[site], report_ids=[], neural_sites=[])
        report = dict(snapshots=['s'], retained=[], findings={})
        _, anchors = extract(raw, {'categories': [card]}, report, report, report,
                             dict(sites={}, confirmed={}), dict(source=[], fresh_matched=[]))
        self.assertEqual([dict(line=1, quote=source, origins=['scoped_diagnostic'])], anchors['SWC-103'])
