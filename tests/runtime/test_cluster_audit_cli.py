import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.__main__ import main


class ClusterAuditEntryTests(unittest.TestCase):
    def test_inspect_cluster_ledger_also_exports_matching_material(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            directory = Path(folder)
            source, target = directory/'records.json', directory/'audit.json'
            source.write_text(json.dumps([dict(id='unit',source='contract Example { uint n; }')]))
            self.assertEqual(main(['inspect','--records',str(source),'--output',str(target),'--cluster-ledger']),0)
            row, = json.loads(target.read_bytes())
            ledger = row['cluster_ledger']
            self.assertEqual(set(ledger['families']),set(row['judgment_material']['cards']))
            self.assertEqual(ledger['sources'][0]['snapshot'],row['judgment_material']['sources'][0]['snapshot'])

    def test_archived_excerpt_is_a_cue_not_a_consequence(self):
        from scripts.experiments.run_cluster_audit import citation_lines
        card = dict(sites=[dict(line=11,end_line=12)])
        self.assertEqual(citation_lines(['E1','L8','L99','E0','no'],card,{8,11,12}),[8,11])

    def test_candidate_only_accepts_empty_prior_and_rejects_half_a_prior(self):
        from types import SimpleNamespace
        from scripts.experiments.run_cluster_audit import load_inputs
        unit = dict(file='F1', snapshot='test', lines={'1':'contract Test {}'}, compiler=None)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'input.json'
            path.write_text(json.dumps([dict(id='unit',judgment_material=dict(sources=[unit],cards={}),
                            cluster_ledger=dict(schema='cluster-ledger-v1',sources=[dict(file='F1',snapshot='test')],families={}))]))
            opts = SimpleNamespace(input=path,ledgers=None,source_review=None,ranked_review=None)
            _,_,finals,plans,_,_,_ = load_inputs(opts)
            self.assertEqual(finals['unit']['retained'],[])
            self.assertEqual(plans,{'unit':{}})
            opts.source_review = Path(folder)
            with self.assertRaises(ValueError):
                load_inputs(opts)

    def test_fresh_inspect_dispatches_nonranked_candidate_with_its_own_sink(self):
        from types import SimpleNamespace
        from scripts.experiments.run_cluster_audit import load_inputs
        from tests.collection.test_candidate_discovery_randomness import compiler_record
        code = 'pragma solidity ^0.4.24; contract Test { function pay(address a) public { a.transfer(1); } }'
        record = compiler_record(code, reports=[('SWC-105','a.transfer(1)')])
        record['id'] = 'unit'
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            directory = Path(folder)
            source, target = directory/'source.json', directory/'input.json'
            source.write_text(json.dumps([record]))
            self.assertEqual(main(['inspect','--records',str(source),'--output',str(target),'--cluster-ledger']),0)
            opts = SimpleNamespace(input=target,ledgers=None,source_review=None,ranked_review=None)
            _, _, _, plans, _, _, _ = load_inputs(opts)
            record = plans['unit']['access_control']
            self.assertFalse(record['was_reported'])
            self.assertTrue(record['initial'])
            self.assertTrue(all(t['phase']=='awaken' for t in record['initial']))
