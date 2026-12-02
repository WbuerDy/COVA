import json
from argparse import Namespace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.experiments import run_citation_review as runner


class CitationPublicationTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.prior = self.root / 'prior'
        self.factual = self.root / 'factual'
        self.prior.mkdir()
        self.factual.mkdir()
        raw = self.root / 'sample.json'
        source = 'contract Test {}'
        snapshot = sha256(source.encode()).hexdigest()
        self.save(raw, dict(id='sample', filename='contract.sol', source=source, snapshot_id=snapshot))
        material = self.root / 'material.json'
        self.save(material, [dict(id='sample', judgment_material=dict(cards={}, sources=[
            dict(file='F1', snapshot=snapshot, offset=0, lines={'1': source})]))])
        digest = sha256(material.read_bytes()).hexdigest()
        self.save(self.prior / 'protocol.json', dict(schema='private-removal-certificate-publication-v1',
                                                    material_sha256=digest, contracts=1, audit_scope=[]))
        self.save(self.prior / 'candidates.json', [dict(id='sample', categories=[], input=str(raw),
                                                       input_sha256=sha256(raw.read_bytes()).hexdigest())])
        self.report = dict(id='sample', retained=[], unconfirmed=[], findings={}, pending={}, snapshots=[snapshot])
        self.save(self.prior / 'reports.json', [self.report])
        self.save(self.factual / 'protocol.json', dict(schema='source findings and independently confirmed leading diagnosis',
                                                       records=1, input_sha256=digest))
        self.save(self.factual / 'reports.json', [dict(id='sample', facts=[], mapping={})])
        receipt = self.root / 'cluster.json'
        self.save(receipt, dict(schema='cluster-contract-audit-v1', input_sha256=digest,
                                source_protocol_sha256=sha256((self.factual / 'protocol.json').read_bytes()).hexdigest(),
                                source_reports_sha256=sha256((self.factual / 'reports.json').read_bytes()).hexdigest()))
        self.out = self.root / 'result'
        self.args = Namespace(prior_run=self.prior, factual_run=self.factual, material=material,
                              cluster_protocol=receipt, raw_dir=None, output=self.out, verify_run=None)

    @staticmethod
    def save(path, value):
        path.write_text(json.dumps(value))

    def test_empty_inventory_is_counted_and_publication_replays(self):
        runner.run(self.args)
        self.assertEqual(json.loads((self.out / 'reports.json').read_bytes()), [self.report])
        self.args.output, self.args.verify_run = None, self.out
        runner.run(self.args)
        self.save(self.out / 'reports.json', [])
        with self.assertRaises(ValueError):
            runner.run(self.args)

    def test_rejects_factual_material_mismatch_before_publication(self):
        self.save(self.factual / 'protocol.json', dict(records=1, input_sha256='foreign'))
        with self.assertRaises(ValueError):
            runner.run(self.args)
        self.assertFalse(self.out.exists())

    def test_factual_rows_are_bound_to_independent_cluster_receipt(self):
        self.save(self.factual / 'reports.json', [dict(id='sample', facts=[], mapping={'N1': 'other'})])
        with self.assertRaisesRegex(ValueError, 'cluster'):
            runner.run(self.args)
        self.assertFalse(self.out.exists())

    def test_missing_audit_for_enabled_compiler_check_is_an_error(self):
        path = self.prior / 'protocol.json'
        self.save(path, dict(json.loads(path.read_bytes()), audit_scope=['SWC-103']))
        with self.assertRaises(ValueError):
            runner.run(self.args)
        self.assertFalse(self.out.exists())
