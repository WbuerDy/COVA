from argparse import Namespace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


class RecallPublicationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.candidate = dict(id='sample', categories=[])
        self.report = dict(id='sample', retained=[], unconfirmed=[], findings={}, pending={}, snapshots=[])
        self.save('candidates', [self.candidate])
        self.save('reports', [self.report])
        self.save('material', [dict(id='sample', judgment_material=dict(sources=[], cards={}))])
        self.protocol = dict(schema='source-citation-publication-v1', audit_scope=[], contracts=1,
                             material_sha256=sha256((self.root/'material.json').read_bytes()).hexdigest())
        self.save('protocol', self.protocol)
        self.args = Namespace(prior_run=self.root, material=self.root/'material.json', raw_dir=None, profile='reviewed',
                              output=self.root/'release', verify_run=None)

    def save(self, name, data):
        (self.root / (name + '.json')).write_text(json.dumps(data))

    def run_release(self):
        from scripts.experiments.run_recall_review import run
        run(self.args)

    def test_replays_all_inputs_and_detects_changed_output(self):
        self.run_release()
        self.assertEqual(json.loads((self.args.output/'reports.json').read_bytes()), [self.report])
        self.args.verify_run, self.args.output = self.args.output, None
        self.run_release()
        (self.args.verify_run/'reports.json').write_text('[]')
        with self.assertRaises(ValueError):
            self.run_release()

    def test_different_roster_material_and_missing_ledger_rejected(self):
        for item, value in [('reports', []), ('material', []), ('protocol', dict(self.protocol, audit_scope=['SWC-102']))]:
            path = self.root/(item+'.json')
            previous = path.read_bytes()
            with self.subTest(item=item):
                self.save(item, value)
                with self.assertRaises(ValueError):
                    self.run_release()
                self.assertFalse(self.args.output.exists())
                path.write_bytes(previous)
