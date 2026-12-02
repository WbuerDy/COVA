import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.run_cluster_audit import digest
from scripts.experiments.run_scoped_diagnostic_review import jobs_digest, model_receipts
from scripts.experiments.scoped_retry_jobs import build, parse_target, target_request


class ScopedJobTests(unittest.TestCase):
    def test_retry_replaces_incomplete_response_with_independent_single_property_jobs(self):
        m = dict(sources=[dict(file='F1', snapshot='s', compiler='0.7.6',offset=0, lines={'1':'pragma solidity ^0.7.6;'})])
        rows = [dict(id=cid, judgment_material=m) for cid in ('a','b')]
        jobs = build(rows,['SWC-103','SWC-100','SWC-104'],{'b'})
        self.assertEqual([(j['id'], j['view']) for j in jobs],[('b','SWC-100'),('b','SWC-103')])
        for j in jobs:
            self.assertEqual(j['schema']['properties']['observations']['maxItems'],1)
            self.assertEqual(j['schema']['properties']['observations']['items']['properties']['category']['enum'],[j['view']])
            self.assertIn('pragma solidity',j['messages'][1]['content'])

    def test_single_site_retry_cannot_promote_a_different_line(self):
        site = dict(site_id='internal',category='SWC-103',file='F1',line=1,quote='pragma solidity ^0.7.6;')
        material = dict(sources=[dict(file='F1',compiler='0.7.6',lines={'1':site['quote']})])
        messages,schema = target_request(material,'SWC-103',site)
        self.assertNotIn('internal',messages[1]['content'])
        self.assertEqual(set(schema['properties']),{'decision','quote','reason'})
        verdict = dict(decision='supported',quote='^0.7.6',reason='The constraint permits multiple versions.')
        self.assertEqual(parse_target(json.dumps(verdict),'SWC-103',site)[0]['site_id'],'internal')
        for change in (dict(quote='missing'),dict(decision='insufficient')):
            self.assertEqual(parse_target(json.dumps(dict(verdict,**change)),'SWC-103',site),[])

    def test_changed_job_or_raw_response_cannot_be_published(self):
        jobs = [dict(id='a',view='source',budget=100)]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            atomic_json(root/'protocol.json',dict(jobs_sha256=jobs_digest(jobs)))
            entry = dict(id='a',view='source',called=True,error=None,finish_reason='stop',raw='{}')
            batch = root/'review-00000.json'
            atomic_json(batch,[entry])
            atomic_json(root/'complete.json',dict(protocol_sha256=digest(root/'protocol.json'),batches={batch.name:digest(batch)}))
            self.assertEqual(model_receipts(root,jobs)['a','source'],entry)
            with self.assertRaises(ValueError):
                model_receipts(root,[dict(jobs[0],budget=101)])
            atomic_json(batch,[dict(entry,raw='{"changed":true}')])
            with self.assertRaises(ValueError):
                model_receipts(root,jobs)
