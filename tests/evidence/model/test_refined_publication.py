import unittest
from types import SimpleNamespace

from scripts.experiments import refine_witnessed_report as release
from scripts.experiments.run_multiview_report import token_hash


class RefinedPublicationTests(unittest.TestCase):
    def test_unfinished_repair_cannot_contribute_individual_witnesses(self):
        receipt = dict(called=True, finish_reason='length', raw='{"findings":[]}', error='incomplete_response')
        result = release.read_repair_witnesses({}, receipt)
        self.assertEqual(result['families'], {})
        self.assertEqual(result['error'], 'incomplete_response')

    def test_altered_source_observation_cannot_supply_recovery_evidence(self):
        tokenizer = SimpleNamespace(decode=lambda tokens, **kwargs: 'line 1')
        job = dict(id='case', tokens=[1], prompt_sha256='bound', input_token_sha256=token_hash([1]))
        row = dict(id='case', stage='source', called=True, prompt_sha256='bound', input_token_sha256=token_hash([1]),
                   input_tokens=1, output_token_ids=[2], output_token_sha256=token_hash([2]), raw='line 1')
        release.check_source_receipt(job,row,tokenizer)
        with self.assertRaises(ValueError):
            release.check_source_receipt(job,dict(row,raw='line 2'),tokenizer)
        with self.assertRaises(ValueError):
            release.check_source_receipt(job,dict(row,prompt_sha256='other contract'),tokenizer)
