"""Offline integration checks with synthetic contract-review material."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from contract_evidence.runtime import opencode_go as go
from scripts.experiments import run_cluster_audit as runner
from tests.evidence.model import test_cluster_audit as fixtures


class RemoteClusterTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ClusterAuditTests()
        fixture.setUp()
        fixture.mat['cards'].pop('other')
        fixture.ledger['families'].pop('other')
        fixture.ledger['schema'] = 'cluster-ledger-v1'
        self.answer = json.dumps(fixture.answer)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.input = self.path/'synthetic.json'
        self.row = dict(id='unit', judgment_material=fixture.mat, cluster_ledger=fixture.ledger)
        runner.atomic_json(self.input, [self.row])
        self.output = self.path/'audit'

    def options(self, *flags):
        return runner.parse_args(['--input', str(self.input), *map(str, flags)])

    def complete(self, messages, schema, limit, *, conversation):
        envelope = dict(id='resp_mock', model=go.DEFAULT_MODEL, status='completed',
                        usage=dict(input_tokens=90, output_tokens=41),
                        output=[dict(type='message', role='assistant', status='completed',
                                     content=[dict(type='output_text', text=self.answer)])])
        return dict(go.parse_response(envelope, go.DEFAULT_MODEL, limit),
                    prompt_sha256=go.request_fingerprint(go.DEFAULT_MODEL, messages, schema, limit))

    def test_cli_requires_explicit_backend_and_separates_local_args(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for flags in ([], ['--model','path','--opencode-go'], ['--model','path','--opencode-key-file','demo'],
                          ['--model','path','--reasoning-effort','medium']):
                with self.subTest(flags=flags), self.assertRaises(SystemExit):
                    self.options('--output', self.output, *flags)
        self.assertEqual(self.options('--opencode-go', '--output', self.output).opencode_go, 'gpt-5.6-luna')
        self.assertEqual(self.options('--model', 'local', '--output', self.output).model, Path('local'))

    def test_remote_response_and_request_replay_without_credentials_or_network(self):
        opts = self.options('--opencode-go', '--output', self.output)
        with patch.object(go, 'OpenCodeGo') as client, contextlib.redirect_stdout(io.StringIO()):
            client.return_value.complete.side_effect = self.complete
            runner.run(opts)
            self.assertEqual(client.return_value.complete.call_count, 1)
        protocol = runner.read(self.output/'protocol.json')
        self.assertEqual(protocol['backend'], 'opencode-go')
        report, = runner.read(self.output/'reports.json')
        self.assertEqual(report['retained'], ['custom'])
        receipt_path = next(self.output.glob('initial-*.json'))
        receipt, = runner.read(receipt_path)
        self.assertEqual((receipt['input_tokens'], receipt['output_tokens'], receipt['response_id']),
                         (90, 41, 'resp_mock'))
        verify = self.options('--opencode-go', '--verify-run', self.output, '--opencode-key-file', self.path/'absent')
        with patch.object(go, 'OpenCodeGo', side_effect=AssertionError('Replay instantiated a live client')):
            with contextlib.redirect_stdout(io.StringIO()):
                runner.run(verify)
            # Envelope fields ignored by the interpreter still belong to the received bytes.
            changed = dict(receipt, response=dict(receipt['response'], metadata={'altered': True}))
            runner.atomic_json(receipt_path, [changed])
            with self.assertRaises(ValueError):
                runner.run(verify)
            for k, value in [('id','other'), ('prompt_sha256','wrong'), ('output_tokens',12),
                             ('raw','{}'), ('response_id','resp_replaced')]:
                runner.atomic_json(receipt_path, [dict(receipt, **{k:value})])
                with self.subTest(field=k), self.assertRaises(ValueError):
                    runner.run(verify)

    def test_remote_audit_binds_both_upstream_local_protocols(self):
        source, ranked = self.path/'source', self.path/'ranked'
        runner.atomic_json(source/'reports.json', [dict(id='unit', facts=[], mapping={}, lead=None)])
        runner.atomic_json(ranked/'reports.json', [dict(id='unit', retained=[], unconfirmed=['custom'])])
        prior = dict(input_sha256=runner.digest(self.input), model='old-local', revision='prior-revision')
        runner.atomic_json(source/'protocol.json', prior)
        runner.atomic_json(ranked/'protocol.json', dict(prior, source_reports_sha256=runner.digest(source/'reports.json')))
        flags = ['--opencode-go', '--source-review', source, '--ranked-review', ranked]
        with patch.object(go, 'OpenCodeGo') as client, contextlib.redirect_stdout(io.StringIO()):
            client.return_value.complete.side_effect = self.complete
            runner.run(self.options('--output', self.output, *flags))
        protocol = runner.read(self.output/'protocol.json')
        self.assertEqual(protocol['mode'], 'audit_existing_report')
        self.assertEqual(protocol['model'], go.DEFAULT_MODEL)
        for layer, path in [('source',source), ('ranked',ranked)]:
            self.assertEqual(protocol['upstream_models'][layer], dict(model='old-local', revision='prior-revision'))
            self.assertEqual(protocol[layer+'_protocol_sha256'], runner.digest(path/'protocol.json'))
        runner.atomic_json(source/'protocol.json', dict(prior, revision='other'))
        with self.assertRaises(ValueError), patch.object(go, 'OpenCodeGo', side_effect=AssertionError):
            runner.run(self.options('--verify-run', self.output, *flags))

    def test_duplicate_response_identifier_keeps_first_receipt_and_aborts(self):
        runner.atomic_json(self.input, [self.row, dict(self.row,id='other')])
        opts = self.options('--opencode-go', '--output', self.output)
        with patch.object(go, 'OpenCodeGo') as client:
            client.return_value.complete.side_effect = self.complete
            with self.assertRaisesRegex(ValueError, 'receipt metadata or request identity'):
                runner.run(opts)
            self.assertEqual(client.return_value.complete.call_count, 2)
        self.assertEqual(len(list(self.output.glob('initial-*.json'))), 1)
        self.assertFalse((self.output/'reports.json').exists())

    def test_failure_is_recorded_and_does_not_issue_another_request(self):
        for failure in [OSError('transport unavailable'), ValueError('usage missing')]:
            directory = self.output/type(failure).__name__
            with self.subTest(error=failure), patch.object(go, 'OpenCodeGo') as client:
                client.return_value.complete.side_effect = failure
                with self.assertRaises(type(failure)):
                    runner.run(self.options('--opencode-go', '--output', directory))
                self.assertEqual(client.return_value.complete.call_count, 1)
            self.assertFalse(runner.read(directory/'failed-request.json')['usage_verified'])
            self.assertFalse((directory/'reports.json').exists())


if __name__ == '__main__':
    unittest.main()
