import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.runtime.test_workflow import sample, TestTokenizer, Responses


class JointCLITests(unittest.TestCase):
    def test_source_first_cli_preserves_source_projection_and_flag(self):
        from contract_evidence.__main__ import main
        from tests.source.test_full_source_review import SourceResponses
        with tempfile.TemporaryDirectory() as root:
            source, output = Path(root)/'record.json', Path(root)/'run'
            record = sample(); record['evidence'][0]['category'] = 'SWC-104'
            source.write_text(json.dumps(record))
            args = ['analyze', '--records', str(source), '--output', str(output),
                    '--tokenizer', 'fake', '--model', 'test', '--api-base', 'http://unused',
                    '--total-budget', '100000', '--context-window', '30000', '--source-first']
            with patch('contract_evidence.runtime.joint_cli.LocalTokenizer', return_value=TestTokenizer()), \
                    patch('contract_evidence.runtime.workflow._request', SourceResponses()), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
            manifest = json.loads((output/'manifest.json').read_text())
            row = json.loads((output/'000000.json').read_text())
            self.assertTrue(manifest['source_first'])
            self.assertEqual(row['prediction']['evidence'], ['S1'])
            self.assertEqual(row['model_source_view']['source_files'][0]['source'], record['source'])

    def test_native_routing_options_reach_ledger_and_manifest(self):
        from contract_evidence.__main__ import main
        with tempfile.TemporaryDirectory() as root:
            source, output = Path(root)/'record.json', Path(root)/'run'
            source.write_text(json.dumps(sample()))
            args = ['analyze', '--records', str(source), '--output', str(output),
                    '--tokenizer', 'fake', '--model', 'test', '--api-base', 'http://extended/v1',
                    '--native-api-base', 'http://native/v1', '--native-context-window', '30000',
                    '--total-budget', '100000', '--context-window', '98304']
            with patch('contract_evidence.runtime.joint_cli.LocalTokenizer', return_value=TestTokenizer()), \
                    patch('contract_evidence.runtime.workflow._request', Responses()), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
            manifest = json.loads((output/'manifest.json').read_text())
            row = json.loads((output/'000000.json').read_text())
            self.assertEqual(manifest['protocol_version'], 6)
            self.assertEqual(manifest['native_api_base'], 'http://native/v1')
            self.assertEqual(manifest['native_context_window'], 30000)
            self.assertEqual(row['ledger'][0]['api_base'], 'http://native/v1')

    def test_inspect_writes_candidate_evidence_without_model(self):
        from contract_evidence.__main__ import main
        with tempfile.TemporaryDirectory() as root:
            source, output = Path(root)/'record.json', Path(root)/'inspection.json'
            source.write_text(json.dumps(sample()))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['inspect', '--records', str(source), '--output', str(output)]), 0)
            value = json.loads(output.read_text())[0]
            self.assertEqual(len(value['candidates']), 1)
            self.assertIn('bindings', value['shared_context'])

    def test_analyze_persists_ledger_and_refuses_existing_output(self):
        from contract_evidence.__main__ import main
        with tempfile.TemporaryDirectory() as root:
            source, output = Path(root)/'record.json', Path(root)/'run'
            source.write_text(json.dumps(sample()))
            args = ['analyze', '--records', str(source), '--output', str(output),
                    '--tokenizer', 'fake', '--model', 'test', '--api-base', 'http://unused',
                    '--total-budget', '100000', '--context-window', '30000']
            with patch('contract_evidence.runtime.joint_cli.LocalTokenizer', return_value=TestTokenizer()), \
                    patch('contract_evidence.runtime.workflow._request', Responses()), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
                with self.assertRaises(SystemExit):
                    main(args)
            value = json.loads((output/'000000.json').read_text())
            self.assertEqual(value['status'], 'ok')
            self.assertEqual(len(value['ledger']), 2)

    def test_evaluation_accepts_no_target_and_counts_incomplete(self):
        from contract_evidence.evaluations.evaluation import evaluate
        from contract_evidence.runtime.workflow import JOINT_LABELS
        records = [dict(id='a', truth='no_target'), dict(id='b', truth='SWC-107')]
        result = evaluate(records, [dict(id='a', status='ok', prediction=dict(label='no_target')),
                                   dict(id='b', status='incomplete', prediction=None)], JOINT_LABELS)
        self.assertEqual(result['accuracy'], 0.5)
        self.assertEqual(result['failures'], 1)
        self.assertIn('no_target', result['per_class'])

    def test_full_source_flag_routes_empty_alerts_into_real_requests(self):
        from contract_evidence.__main__ import main
        from tests.source.test_full_source_review import SourceResponses, LABELS
        with tempfile.TemporaryDirectory() as root:
            source, output, labels = Path(root)/'record.json', Path(root)/'run', Path(root)/'labels.json'
            record = sample()
            record['evidence'] = []
            record['tool_runs'][0].update(scope=None, supports=None)
            source.write_text(json.dumps(record))
            labels.write_text(json.dumps(LABELS))
            args = ['analyze', '--records', str(source), '--output', str(output), '--labels', str(labels),
                    '--tokenizer', 'fake', '--model', 'test', '--api-base', 'http://unused',
                    '--total-budget', '200000', '--context-window', '100000', '--full-source-fallback']
            with patch('contract_evidence.runtime.joint_cli.LocalTokenizer', return_value=TestTokenizer()), \
                    patch('contract_evidence.runtime.workflow._request', SourceResponses()), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
            value = json.loads((output/'000000.json').read_text())
            self.assertEqual(value['status'], 'ok')
            self.assertEqual(value['calls'], 2)
            manifest = json.loads((output/'manifest.json').read_text())
            self.assertTrue(manifest['full_source_fallback'])
            self.assertEqual(manifest['protocol_version'], 5)


if __name__ == '__main__':
    unittest.main()
