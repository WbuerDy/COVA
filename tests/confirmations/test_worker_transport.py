"""Native transport retains its error branches without requiring native backends."""
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from contract_evidence.common.schema import digest


def seal(value):
    result = dict(value)
    result['integrity_sha256'] = digest(result)
    return result


class WorkerTransportTests(unittest.TestCase):
    def helper(self):
        name = 'contract_evidence.confirmations._worker'
        self.assertIsNotNone(importlib.util.find_spec(name), 'shared worker transport is not implemented')
        return importlib.import_module(name).run_worker

    def run_case(self, *, stdout='{}', stderr='', returncode=0, unavailable=False, timeout=False):
        run_worker = self.helper()
        events = []
        request = {'source': 'λ', 'solc': '/compiler', 'max_steps': 3}
        base = {'schema': 'native-test', 'status': 'failed', 'calls': []}
        class Process:
            pid = 4242
            def communicate(self, *args, **kwargs):
                events.append(('communicate', args, kwargs))
                if timeout and len([e for e in events if e[0] == 'communicate']) == 1:
                    raise subprocess.TimeoutExpired('worker', 2)
                return stdout, stderr
        process = Process()
        process.returncode = returncode
        def popen(command, **kwargs):
            events.append(('launch', command, kwargs))
            if unavailable:
                raise OSError('not installed')
            return process
        process_api = SimpleNamespace(Popen=popen, PIPE=subprocess.PIPE, TimeoutExpired=subprocess.TimeoutExpired)
        os_api = SimpleNamespace(killpg=lambda pid, sig: events.append(('kill', pid, sig)))
        with tempfile.TemporaryDirectory() as directory:
            worker = Path(directory) / 'worker.py'
            worker.write_bytes(b'worker source\n')
            interpreter = Path(directory) / 'venv-python'
            interpreter.symlink_to('/usr/bin/python3')
            value = run_worker(request, base, python=interpreter, worker=worker, timeout=2, seal=seal,
                               subprocess_api=process_api, os_api=os_api, signal_api=signal, json_api=json)
            self.assertEqual(events[0], ('launch', [str(interpreter.absolute()), str(worker)], {
                'stdin': subprocess.PIPE, 'stdout': subprocess.PIPE, 'stderr': subprocess.PIPE,
                'text': True, 'start_new_session': True}))
        self.assertEqual(base, {'schema': 'native-test', 'status': 'failed', 'calls': []})
        if not unavailable:
            self.assertEqual(events[1], ('communicate', (json.dumps(request),), {'timeout': 2}))
        return value, events

    def test_success_hashes_worker_bytes_and_preserves_raw_json_fields(self):
        value, events = self.run_case(stdout='{"schema":"backend-result","status":"ok","extra":[1]}')
        self.assertEqual(value['schema'], 'backend-result')
        self.assertEqual(value['extra'], [1])
        self.assertEqual(value['worker_sha256'], hashlib.sha256(b'worker source\n').hexdigest())
        unsigned = dict(value)
        unsigned.pop('integrity_sha256')
        self.assertEqual(value['integrity_sha256'], digest(unsigned))
        self.assertEqual(len(events), 2)

    def test_unavailable_returns_sealed_base_without_worker_hash(self):
        value, events = self.run_case(unavailable=True)
        self.assertEqual(value['reason'], 'worker_unavailable')
        self.assertEqual(value['status'], 'failed')
        self.assertNotIn('worker_sha256', value)
        self.assertEqual(len(events), 1)

    def test_timeout_kills_group_then_drains_without_worker_hash(self):
        value, events = self.run_case(timeout=True)
        self.assertEqual(value['reason'], 'analysis_timeout')
        self.assertEqual(value['status'], 'timeout')
        self.assertNotIn('worker_sha256', value)
        self.assertEqual(events[2:], [('kill', 4242, signal.SIGKILL), ('communicate', (), {})])

    def test_failed_returncode_ignores_stdout_and_clips_stderr(self):
        value, _ = self.run_case(stdout='{}', stderr='ignored-prefix' + 'x' * 2000, returncode=1)
        self.assertEqual(value['reason'], 'worker_failure')
        self.assertEqual(value['diagnostic'], 'x' * 2000)
        self.assertIn('worker_sha256', value)

    def test_invalid_json_is_a_failed_artifact_but_json_nonobjects_still_raise(self):
        value, _ = self.run_case(stdout='not json')
        self.assertEqual(value['reason'], 'invalid_worker_output')
        self.assertIn('worker_sha256', value)
        for stdout in ('[]', 'null', '4', '"text"'):
            with self.subTest(stdout=stdout), self.assertRaises(TypeError):
                self.run_case(stdout=stdout)

    def test_each_adapter_retains_validation_request_shape_and_patch_targets(self):
        self.helper()
        adapters = [
            ('static_confirmation', 'Invalid native analysis input or budget', 'slither', 'calls'),
            ('arithmetic_confirmation', 'Invalid arithmetic analysis input or budget', 'slither_z3', 'findings'),
            ('reentry_confirmation', 'Invalid reentry analysis input or budget', 'slither_z3', 'calls')]
        for name, message, backend, collection in adapters:
            mod = importlib.import_module('contract_evidence.confirmations.' + name)
            with self.subTest(adapter=name):
                with self.assertRaisesRegex(ValueError, '^' + message + '$'):
                    mod.analyze_source('source', python='python', solc='solc', max_steps=True)
                with patch.object(mod.subprocess, 'Popen', side_effect=OSError('missing')):
                    result = mod.analyze_source('λ', python='venv-python', solc='solc')
                self.assertEqual(result['backend'], backend)
                self.assertEqual(result[collection], [])
                self.assertEqual(result['reason'], 'worker_unavailable')
                self.assertEqual(result['source_sha256'], hashlib.sha256('λ'.encode()).hexdigest())
                requests = []
                class Process:
                    pid = 8
                    returncode = 0
                    def communicate(self, data, timeout):
                        requests.append(json.loads(data))
                        return '{}', ''
                with patch.object(mod.subprocess, 'Popen', return_value=Process()):
                    mod.analyze_source('source', python='venv-python', solc='solc', max_steps=7)
                expected = {'source': 'source', 'solc': str(Path('solc').resolve()), 'max_steps': 7}
                if name != 'static_confirmation':
                    expected['solver_timeout_ms'] = 100
                self.assertEqual(requests, [expected])
