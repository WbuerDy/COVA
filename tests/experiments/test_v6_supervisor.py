import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


TEST_PATH = Path(__file__).resolve()
CANDIDATES = [TEST_PATH.parents[2] / 'experiment_results/joint-7b-143-v6-20261030-084806/supervise.py',
              TEST_PATH.parents[3] / 'supervise.py', TEST_PATH.parents[3] / 'process_helpers.py']
PATH = next(path for path in CANDIDATES if path.is_file())
SPEC = importlib.util.spec_from_file_location('v6_supervisor', PATH)
SUPERVISOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUPERVISOR)


def process(pid, pgid=100):
    return dict(pid=pid, start_ticks=str(pid * 10), pgid=pgid, cmdline=['owned-service'])


class SupervisorSafetyTests(unittest.TestCase):
    def test_verified_ownership_is_registered_before_health_failure(self):
        expected = process(100)
        registered = []
        with patch.object(SUPERVISOR, 'identity', return_value=expected), patch.object(
                SUPERVISOR.urllib.request, 'urlopen', side_effect=OSError('health unavailable')):
            with self.assertRaises(OSError):
                SUPERVISOR.adopt(dict(pid=100, argv=['owned-service'], base='http://unused',
                                      context_window=32768), register=registered.append)
        self.assertEqual(registered, [expected])

    def test_surviving_child_is_stopped_after_its_leader_exits(self):
        leader, child = process(100), process(101)
        alive = {101: child}
        signaled = []

        def snapshot():
            return {pid: dict(identity=value, ppid=1) for pid, value in alive.items()}

        def stop(pid, sig):
            signaled.append(pid)
            alive.pop(pid, None)

        with patch.object(SUPERVISOR, 'process_snapshot', side_effect=snapshot), patch.object(
                SUPERVISOR, 'same_process', side_effect=lambda value: alive.get(value['pid']) == value), patch.object(
                SUPERVISOR.os, 'kill', side_effect=stop):
            result = SUPERVISOR.stop_owned(leader, [leader, child])
        self.assertEqual(signaled, [101])
        self.assertEqual(result['remaining_pids'], [])

    def test_reused_child_pid_is_never_signaled(self):
        leader, child = process(100), process(101)
        replacement = dict(child, start_ticks='different', pgid=101)
        with patch.object(SUPERVISOR, 'process_snapshot', return_value={
                101: dict(identity=replacement, ppid=1)}), patch.object(
                SUPERVISOR, 'same_process', return_value=False), patch.object(SUPERVISOR.os, 'kill') as kill:
            result = SUPERVISOR.stop_owned(leader, [leader, child])
        kill.assert_not_called()
        self.assertEqual(result['remaining_pids'], [])

    def test_cleanup_error_does_not_skip_other_resources(self):
        first, second = process(100), process(200, 200)
        attempted = []

        def stop(expected, known):
            attempted.append(expected['pid'])
            if expected['pid'] == 100:
                raise OSError('inert cleanup failure')
            return {'remaining_pids': []}

        with patch.object(SUPERVISOR, 'stop_owned', side_effect=stop):
            report = SUPERVISOR.cleanup_resources([first, second], {})
        self.assertEqual(attempted, [100, 200])
        self.assertIn('error', report[0])
        self.assertEqual(report[1]['result']['remaining_pids'], [])

    def test_adoption_failure_still_attempts_every_owner_and_writes_lifecycle(self):
        first, second = process(100), process(200, 200)

        def adopt(config, register):
            register(config)
            if config['pid'] == 200:
                raise RuntimeError('inert readiness failure')

        def stop(expected, known):
            if expected['pid'] == 100:
                raise OSError('inert cleanup failure')
            return dict(remaining_pids=[])

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            (output / 'protocol.json').write_text(json.dumps(dict(
                artifact_sha256={}, adopted_services=[first, second])))
            with patch.object(SUPERVISOR, 'OUT', output), patch.object(
                    SUPERVISOR, 'capture_owned', return_value=[]), patch.object(
                    SUPERVISOR, 'adopt', side_effect=adopt), patch.object(
                    SUPERVISOR, 'stop_owned', side_effect=stop), patch.object(
                    SUPERVISOR, 'progress'), patch.object(SUPERVISOR.signal, 'signal'), patch.object(
                    SUPERVISOR.traceback, 'print_exc'):
                self.assertEqual(SUPERVISOR.main(), 1)
            lifecycle = json.loads((output / 'lifecycle.json').read_text())
        self.assertEqual([row['pid'] for row in lifecycle['cleanup']], [100, 200])
        self.assertEqual(lifecycle['state'], 'cleanup_failed')
        self.assertEqual(lifecycle['cleanup'][1]['result']['remaining_pids'], [])


if __name__ == '__main__':
    unittest.main()
