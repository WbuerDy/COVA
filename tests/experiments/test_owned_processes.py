import unittest
from unittest.mock import patch
from scripts.runtime import owned_processes as owners


def process(pid, title='python', start='1000'):
    return dict(pid=pid,start_ticks=start,pgid=100,cmdline=[title])


class OwnedProcessTests(unittest.TestCase):
    def test_same_lifetime_renamed_worker_is_still_owned_after_leader_exit(self):
        leader, before = process(100), process(101)
        after = process(101,'VLLM::EngineCore')
        alive = {101:after}
        signaled = []
        def identity(pid):
            if pid not in alive:
                raise ProcessLookupError(pid)
            return alive[pid]
        def snapshot():
            return {pid:dict(identity=value,ppid=1) for pid,value in alive.items()}
        def kill(pid,sig):
            signaled.append(pid)
            alive.pop(pid)
        with patch.object(owners,'identity',side_effect=identity), patch.object(
                owners,'process_snapshot',side_effect=snapshot), patch.object(owners.os,'kill',side_effect=kill):
            report = owners.stop_owned(leader,[leader,before])
        self.assertEqual(signaled,[101])
        self.assertEqual(report['remaining_pids'],[])

    def test_reused_pid_with_matching_title_is_not_owned(self):
        original, replacement = process(101), process(101,start='2000')
        with patch.object(owners,'identity',return_value=replacement):
            self.assertFalse(owners.same_process(original))


if __name__ == '__main__':
    unittest.main()
