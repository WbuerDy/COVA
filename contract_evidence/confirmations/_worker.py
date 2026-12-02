"""Native worker transport; adapters retain validation and patchable dependencies."""
from pathlib import Path

from contract_evidence.common.hashing import bytes_digest


def run_worker(request, base, *, python, worker, timeout, seal,
               subprocess_api, os_api, signal_api, json_api, hash_bytes=bytes_digest):
    # Keep the venv symlink: resolving it changes sys.prefix and loses Slither.
    try:
        process = subprocess_api.Popen([str(Path(python).absolute()), str(worker)], stdin=subprocess_api.PIPE,
            stdout=subprocess_api.PIPE, stderr=subprocess_api.PIPE, text=True, start_new_session=True)
    except OSError:
        return seal(dict(base, reason='worker_unavailable'))
    try:
        stdout, stderr = process.communicate(json_api.dumps(request), timeout=timeout)
    except subprocess_api.TimeoutExpired:
        os_api.killpg(process.pid, signal_api.SIGKILL)
        process.communicate()
        return seal(dict(base, status='timeout', reason='analysis_timeout'))
    try:
        result = json_api.loads(stdout) if process.returncode == 0 else dict(base, reason='worker_failure', diagnostic=stderr[-2000:])
    except (ValueError, TypeError):
        result = dict(base, reason='invalid_worker_output')
    result['worker_sha256'] = hash_bytes(worker.read_bytes())
    return seal(result)
