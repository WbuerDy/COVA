"""Track and stop owned process lifetimes, including workers that rename themselves."""
import json
import os
from pathlib import Path
import signal
import time
import urllib.request


def identity(pid):
    path = Path('/proc') / str(pid)
    if pid <= 1 or path.stat().st_uid != os.getuid():
        raise RuntimeError('Refusing foreign or invalid process: ' + str(pid))
    fields = (path / 'stat').read_text().rsplit(')', 1)[1].split()
    if fields[0] == 'Z':
        raise ProcessLookupError(pid)
    return dict(pid=pid, start_ticks=fields[19], pgid=os.getpgid(pid),
                cmdline=(path / 'cmdline').read_bytes().decode().rstrip('\0').split('\0'))


def same_lifetime(current, expected):
    # identity() checks UID on every read. Titles and process groups may change
    # within one owned lifetime; PID plus kernel start ticks cannot be reused.
    return (current is not None and current['pid'] == expected['pid']
            and current['start_ticks'] == expected['start_ticks'])


def same_process(expected):
    try:
        return same_lifetime(identity(expected['pid']), expected)
    except (OSError, RuntimeError):
        return False


def adopt(config, register=None):
    current = identity(config['pid'])
    argv = config['argv']
    if (current['pgid'] != config['pid'] or current['cmdline'][-len(argv):] != argv
            or config.get('start_ticks', current['start_ticks']) != current['start_ticks']):
        raise RuntimeError('Service identity differs from recorded launch')
    if register is not None:
        register(current)
    with urllib.request.urlopen(config['base'] + '/health', timeout=5) as response:
        if response.status != 200:
            raise RuntimeError('Model service is unhealthy')
    with urllib.request.urlopen(config['base'] + '/v1/models', timeout=5) as response:
        models = json.load(response)
    if not any(m.get('id') == config.get('model', 'Qwen2.5-7B-Instruct') and m.get('max_model_len') == config['context_window']
               for m in models['data']):
        raise RuntimeError('Service model/context differs from frozen configuration')
    return current


def process_snapshot():
    result = {}
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            value = identity(int(path.name))
            fields = (path / 'stat').read_text().rsplit(')', 1)[1].split()
            result[value['pid']] = dict(identity=value, ppid=int(fields[1]))
        except (OSError, RuntimeError, ValueError):
            continue
    return result


def capture_owned(expected, known=()):
    """Retain verified identities across leader exit; never adopt reused PIDs."""
    snapshot = process_snapshot()
    recorded = {item['pid']: item for item in [expected, *known]}
    live = {pid for pid, item in recorded.items()
            if same_lifetime(snapshot.get(pid, {}).get('identity'), item)}
    # A still-verified member anchors ownership of the original process group.
    group_owned = any(snapshot[pid]['identity']['pgid'] == expected['pgid'] for pid in live)
    while True:
        added = {pid for pid, item in snapshot.items() if pid not in recorded and
                 (item['ppid'] in live or
                  (group_owned and item['identity']['pgid'] == expected['pgid']))}
        if not added:
            break
        for pid in added:
            recorded[pid] = snapshot[pid]['identity']
        live.update(added)
    return list(recorded.values())


def stop_owned(expected, known=()):
    members = capture_owned(expected, known)
    signals, errors = [], []
    for sig, seconds in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
        members = capture_owned(expected, members)
        for member in members:
            if not same_process(member):
                continue
            try:
                os.kill(member['pid'], sig)
                signals.append(dict(pid=member['pid'], signal=sig.name))
            except ProcessLookupError:
                pass
            except OSError as exception:
                errors.append(dict(pid=member['pid'], error=str(exception)))
        deadline = time.monotonic() + seconds
        while any(same_process(member) for member in members) and time.monotonic() < deadline:
            time.sleep(.2)
        if not any(same_process(member) for member in members):
            break
    remaining = [member['pid'] for member in members if same_process(member)]
    return dict(result='terminated' if not remaining else 'cleanup_incomplete',
                tracked_pids=[member['pid'] for member in members], remaining_pids=remaining,
                signals=signals, errors=errors)


def cleanup_resources(resources, owned):
    results = []
    for resource in resources:
        try:
            result = stop_owned(resource, owned.get(resource['pid'], []))
            results.append(dict(pid=resource['pid'], result=result))
        except Exception as exception:
            results.append(dict(pid=resource['pid'], error=str(exception)))
    return results
