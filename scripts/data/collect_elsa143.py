#!/usr/bin/env python3
"""Rerun ELSA's Mythril, Slither and SmartCheck on embedded source snapshots.

No compiler installation or global solc-select mutation is performed. Every
subprocess has a bounded runtime and immutable raw output artifacts. Historical
reports are archived separately and never passed off as newly collected output.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contract_evidence.common.hashing import bytes_digest as _hash
from contract_evidence.collection.analyzers import _parse_output, collect
from contract_evidence.common.schema import source_digest, strict_json
from contract_evidence.common.taxonomy import SMARTBUGS_LABELS, TOOL_CATEGORY_MAPS


TOOLS = ('slither', 'mythril', 'smartcheck')
HISTORICAL_FIELDS = ('evidence', 'tool_runs', 'source_status', 'upstream_cost',
                     'calls', 'usage', 'model_cost', 'token_usage', 'upstream_calls')
TARGETS = set(SMARTBUGS_LABELS) | {'benchmark_other'}
# These are explicit detector mappings, not declarations of tool capability.
# Other native detectors remain unknown; Mythril's own SWC IDs remain native.
CATEGORY_MAPS = TOOL_CATEGORY_MAPS


def _utc():
    return datetime.now(timezone.utc).isoformat()


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp-' + str(os.getpid()))
    with temporary.open('x', encoding='utf-8') as target:
        json.dump(value, target, ensure_ascii=False, indent=2, allow_nan=False)
        target.write('\n')
        target.flush()
        os.fsync(target.fileno())
    os.replace(temporary, path)


def _constraint_matches(version, expression):
    """Conservatively parse numeric Solidity pragma conjunctions/disjunctions."""
    for alternative in expression.split('||'):
        clauses = re.findall(r'(\^|~|>=|<=|>|<|=)?\s*(\d+\.\d+\.\d+)', alternative)
        remainder = re.sub(r'(\^|~|>=|<=|>|<|=)?\s*\d+\.\d+\.\d+', '', alternative)
        if not clauses or remainder.strip():
            raise ValueError('Unsupported Solidity version constraint: ' + expression)
        matches = True
        for operator, text in clauses:
            required = tuple(map(int, text.split('.')))
            if operator == '^':
                upper = ((required[0] + 1, 0, 0) if required[0] else
                         (0, required[1] + 1, 0) if required[1] else
                         (0, 0, required[2] + 1))
                matches &= required <= version < upper
            elif operator == '~':
                matches &= required <= version < (required[0], required[1] + 1, 0)
            else:
                matches &= {'': version == required, '=': version == required,
                            '>': version > required, '<': version < required,
                            '>=': version >= required, '<=': version <= required}[operator]
        if matches:
            return True
    return False


def select_compiler(source, directory):
    source = re.sub(r'/\*.*?\*/|//[^\n]*', '', source, flags=re.S)
    pragmas = re.findall(r'\bpragma\s+solidity\s+([^;]+);', source)
    if not pragmas:
        return None
    compatible = []
    for path in Path(directory).glob('solc-v*'):
        match = re.fullmatch(r'solc-v(\d+)\.(\d+)\.(\d+)', path.name)
        if match:
            version = tuple(map(int, match.groups()))
            if all(_constraint_matches(version, pragma) for pragma in pragmas):
                # solcx requires the install-name symlink, not its artifact basename.
                compatible.append((version, path.absolute()))
    return max(compatible)[1] if compatible else None


def execute_archived(argv, archive, timeout, environment=None, success_exit_codes=(0,)):
    """Execute literal argv, kill its process group at timeout, archive bytes."""
    archive = Path(archive).resolve()
    archive.mkdir(parents=True, exist_ok=False)
    started, clock = _utc(), time.monotonic()
    outcome = dict(argv=list(argv), cwd=str(Path.cwd()), started_at=started,
                   timeout_seconds=timeout, environment_overrides=environment or {},
                   success_exit_codes=list(success_exit_codes),
                   status='failed', returncode=None, diagnostics=[], executed=False)
    child_env = os.environ.copy()
    child_env.update(environment or {})
    with (archive / 'stdout.txt').open('xb') as stdout, (archive / 'stderr.txt').open('xb') as stderr:
        try:
            process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, env=child_env,
                                       start_new_session=(os.name == 'posix'))
            outcome['executed'] = True
            try:
                process.wait(timeout=timeout)
                outcome['status'] = 'ok' if process.returncode in success_exit_codes else 'failed'
            except subprocess.TimeoutExpired:
                outcome['status'] = 'timeout'
                try:
                    if os.name == 'posix':
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                except ProcessLookupError:
                    pass
                process.wait()
            outcome['returncode'] = process.returncode
        except OSError as error:
            outcome['diagnostics'].append(str(error))
            stderr.write(str(error).encode('utf-8'))
    outcome.update(finished_at=_utc(), elapsed_seconds=time.monotonic() - clock)
    for name in ('stdout', 'stderr'):
        path = archive / (name + '.txt')
        data = path.read_bytes()
        outcome[name] = dict(path=str(path), sha256=_hash(data), bytes=len(data))
    atomic_json(archive / 'execution.json', outcome)
    return outcome


def _unavailable_run(record, spec, archive, reason):
    archive.mkdir(parents=True, exist_ok=False)
    (archive / 'stdout.txt').write_bytes(b'')
    (archive / 'stderr.txt').write_text(reason + '\n')
    outcome = dict(argv=spec['argv'], started_at=None, finished_at=_utc(),
                   elapsed_seconds=0, status='failed', returncode=None,
                   diagnostics=[reason], executed=False)
    atomic_json(archive / 'execution.json', outcome)
    run = dict(id=record['id'] + ':rerun:' + spec['tool'], tool=spec['tool'],
                format=spec['format'], supports=None, scope=None,
                version=spec.get('version'), archive=str(archive), **outcome)
    if 'capability_profile' in spec:
        run['capability_profile'] = copy.deepcopy(spec['capability_profile'])
    return run


def collect_sample(original, directory, tool_specs, timeout, compiler=None, target_categories=None):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    historical = {key: copy.deepcopy(original[key]) for key in HISTORICAL_FIELDS if key in original}
    historical['provenance'] = 'Original imported reports; not used as newly collected evidence'
    atomic_json(directory / 'historical.json', historical)
    result = {key: copy.deepcopy(value) for key, value in original.items() if key not in HISTORICAL_FIELDS}
    result['upstream_cost'] = dict(calls=0, usage=dict(input_tokens=0, output_tokens=0))
    result['evidence'], result['tool_runs'] = [], []
    filename = result.setdefault('filename', 'contract.sol')
    result['snapshot_id'] = source_digest(result['source'])
    (directory / 'source.sol').write_text(result['source'], encoding='utf-8')
    result['static_collection'] = dict(schema='elsa-three-analyzer-rerun-v1',
        historical_reports=str(directory / 'historical.json'),
        compiler=str(compiler) if compiler else None, source_sha256=result['snapshot_id'])
    for spec in tool_specs:
        archive = directory / spec['tool']
        if spec.get('requires_compiler') and compiler is None:
            result['tool_runs'].append(_unavailable_run(result, spec, archive,
                'No compatible local Solidity compiler; analyzer not executed'))
            continue
        environment = copy.deepcopy(spec.get('environment', {}))
        if spec['tool'] == 'mythril':
            # Mythril writes config/lock/signature caches even with no on-chain
            # data. Per-sample directories avoid read-only home and worker races.
            for variable, name in (('MYTHRIL_DIR', 'mythril-cache'),
                                   ('MPLCONFIGDIR', 'matplotlib-cache')):
                cache = directory / name
                cache.mkdir()
                environment[variable] = str(cache)
        argv = [part.replace('{compiler}', str(compiler)).replace(
            '{compiler_version}', compiler.name.removeprefix('solc-v') if compiler else '')
                for part in spec['argv']]
        if compiler:
            environment.update(SOLC=str(compiler), SOLCX_BINARY_PATH=str(compiler.parent))
        wrapper = [sys.executable, str(Path(__file__).resolve()), '--execute-tool',
                   '--archive', str(archive), '--timeout', str(timeout),
                   '--environment-json', json.dumps(environment), '--success-exit-codes',
                   json.dumps(spec.get('success_exit_codes', [0])), '--'] + argv
        config = dict(id=result['id'] + ':rerun:' + spec['tool'], tool=spec['tool'],
                      argv=wrapper, supports=[], timeout=timeout + 15, format=spec['format'],
                      category_map=spec.get('category_map', {}))
        result = collect(result, [config])
        run = result['tool_runs'][-1]
        if (archive / 'execution.json').exists():
            executed = strict_json((archive / 'execution.json').read_text())
            if executed['status'] != 'ok':
                run['status'] = executed['status']
            run.update(argv=executed['argv'], returncode=executed['returncode'],
                       executed=executed['executed'],
                       elapsed_seconds=executed['elapsed_seconds'],
                       started_at=executed['started_at'], finished_at=executed['finished_at'])
            run['diagnostics'].extend(executed['diagnostics'])
        else:
            run['status'] = 'failed'
            run['executed'] = False
            run['diagnostics'].append('Analyzer wrapper produced no execution archive')
        if spec['tool'] == 'smartcheck' and (archive / 'stderr.txt').exists():
            stderr = (archive / 'stderr.txt').read_text(encoding='utf-8', errors='replace')
            if re.search(r'^line \d+:\d+ ', stderr, flags=re.M):
                if run['status'] == 'ok':
                    run['status'] = 'failed'
                run['diagnostics'].append('SmartCheck reported parsing errors; findings may be partial')
        run.update(supports=None, scope={'files': [filename]} if run['status'] == 'ok' else None,
                   version=copy.deepcopy(spec.get('version')), archive=str(archive),
                   timeout_seconds=timeout, compiler=str(compiler) if compiler else None)
        if 'capability_profile' in spec:
            run['capability_profile'] = copy.deepcopy(spec['capability_profile'])
        for warning in result['evidence']:
            if warning['tool_run_id'] == run['id']:
                warning['status'] = run['status']
                normalization = warning.get('normalization', {})
                normalization['target_disposition'] = ('unmapped' if warning['category'] == 'unknown'
                    else 'retained_target' if warning['category'] in (TARGETS if target_categories is None else set(target_categories))
                    else 'outside_target')
                if warning['category'] not in (TARGETS if target_categories is None else set(target_categories)) | {'unknown'}:
                    warning['native_category'] = warning['category']
                    warning['category'] = 'unknown'
        atomic_json(archive / 'parsed_run.json', run)
    atomic_json(directory / 'record.json', result)
    return result


def audit_native_records(records):
    """Return (copied records, deterministic audit) using existing raw archives.

    No analyzer is executed and no file is written. Only run status, completed
    scope, diagnostics, and the statuses of its existing evidence may change.
    Sources, truths, IDs, costs, executed flags, and the original artifacts are
    preserved. This also repairs SmartCheck's valid zero-finding preamble that
    older collection code classified as unparseable.
    """
    audited = copy.deepcopy(records)
    checks, changes, statuses = [], [], Counter()
    obsolete_parse_diagnostics = {'Unparseable output excluded; complete JSON lines retained'}
    for record in audited:
        for run in record.get('tool_runs', []):
            before = copy.deepcopy(run)
            diagnostics, execution, hashes = [], {}, {}
            invalid = False
            try:
                archive = Path(run['archive'])
                execution = strict_json((archive / 'execution.json').read_text(encoding='utf-8'))
                outputs = {}
                for stream in ('stdout', 'stderr'):
                    raw = (archive / (stream + '.txt')).read_bytes()
                    hashes[stream] = _hash(raw)
                    declared = execution.get(stream)
                    expected = declared.get('sha256') if isinstance(declared, dict) else None
                    if execution.get('executed') and expected != hashes[stream]:
                        diagnostics.append('Archived ' + stream + ' hash differs from execution metadata')
                        invalid = True
                    outputs[stream] = raw.decode('utf-8', errors='replace')
                if run.get('format') not in TOOLS:
                    diagnostics.append('No supported native export format declared')
                    invalid = True
                else:
                    _, parse_diagnostics, parse_invalid = _parse_output(outputs['stdout'], run['format'])
                    diagnostics.extend(parse_diagnostics)
                    invalid |= parse_invalid
                if run.get('tool') == 'smartcheck' and re.search(
                        r'^line \d+:\d+ ', outputs['stderr'], flags=re.M):
                    diagnostics.append('SmartCheck reported parsing errors; findings may be partial')
                    invalid = True
            except (OSError, ValueError, TypeError, KeyError) as error:
                diagnostics.append('Native output archive audit failed: ' + str(error))
                invalid = True
            # A completed export never upgrades an actual timeout/failed process.
            # Preserve adapter-level failures even when the raw envelope is valid.
            if run.get('status') == 'timeout' or execution.get('status') == 'timeout':
                status = 'timeout'
            elif execution.get('status') != 'ok' or invalid or any(
                    str(item).startswith('Invalid finding excluded:') for item in run.get('diagnostics', [])):
                status = 'failed'
            else:
                status = 'ok'
            retained = list(run.get('diagnostics', []))
            if status == 'ok':
                retained = [item for item in retained if item not in obsolete_parse_diagnostics]
            run['diagnostics'] = retained + [item for item in diagnostics if item not in retained]
            run['status'] = status
            run['scope'] = {'files': [record.get('filename', 'contract.sol')]} if status == 'ok' else None
            evidence_changed = False
            for warning in record.get('evidence', []):
                if warning.get('tool_run_id') == run['id']:
                    evidence_changed |= warning.get('status') != status
                    warning['status'] = status
            changed = before != run or evidence_changed
            row = dict(record_id=record['id'], tool_run_id=run['id'], tool=run['tool'],
                       native_export_valid=not invalid, status_before=before['status'],
                       status_after=status, changed=changed, archived_output_sha256=hashes,
                       validation_diagnostics=diagnostics)
            checks.append(row)
            if changed:
                changes.append(dict(row, scope_before=before.get('scope'), scope_after=run['scope'],
                                    evidence_status_changed=evidence_changed))
            statuses.update([run['tool'] + ':' + status])
    report = dict(schema='elsa-native-output-audit-v1', record_count=len(audited),
                  terminal_tool_runs=sum(len(record.get('tool_runs', [])) for record in audited),
                  executed_tool_runs=sum(bool(run.get('executed')) for record in audited
                                         for run in record.get('tool_runs', [])),
                  changed_tool_runs=len(changes), native_export_valid_tool_runs=sum(
                      check['native_export_valid'] for check in checks),
                  tool_status_counts=dict(sorted(statuses.items())), corrections=changes, checks=checks,
                  model_calls=0, analyzer_calls=0, raw_artifacts_modified=False,
                  input_records_sha256=_hash(json.dumps(records, sort_keys=True, ensure_ascii=False,
                                                        allow_nan=False).encode('utf-8')),
                  audited_records_sha256=_hash(json.dumps(audited, sort_keys=True, ensure_ascii=False,
                                                          allow_nan=False).encode('utf-8')))
    return audited, report


def local_tool_specs(root, version_directory):
    root = Path(root).resolve()
    solc_directory = root / '.local-runtime/solcx'
    java = root / '.local-runtime/java8/bin/java'
    package = root / '.local-runtime/npm/lib/node_modules/@smartdec/smartcheck'
    jar = package / 'jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'
    version_directory.mkdir(parents=True, exist_ok=False)
    versions = {}
    for tool, command in (
            ('slither', [str(root / '.venv-elsa/bin/slither'), '--version']),
            ('mythril', [str(root / '.venv-mythril/bin/myth'), 'version']),
            ('java', [str(java), '-version'])):
        status = execute_archived(command, version_directory / tool, 20)
        if status['status'] != 'ok':
            raise RuntimeError(tool + ' version probe failed; inspect ' + str(version_directory / tool))
        versions[tool] = dict(stdout=(version_directory / tool / 'stdout.txt').read_text(),
                              stderr=(version_directory / tool / 'stderr.txt').read_text())
    versions['smartcheck'] = dict(npm_version=strict_json((package / 'package.json').read_text())['version'],
                                  jar=str(jar), jar_sha256=_hash(jar.read_bytes()), java=versions['java'])
    specs = [
        dict(tool='slither', format='slither', version=versions['slither'], requires_compiler=True,
             argv=[str(root / '.venv-elsa/bin/slither'), '{source}', '--solc', '{compiler}',
                   '--json', '-', '--disable-color', '--fail-none'], category_map=CATEGORY_MAPS['slither']),
        dict(tool='mythril', format='mythril', version=versions['mythril'], requires_compiler=True,
             success_exit_codes=[0, 1],
             argv=[str(root / '.venv-mythril/bin/myth'), 'analyze', '{source}', '--solv',
                   '{compiler_version}', '-o', 'json', '--no-onchain-data',
                   '--execution-timeout', '60', '--create-timeout', '10'], category_map={}),
        dict(tool='smartcheck', format='smartcheck', version=versions['smartcheck'], requires_compiler=False,
             argv=[str(java), '-jar', str(jar), '-p', '{source}'],
             category_map=CATEGORY_MAPS['smartcheck']),
    ]
    from scripts.analysis.tool_capabilities import local_profile
    for spec in specs:
        spec['capability_profile'] = local_profile(root, spec)
    return specs, solc_directory


def run_collection(input_path, output, labels_path, tool_specs, compiler_directory,
                   timeout=120, workers=4, expected_count=143, ids=None, allow_unlabeled=False):
    input_path, output, labels_path = map(lambda p: Path(p).resolve(), (input_path, output, labels_path))
    if output.exists():
        raise FileExistsError('Refusing to overwrite existing collection: ' + str(output))
    raw_input, raw_labels = input_path.read_bytes(), labels_path.read_bytes()
    records, labels = strict_json(raw_input.decode()), strict_json(raw_labels.decode())
    if len(records) != expected_count:
        raise ValueError('Unexpected input record count')
    if {spec['tool'] for spec in tool_specs} != set(TOOLS) or len(tool_specs) != 3:
        raise ValueError('Exactly Slither, Mythril, and SmartCheck are required')
    if ids:
        selected = set(ids)
        records = [record for record in records if record['id'] in selected]
        if {record['id'] for record in records} != selected:
            raise ValueError('Requested sample IDs were not all found')
    seen = set()
    compilers = []
    for record in records:
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', record['id']) or record['id'] in seen:
            raise ValueError('Record IDs must be unique safe path components')
        truth, truth_labels = record.get('truth'), record.get('truth_labels')
        if not record['source'].strip():
            raise ValueError('Every record requires source and an explicitly defined truth')
        if truth is None:
            if not allow_unlabeled or not isinstance(truth_labels, list):
                raise ValueError('Missing scalar truth requires explicit --allow-unlabeled and truth_labels')
        elif not isinstance(truth, str) or truth not in labels:
            raise ValueError('Every scalar truth must be an explicitly defined label')
        if truth_labels is not None:
            if (not isinstance(truth_labels, list) or any(not isinstance(x, str) or x not in labels
                    for x in truth_labels) or len(set(truth_labels)) != len(truth_labels)
                    or (truth is not None and truth_labels != [truth])
                    or (truth is None and len(truth_labels) == 1)):
                raise ValueError('truth_labels must preserve all unique defined categories without arbitrary scalar truth')
        if record.get('snapshot_id', source_digest(record['source'])) != source_digest(record['source']):
            raise ValueError('Source snapshot mismatch')
        seen.add(record['id'])
        compilers.append(select_compiler(record['source'], compiler_directory))
    output.mkdir(parents=True, exist_ok=False)
    (output / 'samples').mkdir()
    (output / 'labels.json').write_bytes(raw_labels)
    started = _utc()
    run = dict(schema='elsa-static143-run-v1', started_at=started, record_count=len(records),
               input_records=str(input_path), input_sha256=_hash(raw_input), labels_sha256=_hash(raw_labels),
               workers=workers, timeout_seconds=timeout, tools=tool_specs,
               allow_unlabeled=allow_unlabeled,
               compiler_directory=str(Path(compiler_directory).resolve()),
               collector_sha256=_hash(Path(__file__).read_bytes()), model_calls=0,
               scope_policy='Only successfully parsed, exit-zero runs declare completed primary-file scope',
               capability_policy='Version/invocation-matched partial profiles; absent categories remain unknown; findings never imply full capability')
    atomic_json(output / 'run.json', run)
    exported, statuses, completed = [None] * len(records), Counter(), 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(collect_sample, record, output / 'samples' / record['id'],
                               tool_specs, timeout, compiler, set(labels)): index
                   for index, (record, compiler) in enumerate(zip(records, compilers))}
        for future in as_completed(futures):
            index = futures[future]
            exported[index] = future.result()
            completed += 1
            statuses.update(item['tool'] + ':' + item['status'] for item in exported[index]['tool_runs'])
            atomic_json(output / 'progress.json', dict(updated_at=_utc(), completed_samples=completed,
                total_samples=len(records), terminal_tool_runs=completed * 3, tool_status_counts=dict(statuses)))
            print(json.dumps(dict(completed=completed, total=len(records), id=records[index]['id'],
                                  statuses={r['tool']: r['status'] for r in exported[index]['tool_runs']})), flush=True)
    for original, result in zip(records, exported):
        if any(result.get(key) != original.get(key) for key in ('id', 'source', 'truth', 'truth_labels')):
            raise ValueError('Source, ID or truth changed during collection')
        if len(result['tool_runs']) != 3 or any(r['status'] not in {'ok', 'failed', 'timeout'} for r in result['tool_runs']):
            raise ValueError('All three tool runs must reach a terminal status')
    atomic_json(output / 'records.json', exported)
    manifest = dict(run, finished_at=_utc(), tool_status_counts=dict(statuses),
                    historical_reports='samples/<id>/historical.json',
                    raw_artifacts='samples/<id>/<tool>/{stdout.txt,stderr.txt,execution.json,parsed_run.json}',
                    outputs=dict(records=dict(path='records.json', sha256=_hash((output / 'records.json').read_bytes()))),
                    limitations=['Local installed tool versions may differ from the published ELSA experiment.',
                                 'Mythril uses bounded symbolic execution; all analyzers have explicit wall time limits.',
                                 'Unknown native categories and failed/timeout runs do not establish safety.',
                                 'Historical compiler AST metadata is retained; it was not regenerated by this collection.'])
    atomic_json(output / 'manifest.json', manifest)
    completion = dict(schema='elsa-static143-completion-v1', finished_at=_utc(), record_count=len(exported),
                      terminal_tool_runs=len(exported) * 3, tool_status_counts=dict(statuses), model_calls=0,
                      executed_tool_runs=sum(r['executed'] for sample in exported for r in sample['tool_runs']),
                      records_sha256=manifest['outputs']['records']['sha256'])
    atomic_json(output / 'completion.json', completion)
    return completion


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-tool', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--archive', help=argparse.SUPPRESS)
    parser.add_argument('--environment-json', default='{}', help=argparse.SUPPRESS)
    parser.add_argument('--success-exit-codes', default='[0]', help=argparse.SUPPRESS)
    parser.add_argument('--input', default=str(ROOT / 'datasets/development143/records.json'))
    parser.add_argument('--labels', default=str(ROOT / 'datasets/development143/labels.json'))
    parser.add_argument('--output')
    parser.add_argument('--runtime-root', default=str(ROOT))
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--expected-count', type=int, default=143)
    parser.add_argument('--allow-unlabeled', action='store_true',
                        help='Allow explicit null truth with empty or multilabel truth_labels; never infer safety')
    parser.add_argument('--ids', nargs='+')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.execute_tool:
        command = args.command[1:] if args.command[:1] == ['--'] else args.command
        outcome = execute_archived(command, args.archive, args.timeout, strict_json(args.environment_json),
                                   strict_json(args.success_exit_codes))
        sys.stdout.buffer.write((Path(args.archive) / 'stdout.txt').read_bytes())
        sys.stderr.buffer.write((Path(args.archive) / 'stderr.txt').read_bytes())
        return 0 if outcome['status'] == 'ok' else 124 if outcome['status'] == 'timeout' else 1
    if not args.output or args.timeout <= 0 or args.workers < 1:
        parser.error('--output, positive --timeout and positive --workers are required')
    output = Path(args.output).resolve()
    if output.exists():
        parser.error('Output directory already exists')
    # Probe before starting any sample; broken environments never fail all 143 blindly.
    versions_directory = output.with_name(output.name + '-tool-versions')
    specs, compilers = local_tool_specs(args.runtime_root, versions_directory)
    completion = run_collection(args.input, output, args.labels, specs, compilers,
                                args.timeout, args.workers, args.expected_count, args.ids, args.allow_unlabeled)
    print(json.dumps(completion), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
