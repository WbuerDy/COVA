#!/usr/bin/env python3
"""Prepare ASTs offline without changing source, pragma, or compiler installs."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contract_evidence.collection.candidates import _source_files
from contract_evidence.compiler.compiler_ast import SCHEMA, seal, validate_artifact
from contract_evidence.common.schema import digest, strict_json
from contract_evidence.source.source_index import _mask
from scripts.data.collect_elsa143 import _constraint_matches


def _write(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')


def _compatible_compilers(files, directory, compiler=None):
    constraints = [m[1] for f in files.values()
                   for m in re.finditer(r'\bpragma\s+solidity\s+([^;]+);', _mask(f['source']))]
    paths = [Path(compiler)] if compiler else Path(directory).glob('solc-v*')
    matches = []
    for path in paths:
        match = re.fullmatch(r'solc-v(\d+)\.(\d+)\.(\d+)', path.name)
        if match and path.is_file():
            version = tuple(map(int, match.groups()))
            if (constraints or compiler) and all(_constraint_matches(version, c) for c in constraints):
                matches.append((version, path.absolute()))
    return sorted(matches, reverse=True)


def prepare_record(record, compiler_directory, output_directory, *, imported=None, compiler=None, timeout=20, include_bytecode=False):
    options = dict(imported=imported, compiler=compiler, timeout=timeout, include_bytecode=include_bytecode)
    if imported is not None or compiler is not None:
        return _prepare_once(record, compiler_directory, output_directory, **options)
    _, files = _source_files(record)
    try:
        compatible = _compatible_compilers(files, compiler_directory)
    except ValueError:
        compatible = []
    if len(compatible) < 2:
        return _prepare_once(record, compiler_directory, output_directory, **options)

    # Some open-ended pragmas admit versions that removed syntax still used in the
    # source. Retry only a compiler-reported source error, preserving offline pins.
    directory = Path(output_directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    history = []
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        trials = Path(temporary)
        for _, binary in compatible:
            selected = trials / binary.name
            result = _prepare_once(record, compiler_directory, selected, compiler=binary,
                                   timeout=timeout, include_bytecode=include_bytecode)
            ast = result['compiler_ast']
            history.append(dict(version=binary.name, status=ast['status'],
                                compiler_calls=result['ast_preparation']['compiler_calls']))
            if not (ast['status'] == 'failed' and any(e.get('severity') == 'error'
                                                      for e in ast['diagnostics'])):
                break
        if len(history) > 1:
            archive = directory / 'compiler-attempts'
            archive.mkdir()
            for trial in trials.iterdir():
                if trial != selected:
                    trial.rename(archive / trial.name)
            result['ast_preparation'].update(compiler_attempts=history,
                compiler_calls=sum(attempt['compiler_calls'] for attempt in history))
        for file in selected.iterdir():
            if file.name != 'record.json':
                file.rename(directory / file.name)
        if len(history) == 1:
            (selected / 'record.json').rename(directory / 'record.json')
        else:
            _write(directory / 'record.json', result)
    return result


def _prepare_once(record, compiler_directory, output_directory, *, imported=None, compiler=None, timeout=20, include_bytecode=False):
    if type(include_bytecode) is not bool:
        raise ValueError('include_bytecode must be boolean')
    primary, files = _source_files(record)
    directory = Path(output_directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    result = copy.deepcopy(record)
    result.pop('compiler_ast', None)
    if imported is not None:
        check = validate_artifact(imported, files, primary)
        result['compiler_ast'] = copy.deepcopy(imported)
        result['ast_preparation'] = dict(mode='imported', status=check['status'], reasons=check['reasons'], compiler_calls=0)
        _write(directory / 'imported.json', imported)
        _write(directory / 'record.json', result)
        return result
    inputs = {path: dict(sha256=file['snapshot_id'], bytes=len(file['source'].encode())) for path, file in files.items()}
    artifact = dict(schema=SCHEMA, status='unavailable', primary_file=primary, files={}, diagnostics=[],
                    reason='No compatible local compiler version', provenance=dict(inputs=inputs, compiler={}, execution={}))
    calls = 0

    def finish():
        result['compiler_ast'] = seal(artifact)
        result['ast_preparation'] = dict(mode='compiled', status=artifact['status'], compiler_calls=calls,
                                         reasons=[artifact['reason']] if artifact.get('reason') else [])
        _write(directory / 'artifact.json', result['compiler_ast'])
        _write(directory / 'record.json', result)
        return result

    if type(timeout) not in (int, float) or not 0 < timeout < float('inf'):
        raise ValueError('timeout must be positive and finite')
    try:
        compatible = _compatible_compilers(files, compiler_directory, compiler)
    except ValueError as error:
        artifact['reason'] = str(error)
        return finish()
    if not compatible:
        return finish()
    expected, binary = compatible[0]
    try:
        probe = subprocess.run([str(binary), '--version'], capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        artifact['reason'] = 'Compiler version probe failed: ' + str(error)
        return finish()
    (directory / 'version.stdout').write_bytes(probe.stdout)
    (directory / 'version.stderr').write_bytes(probe.stderr)
    found = re.search(rb'Version:\s*(\d+)\.(\d+)\.(\d+)', probe.stdout)
    if probe.returncode or not found or tuple(map(int, found.groups())) != expected:
        artifact['reason'] = 'Compiler version probe does not match selected binary name'
        return finish()
    provenance = artifact['provenance']
    provenance['compiler'] = dict(path=str(binary), version='.'.join(map(str, expected)),
                                  sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                                  version_output_sha256=hashlib.sha256(probe.stdout).hexdigest())
    standard = dict(language='Solidity', sources={path: {'content': file['source']} for path, file in files.items()},
                    settings={'outputSelection': {'*': {'': ['ast']}}})
    _write(directory / 'input.json', standard)
    provenance['settings'] = copy.deepcopy(standard['settings'])
    provenance['standard_input_sha256'] = digest(standard)
    command = [str(binary), '--standard-json']
    start = time.monotonic()
    calls += 1
    try:
        with tempfile.TemporaryDirectory(prefix='elsa-solc-') as workspace:
            run = subprocess.run(command, input=json.dumps(standard).encode(), cwd=workspace,
                                 capture_output=True, timeout=timeout, check=False)
        stdout, stderr, returncode, timed_out = run.stdout, run.stderr, run.returncode, False
    except subprocess.TimeoutExpired as error:
        stdout, stderr, returncode, timed_out = error.stdout or b'', error.stderr or b'', None, True
    except OSError as error:
        stdout, stderr, returncode, timed_out = b'', str(error).encode(), None, False
    (directory / 'stdout.json').write_bytes(stdout)
    (directory / 'stderr.txt').write_bytes(stderr)
    provenance['execution'] = dict(argv=command, returncode=returncode, external_timeout=timed_out,
        timeout_seconds=timeout, elapsed_seconds=time.monotonic()-start,
        stdout_sha256=hashlib.sha256(stdout).hexdigest(), stderr_sha256=hashlib.sha256(stderr).hexdigest())
    artifact['status'] = 'timeout' if timed_out else 'failed'
    artifact['reason'] = 'Compiler timed out' if timed_out else 'Compiler execution or semantic analysis failed'
    if returncode != 0 or timed_out:
        return finish()
    try:
        output = strict_json(stdout.decode())
        if not isinstance(output, dict):
            raise ValueError('Compiler output must be an object')
        errors = output.get('errors', [])
        if not isinstance(errors, list) or any(not isinstance(error, dict) for error in errors):
            raise ValueError('Malformed compiler diagnostics')
        artifact['diagnostics'] = errors
        if any(error.get('severity') == 'error' for error in errors):
            return finish()
        sources = output.get('sources', {})
        if not isinstance(sources, dict) or set(sources) != set(files):
            raise ValueError('Compiler output includes missing or unprovided source files')
        for path, value in sources.items():
            tree = value.get('ast', value.get('legacyAST'))
            if not isinstance(tree, dict):
                raise ValueError('No compiler AST for ' + path)
            artifact['files'][path] = dict(ast=tree, ast_sha256=digest(tree),
                                          source_id=value.get('id'), snapshot_id=files[path]['snapshot_id'])
        artifact['status'], artifact['reason'] = 'ok', None
        check = validate_artifact(seal(artifact), files, primary)
        if check['status'] != 'matched':
            artifact['status'], artifact['reason'] = 'failed', '; '.join(check['reasons'])
    except (ValueError, UnicodeError, AttributeError, TypeError) as error:
        artifact['reason'] = str(error)
    if artifact['status'] != 'ok':
        artifact['files'] = {}
    if artifact['status'] == 'ok' and (include_bytecode or any(
            isinstance(e, dict) and 'bytecode_location' in e for e in record.get('evidence', []))):
        calls += 1
        _capture_bytecode(artifact, standard, command, directory, timeout)
    return finish()


def _capture_bytecode(artifact, standard, command, directory, timeout):
    """Optional code generation never invalidates successful AST acquisition."""
    standard = copy.deepcopy(standard)
    standard['settings']['outputSelection']['*']['*'] = [
        'evm.bytecode', 'evm.deployedBytecode']
    _write(directory / 'bytecode-input.json', standard)
    attempt = dict(status='failed', inputs=copy.deepcopy(artifact['provenance']['inputs']),
        compiler=copy.deepcopy(artifact['provenance']['compiler']), settings=standard['settings'],
        standard_input_sha256=digest(standard), diagnostics=[])
    artifact['bytecode_attempt'] = attempt
    start = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix='elsa-solc-bytecode-') as workspace:
            run = subprocess.run(command, input=json.dumps(standard).encode(), cwd=workspace,
                                 capture_output=True, timeout=timeout, check=False)
        stdout, stderr, returncode, timed_out = run.stdout, run.stderr, run.returncode, False
    except subprocess.TimeoutExpired as error:
        stdout, stderr, returncode, timed_out = error.stdout or b'', error.stderr or b'', None, True
    except OSError as error:
        stdout, stderr, returncode, timed_out = b'', str(error).encode(), None, False
    (directory / 'bytecode-stdout.json').write_bytes(stdout)
    (directory / 'bytecode-stderr.txt').write_bytes(stderr)
    attempt['execution'] = dict(argv=command, returncode=returncode, external_timeout=timed_out,
        timeout_seconds=timeout, elapsed_seconds=time.monotonic()-start,
        stdout_sha256=hashlib.sha256(stdout).hexdigest(), stderr_sha256=hashlib.sha256(stderr).hexdigest())
    try:
        if returncode != 0 or timed_out:
            raise ValueError('Optional bytecode compilation failed or timed out')
        output = strict_json(stdout.decode())
        attempt['diagnostics'] = output.get('errors', [])
        if any(e.get('severity') == 'error' for e in attempt['diagnostics']):
            raise ValueError('Optional bytecode code generation failed')
        attempt['source_ids'] = {p: e['id'] for p, e in output['sources'].items()}
        attempt['ast_hashes'] = {p: digest(e.get('ast', e.get('legacyAST'))) for p, e in output['sources'].items()}
        contracts = {}
        for path, entries in output.get('contracts', {}).items():
            for name, entry in entries.items():
                phases = {}
                for kind, key in (('creation', 'bytecode'), ('runtime', 'deployedBytecode')):
                    value = entry['evm'][key]
                    code, mapping = value['object'], value['sourceMap']
                    try:
                        byte_hash = hashlib.sha256(bytes.fromhex(code)).hexdigest()
                    except ValueError:
                        byte_hash = None
                    phases[kind] = dict(object=code, sourceMap=mapping, object_sha256=digest(code),
                        bytecode_sha256=byte_hash, source_map_sha256=digest(mapping),
                        generatedSources=copy.deepcopy(value.get('generatedSources', [])))
                contracts[path + ':' + name] = phases
        artifact['contracts'] = contracts
        attempt['status'] = 'ok'
        from contract_evidence.compiler.bytecode_locations import validate_bytecode_payload
        validate_bytecode_payload(artifact, {p: {'source': e['content']} for p, e in standard['sources'].items()})
    except (ValueError, UnicodeError, AttributeError, TypeError, KeyError) as error:
        artifact.pop('contracts', None)
        attempt.update(status='failed', reason=str(error))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--compiler-directory', default=str(ROOT / '.local-runtime/solcx'))
    parser.add_argument('--import-existing', action='store_true', help='Validate embedded ASTs without executing a compiler')
    parser.add_argument('--timeout', type=float, default=20)
    parser.add_argument('--include-bytecode', action='store_true', help='Capture exact bytecode and source maps in an optional compiler pass')
    args = parser.parse_args()
    path, output = Path(args.input).resolve(), Path(args.output).resolve()
    raw = path.read_bytes()
    records = strict_json(raw.decode())
    if not isinstance(records, list) or not records:
        raise ValueError('Input must be a nonempty records array')
    output.mkdir(parents=True, exist_ok=False)
    prepared = []
    for index, record in enumerate(records):
        if args.import_existing and record.get('compiler_ast') is None:
            result = copy.deepcopy(record)
            result['ast_preparation'] = dict(mode='imported', status='absent', reasons=['No embedded AST'], compiler_calls=0)
        else:
            result = prepare_record(record, args.compiler_directory, output / f'{index:05d}',
                                    imported=record.get('compiler_ast') if args.import_existing else None, timeout=args.timeout, include_bytecode=args.include_bytecode)
        prepared.append(result)
    _write(output / 'records.json', prepared)
    _write(output / 'manifest.json', dict(input=str(path), input_sha256=hashlib.sha256(raw).hexdigest(),
        records=len(prepared), compiler_calls=sum(r['ast_preparation']['compiler_calls'] for r in prepared), model_calls=0,
        statuses=[dict(id=r.get('id'), **r['ast_preparation']) for r in prepared]))


if __name__ == '__main__':
    main()
