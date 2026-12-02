#!/usr/bin/env python3
"""Prepare unchanged controls with local compiler and native evidence; no model calls."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import script_sources
from contract_evidence.common.hashing import file_digest as _hash
from contract_evidence.common.paths import package_sources
from contract_evidence.collection.candidates import _source_files
from contract_evidence.compiler.compiler_ast import SCHEMA, seal, validate_artifact
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.common.schema import digest, strict_json
from contract_evidence.confirmations import static_confirmation
from contract_evidence.confirmations import arithmetic_confirmation
from contract_evidence.confirmations import reentry_confirmation
from scripts.analysis.prepare_compiler_ast import prepare_record

NATIVE = {'static_confirmation': static_confirmation,
          'arithmetic_confirmation': arithmetic_confirmation,
          'reentry_confirmation': reentry_confirmation}
GENERATED_FIELDS = frozenset(('compiler_ast', 'ast_preparation', *NATIVE))


def _write(path, value):
    with Path(path).open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')


def _records(records):
    if (not isinstance(records, list) or not records
            or any(not isinstance(row, dict) or not isinstance(row.get('id'), str)
                   or not row['id'] for row in records)
            or len({row['id'] for row in records}) != len(records)):
        raise ValueError('Controls must be a nonempty list with unique string IDs')


def _valid_attempts(preparation, compiler):
    calls = preparation.get('compiler_calls')
    if type(calls) is not int:
        return False
    if 'compiler_attempts' not in preparation:
        return calls in (0, 1)
    attempts = preparation['compiler_attempts']
    if not isinstance(compiler, dict) or not isinstance(attempts, list) or len(attempts) < 2:
        return False
    versions = []
    for i, attempt in enumerate(attempts):
        if not isinstance(attempt, dict) or not isinstance(attempt.get('version'), str):
            return False
        version = re.fullmatch(r'solc-v(\d+)\.(\d+)\.(\d+)', attempt['version'])
        count = attempt.get('compiler_calls')
        if not version or type(count) is not int or count not in (0, 1):
            return False
        if i < len(attempts) - 1 and (attempt.get('status') != 'failed' or count != 1):
            return False
        versions.append(tuple(map(int, version.groups())))
    final = attempts[-1]
    return (versions == sorted(set(versions), reverse=True)
            and calls == sum(a['compiler_calls'] for a in attempts)
            and final.get('status') == preparation['status']
            and (final['compiler_calls'] == 0 and final['status'] == 'unavailable'
                 or final['compiler_calls'] == 1 and final['version'] == 'solc-v' + str(compiler.get('version'))))


def verify_prepared_controls(original_records, prepared_records):
    """Permit only source-bound generated artifacts; preserve all benchmark fields.

    Integrity hashes detect stale/mixed artifacts, not a malicious local producer.
    No compiler or analyzer is run by this verifier, including on failed controls.
    """
    _records(original_records)
    _records(prepared_records)
    if len(original_records) != len(prepared_records):
        raise ValueError('Prepared control count differs from original controls')
    cases = []
    for original, prepared in zip(original_records, prepared_records):
        original_material = {k: v for k, v in original.items() if k not in GENERATED_FIELDS}
        prepared_material = {k: v for k, v in prepared.items() if k not in GENERATED_FIELDS}
        if digest(original_material) != digest(prepared_material):
            raise ValueError('Prepared control identity, order or material changed: ' + original['id'])
        primary, files = _source_files(original)
        artifact = prepared.get('compiler_ast')
        if (not isinstance(artifact, dict) or artifact.get('schema') != SCHEMA
                or artifact.get('integrity_sha256') != seal(artifact)['integrity_sha256']):
            raise ValueError('Missing, unbound or damaged compiler AST: ' + original['id'])
        # validate_artifact returns early for error diagnostics: check source bindings
        # first so a compiler failure cannot conceal a stale or unbound artifact.
        provenance = artifact.get('provenance')
        expected_inputs = {name: dict(sha256=file['snapshot_id'], bytes=len(file['source'].encode()))
                           for name, file in files.items()}
        if (not isinstance(provenance, dict) or artifact.get('primary_file') != primary
                or provenance.get('inputs') != expected_inputs):
            raise ValueError('Compiler artifact does not bind the original sources: ' + original['id'])
        status = artifact.get('status')
        preparation = prepared.get('ast_preparation', {})
        if (status not in ('ok', 'failed', 'timeout', 'unavailable')
                or not isinstance(preparation, dict) or preparation.get('mode') != 'compiled'
                or preparation.get('status') != status
                or not _valid_attempts(preparation, provenance.get('compiler') or {})):
            raise ValueError('Invalid compiler preparation status: ' + original['id'])
        check = validate_artifact(artifact, files, primary)
        compiler = provenance.get('compiler', {})
        if status == 'ok':
            if (check['status'] != 'matched' or not check['files']
                    or not isinstance(compiler, dict)
                    or not re.fullmatch(r'[0-9a-f]{64}', str(compiler.get('sha256', '')))
                    or check['compiler'].get('status') != 'known'):
                raise ValueError('Compiler AST cannot be verified: ' + original['id'])
        elif artifact.get('files') != {} or not artifact.get('reason'):
            raise ValueError('Failed compilation must retain an explicit reason and no ASTs')
        native = {}
        for name, module in NATIVE.items():
            value = prepared.get(name)
            if value is None:
                native[name] = dict(status='absent', reason='no_native_artifact')
                continue
            if (not isinstance(value, dict) or value.get('schema') != module.SCHEMA
                    or value.get('integrity_sha256') != static_confirmation.seal(value)['integrity_sha256']
                    or len(files) != 1 or value.get('source_sha256') != files[primary]['snapshot_id']
                    or value.get('status') not in ('ok', 'failed', 'timeout')):
                raise ValueError('Invalid or source-mismatched native artifact: ' + name)
            if value['status'] == 'ok':
                if (status != 'ok' or value.get('compiler_sha256') != compiler.get('sha256')
                        or value.get('worker_sha256') != _hash(module.WORKER)):
                    raise ValueError('Native compiler or worker identity differs: ' + name)
                if name == 'reentry_confirmation' and value.get('dependency_sha256') != _hash(arithmetic_confirmation.WORKER):
                    raise ValueError('Native reentry dependency identity differs')
            items = value.get('findings', []) if name == 'arithmetic_confirmation' else value.get('calls', [])
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise ValueError('Invalid native artifact coverage: ' + name)
            native[name] = dict(status=value['status'], reason=value.get('reason'),
                artifact_sha256=value['integrity_sha256'], item_count=len(items),
                item_statuses=[item.get('status') for item in items])
        cases.append(dict(id=original['id'], original_record_sha256=digest(original),
            source_material_sha256=source_material_sha256(original),
            compiler_status=status, compiler_validation=check['status'],
            compiler=copy.deepcopy(compiler), compiler_artifact_sha256=artifact['integrity_sha256'],
            compiler_reason=artifact.get('reason'), native=native))
    return dict(schema='elsa-prepared-controls-v1', records=len(cases), model_calls=0,
        original_records_sha256=digest(original_records), prepared_records_sha256=digest(prepared_records), cases=cases)


def prepare_controls(input_path, output_directory, *, compiler_directory=None, python=None,
                     compiler_timeout=20, analysis_timeout=30):
    """Write a new auditable directory; never mutate source or existing artifacts."""
    input_path = Path(input_path).resolve()
    raw = input_path.read_bytes()
    originals = strict_json(raw.decode())
    _records(originals)
    output = Path(output_directory).resolve()
    compiler_directory = Path(compiler_directory or ROOT / '.local-runtime/solcx').resolve()
    # Do not resolve the interpreter symlink: the native workers need venv sys.prefix.
    python = Path(python or ROOT / '.venv-elsa/bin/python').absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'original-records.json').write_bytes(raw)
    prepared = []
    for index, original in enumerate(originals):
        target = output / 'artifacts' / f'{index:05d}'
        clean = {key: copy.deepcopy(value) for key, value in original.items() if key not in GENERATED_FIELDS}
        row = prepare_record(clean, compiler_directory, target / 'compiler', timeout=compiler_timeout)
        primary, files = _source_files(row)
        if row['compiler_ast']['status'] == 'ok' and len(files) == 1:
            solc = row['compiler_ast']['provenance']['compiler']['path']
            for name, module in NATIVE.items():
                row[name] = module.analyze_source(files[primary]['source'], python=python,
                    solc=solc, timeout=analysis_timeout)
                _write(target / (name + '.json'), row[name])
        _write(target / 'record.json', row)
        prepared.append(row)
    proof = verify_prepared_controls(originals, prepared)
    _write(output / 'records.json', prepared)
    code = output / 'code_snapshot'
    code.mkdir()
    sources = [*package_sources(ROOT), *script_sources(ROOT)]
    for path in sources:
        target = code / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    proof.update(input=str(input_path), input_sha256=hashlib.sha256(raw).hexdigest(),
        compiler_directory=str(compiler_directory), native_python=str(python),
        compiler_calls=sum(row['ast_preparation']['compiler_calls'] for row in prepared),
        analysis_calls=sum(name in row for row in prepared for name in NATIVE),
        files={str(path.relative_to(output)): _hash(path) for path in sorted(output.rglob('*')) if path.is_file()})
    _write(output / 'provenance.json', proof)
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, help='Unchanged frozen control records.json')
    parser.add_argument('--output', required=True, help='New directory; existing paths are rejected')
    parser.add_argument('--compiler-directory', default=str(ROOT / '.local-runtime/solcx'))
    parser.add_argument('--python', default=str(ROOT / '.venv-elsa/bin/python'))
    parser.add_argument('--compiler-timeout', type=float, default=20)
    parser.add_argument('--analysis-timeout', type=float, default=30)
    args = parser.parse_args()
    proof = prepare_controls(args.input, args.output, compiler_directory=args.compiler_directory,
        python=args.python, compiler_timeout=args.compiler_timeout, analysis_timeout=args.analysis_timeout)
    print(json.dumps(dict(records=proof['records'], model_calls=0, output=str(Path(args.output).resolve()))))


if __name__ == '__main__':
    main()
