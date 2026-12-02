"""Reproduce a historical single-file AST export and request a separate compact AST for recall."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import tempfile

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.no_effect_declaration_review import _binary_hash
from contract_evidence.common.schema import digest, strict_json
from contract_evidence.compiler.compiler_ast import SCHEMA, seal, validate_artifact
from contract_evidence.evidence.model.diagnostic_publication import _source_lines
from contract_evidence.source.source_index import _mask
from scripts.analysis.prepare_compiler_ast import prepare_record


_BINARIES = Path(__file__).resolve().parents[2] / '.local-runtime/solcx'


def _receipt(details, status, **extra):
    record = dict(details, status=status, **extra)
    return dict(record, receipt_sha256=digest(record))


def prepare(raw, material):
    """Return a new recall input and reproducible receipt, or keep an input already in native format."""
    old = raw.get('compiler_ast') or {}
    if old.get('schema') == SCHEMA:
        return raw, None
    details = dict(schema='legacy-compiler-recall-build-v1', id=raw.get('id'), legacy_artifact_sha256=digest(old))
    if old.get('format') != 'full-solc-combined-json-ast':
        return raw, _receipt(details, 'unsupported_legacy_export')
    primary, files = _source_files(raw)
    checked = validate_artifact(old, files, primary)
    if (checked['status'] != 'matched' or checked['compiler']['status'] != 'known'
            or not raw.get('id') or raw['id'] != old.get('sample_id') or len(files) != 1):
        raise ValueError('Legacy compiler export does not match its source or sample')
    _source_lines(raw, material)
    prov = old['provenance']
    original = prov['compiler']
    version = original['version']
    if material['sources'][0].get('compiler') != version:
        raise ValueError('Legacy compiler version differs from the judgment material')
    source = files[primary]['source'].encode()
    snapshot = files[primary]['snapshot_id']
    details.update(source_file=primary, source_sha256=snapshot, compiler_version=version,
                   compiler_sha256=original.get('sha256'), legacy_ast_sha256=digest(old['ast']))
    if (not re.fullmatch(r'[\w][\w.-]*\.sol', primary) or re.search(r'\bimport\b', _mask(raw['source']))):
        return raw, _receipt(details, 'unsupported_source_layout')
    binary = _BINARIES / ('solc-v' + version)
    if not binary.is_file():
        return raw, _receipt(details, 'recorded_compiler_unavailable')
    stat = binary.stat()
    if _binary_hash(binary, stat.st_size, stat.st_mtime_ns) != original.get('sha256'):
        raise ValueError('Installed compiler does not match the recorded binary SHA256')
    args = ['--combined-json', 'ast', primary]
    execution = prov['execution']
    if (execution.get('command') != [original.get('path'), *args]
            or prov['input_source'].get('bytes') != len(source)):
        raise ValueError('Unsupported historical compiler command or input length')
    outputs = execution.get('raw_files', [])
    by_name = {Path(r['path']).name: r for r in outputs}
    if len(by_name) != 2 or len(outputs) != 2 or set(by_name) != {'ast.stdout', 'ast.stderr'}:
        raise ValueError('Missing historical AST command output hashes')
    with tempfile.TemporaryDirectory(prefix='recall-build-') as tmp:
        directory = Path(tmp)
        (directory / primary).write_bytes(source)
        result = subprocess.run([str(binary), *args], cwd=tmp, capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError('Exact historical AST command failed during replay')
        for stream in ('stdout', 'stderr'):
            data = getattr(result, stream)
            actual = sha256(data).hexdigest()
            expected = by_name['ast.' + stream]
            if expected.get('sha256') != actual or expected.get('bytes') != len(data):
                raise ValueError('Historical AST command output differs for ' + stream)
            details['legacy_' + stream + '_sha256'] = actual
        replay = strict_json(result.stdout.decode())
        if (replay.get('sourceList') != [primary] or set(replay.get('sources', {})) != {primary}
                or replay['sources'][primary].get('AST') != old['ast']):
            raise ValueError('Historical compiler output does not contain the archived AST')
        help_result = subprocess.run([str(binary), '--help'], cwd=tmp, capture_output=True, timeout=15)
        # Historical solc releases print their valid help text with status 1.
        if b'--standard-json' not in help_result.stdout:
            return raw, _receipt(details, 'legacy_format_unavailable')
        record = dict(id=raw['id'], filename=primary, source=raw['source'], snapshot_id=snapshot)
        compiled = prepare_record(record, _BINARIES, directory/'supplement', compiler=binary)
        artifact = compiled['compiler_ast']
    if artifact.get('status') != 'ok':
        return raw, _receipt(details, 'supplemental_compilation_failed', reason=artifact.get('reason'))
    new = artifact['provenance']
    tree = artifact['files'][primary]['ast']
    if tree.get('nodeType') != 'SourceUnit':
        return raw, _receipt(details, 'legacy_format_unavailable')
    if new['compiler']['sha256'] != original['sha256'] or new['compiler']['version'] != version:
        raise ValueError('Supplemental compiler identity differs after execution')
    # Elapsed wall time has no bearing on build identity. Preserve the compiler
    # command, source, settings, exact stdout/stderr and executable hashes.
    new['execution'].pop('elapsed_seconds', None)
    new['legacy_origin'] = dict(mode='separate_standard_json_recompilation',
        legacy_artifact_sha256=details['legacy_artifact_sha256'], legacy_ast_sha256=details['legacy_ast_sha256'],
        legacy_stdout_sha256=details['legacy_stdout_sha256'])
    artifact = seal(artifact)
    if validate_artifact(artifact, files, primary)['status'] != 'matched':
        raise ValueError('Supplemental compact artifact does not validate against its source')
    receipt = _receipt(details, 'recompiled_for_recall', new_compilation_id=artifact['integrity_sha256'],
        new_ast_sha256=artifact['files'][primary]['ast_sha256'], new_settings=new['settings'],
        standard_input_sha256=new['standard_input_sha256'], new_stdout_sha256=new['execution']['stdout_sha256'],
        new_stderr_sha256=new['execution']['stderr_sha256'])
    return dict(raw, compiler_ast=artifact), receipt
