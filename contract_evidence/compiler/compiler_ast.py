"""Validate compiler artifacts against all supplied source snapshots, locally."""
import copy
import re

from contract_evidence.common.schema import seal_artifact
from contract_evidence.common.schema import digest

SCHEMA = 'elsa-compiler-ast-v1'


def seal(artifact):
    return seal_artifact(artifact, hash_value=digest)


def validate_artifact(artifact, files, primary):
    """Return selected per-file wrappers; rejected artifacts supply no AST nodes.

    Hashes detect stale/mixed artifacts, not a malicious producer of false
    provenance. Legacy single-file exports require explicit matching provenance.
    """
    def result(status, reason=None, selected=None, compiler=None):
        return dict(status=status, reasons=[reason] if reason else [], files=selected or {},
                    compiler=compiler or dict(status='unknown', version=None))

    if artifact is None:
        return result('absent', 'No compiler artifact supplied')
    if not isinstance(artifact, dict):
        return result('invalid', 'Compiler artifact is not an object')
    provenance = artifact.get('provenance', {})
    if not isinstance(provenance, dict):
        return result('invalid', 'Invalid compiler provenance')
    execution = provenance.get('execution', {})
    compiler = provenance.get('compiler', {})
    if not isinstance(execution, dict) or not isinstance(compiler, dict):
        return result('invalid', 'Invalid compiler execution metadata')
    diagnostics = artifact.get('diagnostics', [])
    if not isinstance(diagnostics, list) or any(not isinstance(item, dict) for item in diagnostics):
        return result('invalid', 'Invalid compiler diagnostic structure')
    if any(item.get('severity') == 'error' for item in diagnostics):
        return result('failed', 'Compiler reported an error diagnostic')
    native = artifact.get('schema') == SCHEMA
    if native:
        if artifact.get('integrity_sha256') != seal(artifact)['integrity_sha256']:
            return result('invalid', 'Compiler artifact integrity mismatch')
        inputs = provenance.get('inputs', {})
        if not isinstance(inputs, dict) or set(inputs) != set(files) or artifact.get('primary_file') != primary:
            return result('mismatch', 'Compiler input file set differs from current sources')
        for path, file in files.items():
            if not isinstance(inputs[path], dict) or inputs[path].get('sha256') != file['snapshot_id']:
                return result('mismatch', 'Compiler input snapshot mismatch: ' + path)
        if artifact.get('status') != 'ok':
            return result('failed', artifact.get('reason', 'Compiler did not succeed'))
        if execution.get('returncode') != 0 or execution.get('external_timeout'):
            return result('failed', 'Compiler execution or semantic analysis failed')
        entries = artifact.get('files', {})
        if not isinstance(entries, dict) or set(entries) != set(files):
            return result('invalid', 'Compiler AST file set is incomplete')
        selected, source_ids = {}, set()
        for path, entry in entries.items():
            if not isinstance(entry, dict):
                return result('invalid', 'Invalid per-file AST entry')
            tree, source_id = entry.get('ast'), entry.get('source_id')
            if (not isinstance(tree, dict) or type(source_id) is not int or source_id < 0 or source_id in source_ids
                    or tree.get('nodeType', tree.get('name')) != 'SourceUnit'
                    or not isinstance(tree.get('src'), str) or tree['src'].split(':')[-1] != str(source_id)
                    or entry.get('snapshot_id') != files[path]['snapshot_id']
                    or entry.get('ast_sha256') != digest(tree)):
                return result('invalid', 'Invalid AST identity or digest: ' + path)
            source_ids.add(source_id)
            snapshot = files[path]['snapshot_id']
            selected[path] = dict(ast=copy.deepcopy(tree), provenance=dict(
                snapshot_id=snapshot, input_source={'sha256': snapshot},
                execution=copy.deepcopy(execution), compiler=copy.deepcopy(compiler),
                compilation_id=artifact['integrity_sha256']))
    else:
        snapshot = files[primary]['snapshot_id']
        if len(files) != 1:
            return result('unverified', 'Legacy AST does not bind all dependency snapshots')
        if not provenance:
            return result('unverified', 'AST lacks source snapshot provenance')
        input_source = provenance.get('input_source', {})
        if (not isinstance(input_source, dict) or provenance.get('snapshot_id') != snapshot
                or input_source.get('sha256') != snapshot
                or artifact.get('snapshot_id', snapshot) != snapshot):
            return result('mismatch', 'Legacy compiler input snapshot mismatch')
        if execution.get('returncode') != 0 or execution.get('external_timeout') or artifact.get('status', 'ok') != 'ok':
            return result('failed', 'Legacy compiler execution did not succeed')
        tree = artifact.get('ast', artifact.get('AST'))
        if tree is not None and not isinstance(tree, dict):
            return result('invalid', 'Invalid legacy AST')
        selected = {primary: copy.deepcopy(artifact)} if tree else {}
    version = compiler.get('version')
    known = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)', version) if isinstance(version, str) else None
    version_info = dict(status='known', version=list(map(int, known.groups()))) if known else None
    return result('matched', selected=selected, compiler=version_info)
