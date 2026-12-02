"""Exact-bytecode PC mapping. All returned source offsets are characters."""
import hashlib
import re

from contract_evidence.common.schema import digest
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact


def byte_range(source, start, length):
    """Convert a strict UTF-8 byte interval, refusing split codepoints."""
    if type(start) is not int or type(length) is not int or start < 0 or length <= 0:
        raise ValueError('invalid_source_byte_range')
    encoded = source.encode('utf-8')
    if start + length > len(encoded):
        raise ValueError('source_byte_range_out_of_bounds')
    try:
        left = len(encoded[:start].decode('utf-8'))
        return left, left + len(encoded[start:start + length].decode('utf-8'))
    except UnicodeError as error:
        raise ValueError('source_byte_range_not_utf8_boundary') from error


def _bytecode(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2})+', value):
        raise ValueError('invalid_or_unlinked_bytecode')
    return bytes.fromhex(value)


def validate_bytecode_payload(artifact, files):
    """Optional payload is separately bound to the successful AST compilation."""
    attempt = artifact.get('bytecode_attempt', {})
    contracts = artifact.get('contracts')
    provenance = artifact['provenance']
    if not isinstance(attempt, dict) or attempt.get('status') != 'ok' or not isinstance(contracts, dict):
        raise ValueError('bytecode_unavailable')
    execution = attempt.get('execution', {})
    if (not isinstance(execution, dict) or execution.get('returncode') != 0 or execution.get('external_timeout')
            or attempt.get('inputs') != provenance.get('inputs')
            or attempt.get('compiler') != provenance.get('compiler')
            or attempt.get('source_ids') != {p: e['source_id'] for p, e in artifact['files'].items()}
            or attempt.get('ast_hashes') != {p: e['ast_sha256'] for p, e in artifact['files'].items()}):
        raise ValueError('bytecode_compilation_binding_mismatch')
    diagnostics = attempt.get('diagnostics')
    if not isinstance(diagnostics, list) or any(not isinstance(d, dict) or d.get('severity') == 'error' for d in diagnostics):
        raise ValueError('bytecode_compilation_failed')
    standard = dict(language='Solidity', sources={p: {'content': f['source']} for p, f in files.items()}, settings=attempt.get('settings'))
    if not isinstance(standard['settings'], dict) or digest(standard) != attempt.get('standard_input_sha256'):
        raise ValueError('bytecode_settings_binding_mismatch')
    for identity, contract in contracts.items():
        if (not isinstance(identity, str) or ':' not in identity or not isinstance(contract, dict)
                or identity.rsplit(':', 1)[0] not in files or not identity.rsplit(':', 1)[1]):
            raise ValueError('invalid_contract_identity')
        for kind in ('creation', 'runtime'):
            phase = contract.get(kind)
            if not isinstance(phase, dict):
                raise ValueError('invalid_bytecode_phase')
            code, mapping = phase.get('object'), phase.get('sourceMap')
            # Abstract contracts legitimately have empty code; they never map PCs.
            if not isinstance(code, str) or not isinstance(mapping, str):
                raise ValueError('invalid_bytecode_payload')
            if phase.get('object_sha256') != digest(code) or phase.get('source_map_sha256') != digest(mapping):
                raise ValueError('bytecode_payload_digest_mismatch')
            generated = phase.get('generatedSources', [])
            if not isinstance(generated, list) or any(not isinstance(g, dict) or type(g.get('id')) is not int for g in generated):
                raise ValueError('invalid_generated_sources')


def map_pc_location(artifact, location, files, primary_file):
    """Map {pc,kind,contract,bytecode_sha256} using sealed native artifacts.

    No nearest-instruction rounding or final source-map entry extrapolation.
    A mapped range is not yet a unique AST operation (the report binder decides).
    """
    def fail(reason):
        return dict(status='unresolved', reasons=[reason])
    if not isinstance(location, dict):
        return fail('invalid_bytecode_location')
    pc = location.get('pc')
    if type(pc) is not int or pc < 0 or location.get('kind') not in ('creation', 'runtime'):
        return fail('invalid_pc_or_phase')
    if not isinstance(location.get('contract'), str) or not isinstance(location.get('bytecode_sha256'), str):
        return fail('exact_bytecode_identity_required')
    if any(hashlib.sha256(f['source'].encode('utf-8')).hexdigest() != f['snapshot_id'] for f in files.values()):
        return fail('source_snapshot_mismatch')
    check = validate_artifact(artifact, files, primary_file)
    if check['status'] != 'matched' or artifact.get('schema') != SCHEMA:
        return fail('compiler_artifact_not_matched')
    try:
        validate_bytecode_payload(artifact, files)
        contract = artifact['contracts'].get(location['contract'])
        if not contract:
            raise ValueError('contract_not_found')
        phase = contract[location['kind']]
        code = _bytecode(phase['object'])
        actual_hash = hashlib.sha256(code).hexdigest()
        if phase.get('bytecode_sha256') != actual_hash or location['bytecode_sha256'] != actual_hash:
            raise ValueError('exact_bytecode_hash_mismatch')
        entries = phase['sourceMap'].split(';') if phase['sourceMap'] else []
        # Decode mapped instructions only: compiler metadata/runtime data after
        # the map is not executable creation code and must not be extrapolated.
        cursor, previous, selected = 0, [-1, -1, -1, '', ''], None
        for ordinal, entry in enumerate(entries):
            if cursor >= len(code):
                raise ValueError('source_map_exceeds_bytecode')
            width = 1 + (code[cursor] - 0x5f if 0x60 <= code[cursor] <= 0x7f else 0)
            if cursor + width > len(code):
                raise ValueError('truncated_push')
            fields = entry.split(':')
            if len(fields) > 5:
                raise ValueError('malformed_source_map')
            for i, field in enumerate(fields):
                if field:
                    if i < 3:
                        if not re.fullmatch(r'-?\d+', field):
                            raise ValueError('malformed_source_map')
                        previous[i] = int(field)
                    else:
                        if (i == 3 and field not in ('i', 'o', '-')) or (i == 4 and not re.fullmatch(r'\d+', field)):
                            raise ValueError('malformed_source_map')
                        previous[i] = field
            if cursor == pc:
                selected = previous[:3]
            elif cursor < pc < cursor + width:
                raise ValueError('pc_in_push_immediate')
            cursor += width
        if selected is None:
            raise ValueError('pc_unmapped_tail_or_out_of_bounds')
        start, length, source_id = selected
        generated_ids = {g['id'] for g in phase.get('generatedSources', [])}
        paths = [p for p, e in artifact['files'].items() if e['source_id'] == source_id]
        if source_id < 0 or source_id in generated_ids or len(paths) != 1:
            raise ValueError('source_id_unmapped_or_generated')
        path = paths[0]
        start_char, end_char = byte_range(files[path]['source'], start, length)
        return dict(status='mapped', reasons=[], file=path, snapshot_id=files[path]['snapshot_id'],
                    compilation_id=artifact['integrity_sha256'], start=start_char, end=end_char,
                    source_byte_range=dict(start=start, length=length), source_id=source_id, basis='compiler_source_map')
    except (ValueError, KeyError, TypeError) as error:
        return fail(str(error))
