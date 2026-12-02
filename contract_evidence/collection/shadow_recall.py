"""Compiler-bound storage name collisions and deprecated Solidity operations."""
from bisect import bisect_right
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.compiler_diagnostic_witnesses import _Source, _diagnostic_category
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind


def _states(contract):
    members = contract.get('nodes', contract.get('children', []))
    return [node for node in members if _node_kind(node) == 'VariableDeclaration'
            and _attrs(node).get('stateVariable') and _attrs(node).get('name')
            and not _attrs(node).get('constant') and _attrs(node).get('mutability') != 'immutable']


def collect(raw, scope):
    """Use only the selected build. A pre-0.7 timestamp alias is explicitly a migration finding."""
    active = set(scope) & {'SWC-111', 'SWC-119'}
    artifact = raw.get('compiler_ast') or {}
    if not active or artifact.get('schema') != SCHEMA:
        return []
    try:
        primary, files = _source_files(raw)
    except ValueError:
        return []
    checked = validate_artifact(artifact, files, primary)
    if checked['status'] != 'matched' or checked['compiler']['status'] != 'known':
        return []
    version = checked['compiler']['version']
    units = {p: _Source(files[p]['source'], e['source_id']) for p, e in artifact['files'].items()}
    nodes = [(p, n) for p, wrapper in checked['files'].items() for n, _ in _ast_walk(wrapper['ast'])]
    declared = {n['id'] for _, n in nodes if type(n.get('id')) is int}
    contracts = {n['id']: (p, n) for p, n in nodes if _node_kind(n) == 'ContractDefinition'}
    witnesses = []

    def add(category, path, node, basis, observation, **details):
        unit = units[path]
        span = unit.span(node)
        if not span:
            return
        lo, hi = span
        line = bisect_right(unit.starts, lo)
        witnesses.append(dict(category=category, file=path, line=line, quote=unit.lines[line-1].removesuffix('\r'),
            basis=basis, observation=observation, snapshot_id=files[path]['snapshot_id'],
            compilation_id=artifact['integrity_sha256'], source_byte_range=dict(start=lo, length=hi-lo), **details))

    if 'SWC-119' in active:
        for path, contract in contracts.values():
            ancestry = _attrs(contract).get('linearizedBaseContracts', [])
            if not ancestry or ancestry[0] != contract['id'] or any(a not in contracts for a in ancestry):
                continue
            for state in _states(contract):
                name = _attrs(state)['name']
                for ancestor_id in ancestry[1:]:
                    base_path, base = contracts[ancestor_id]
                    previous = next((v for v in _states(base) if _attrs(v).get('visibility') == 'private'
                                     and _attrs(v)['name'] == name), None)
                    if previous and units[base_path].span(previous):
                        add('SWC-119', path, state, 'solc:private_ancestor_state_redeclaration',
                            f'{_attrs(contract)["name"]}.{name} and private {_attrs(base)["name"]}.{name} '
                            'are distinct stored variables on the same inheritance path. '
                            'The base declaration is private to its declaring contract.',
                            declaration_ast_id=state['id'], ancestor_declaration_ast_id=previous['id'],
                            ancestor_file=base_path)
                        break

    if 'SWC-111' in active:
        warnings = {}
        for warning in artifact.get('diagnostics', []):
            message = warning.get('message', '')
            if warning.get('severity') == 'warning' and _diagnostic_category(message) == 'SWC-111':
                location = warning.get('sourceLocation', {})
                warnings[location.get('file'), location.get('start'), location.get('end')] = message
        for path, node in nodes:
            kind, fields = _node_kind(node), _attrs(node)
            if kind not in ('Identifier', 'MemberAccess', 'Throw'):
                continue
            unit = units[path]
            span = unit.span(node)
            if not span:
                continue
            reference = fields.get('referencedDeclaration')
            if reference in declared:
                continue
            name = 'throw' if kind == 'Throw' else fields.get('memberName', fields.get('name', fields.get('value')))
            warning = warnings.get((path, *span))
            if warning and isinstance(name, str):
                label = re.match(r"""^["'`]([^"'`]+)["'`] """, warning)
                if label and label[1].split('.')[-1] == name:
                    add('SWC-111', path, node, 'solc:diagnostic', warning, operation_ast_id=node['id'])
            if (kind == 'Identifier' and name == 'now' and type(reference) is int and version[:2] < [0, 7]
                    and node.get('typeDescriptions', {}).get('typeIdentifier') == 't_uint256'
                    and unit.data[span[0]:span[1]] == b'now'):
                selected = '.'.join(map(str, version))
                add('SWC-111', path, node, 'solc:builtin_now_migration',
                    f'Solidity {selected} binds now to the builtin block timestamp. '
                    'Migration to Solidity 0.7 requires block.timestamp in its place.',
                    operation_ast_id=node['id'], builtin_reference=reference)
    return sorted(witnesses, key=lambda w: (w['category'], w['file'], w['source_byte_range']['start']))
