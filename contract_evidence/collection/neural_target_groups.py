"""Sealed source-owned atomic diversity groups, separate from frozen queries.

The unchanged atomic policy supplies boundaries. Group identity deliberately
omits the selected operation; grouping never supplies a dependency or a vote.
"""
import copy

from contract_evidence.common.schema import digest, seal_artifact, source_digest
from contract_evidence.learning.neural_anchor_schema import CONTEXT_KINDS, _whitelist
from contract_evidence.source.alignment_scopes import function_owner_id, verified_ast_context
from contract_evidence.source.atomic_spans import atomic_statement_spans, policy_metadata

_BOUNDARY_KEYS = ('boundary_ast_id', 'boundary_kind', 'start', 'end', 'function_ast_id',
                  'file', 'snapshot_id', 'quote_sha256')


def canonical_target_group_id(boundary, policy=None):
    """Canonical boundary identity independent of origin AST and model category."""
    proof = {key: boundary[key] for key in _BOUNDARY_KEYS}
    return 'atomic-group:' + digest(dict(boundary=proof, policy=policy or policy_metadata()))


def _source_groups(source, index, file_path):
    context = verified_ast_context(index, source=source, snapshot_id=source_digest(source))
    anchors = [dict(id='ast:' + str(ident), ast_id=ident, file=file_path,
                    snapshot_id=context['snapshot_id'], start=node['start'], end=node['end'],
                    kind=node['kind'], function_ast_id=function_owner_id(node, context['nodes']))
               for ident, node in sorted(context['nodes'].items())]
    atomic = atomic_statement_spans(index, file_path, anchors)
    boundaries = {s['origin_ast_id']: {key:s[key] for key in _BOUNDARY_KEYS} for s in atomic['spans']}
    unavailable = {u['origin_ast_id']:u['reason'] for u in atomic['unavailable']}
    nodes = {}
    for anchor in anchors:
        ident = anchor['ast_id']
        binding = dict(ast_node_id=ident, file=file_path, snapshot_id=context['snapshot_id'],
                       start=anchor['start'], end=anchor['end'], kind=anchor['kind'],
                       function_ast_id=anchor['function_ast_id'])
        boundary = boundaries.get(ident)
        reason = ('context_only' if anchor['kind'] in CONTEXT_KINDS else
                  unavailable.get(ident) if boundary is None else None)
        eligible = boundary is not None and reason is None
        nodes[str(ident)] = dict(eligible=eligible,
            group_id=canonical_target_group_id(boundary) if eligible else None,
            reason=reason, source_ast_binding=binding, boundary=boundary if eligible else None)
    return context, nodes


def source_target_groups(*, source, index, file_path='contract.sol'):
    """Group actual normalized compiler nodes for external source-only supervision.

    No report, annotation or category is accepted by this interface. Every AST
    node remains present, with an explicit reason where atomic credit is absent.
    """
    return copy.deepcopy(_source_groups(source, index, file_path)[1])


def _for_query(query, *, source, index, coordinate_mode, prepared=None):
    if coordinate_mode not in {'auto', 'char', 'byte'}:
        raise ValueError('unsupported coordinate mode')
    _, ids = _whitelist(query)
    if query.get('snapshot_id') != source_digest(source):
        raise ValueError('query source snapshot mismatch')
    path = query.get('file')
    if not isinstance(path, str) or not path:
        raise ValueError('query file identity required')
    context, all_nodes = prepared or _source_groups(source, index, path)
    possible = {'char', 'byte'}
    for ident in ids:
        entry = all_nodes.get(str(ident))
        if entry is None:
            raise ValueError('query AST not in verified compiler source')
        binding, actual = query['bindings'][str(ident)], entry['source_ast_binding']
        if any(binding.get(key) != actual[key] for key in ('file', 'snapshot_id', 'kind', 'function_ast_id')):
            raise ValueError('query AST owner/source identity mismatch')
        raw = context['raw'][ident]
        offset, length, _ = map(int, raw['src'].split(':'))
        span = binding['start'], binding['end']
        modes = set()
        if span == (actual['start'], actual['end']):
            modes.add('char')
        if span == (offset, offset + length):
            modes.add('byte')
        possible &= modes
    if not possible or coordinate_mode != 'auto' and coordinate_mode not in possible:
        raise ValueError('query coordinate interpretation mismatch or mixed modes')
    mode = ('equivalent' if possible == {'char', 'byte'} else next(iter(possible)))
    nodes = {str(ident):copy.deepcopy(all_nodes[str(ident)]) for ident in ids}
    # Public context hints may only make a source-supported operation ineligible.
    for public in query['allowed_nodes']:
        if public['context_only']:
            nodes[str(public['ast_node_id'])].update(eligible=False, group_id=None,
                                                    reason='context_only', boundary=None)
    return seal_artifact(dict(schema='neural-target-groups-v1', query_id=query['id'],
        query_sha256=query['query_sha256'], file=path, snapshot_id=context['snapshot_id'],
        coordinate_mode=mode, compiler_binding_sha256=digest(index['compiler_ast']),
        policy=policy_metadata(), nodes=nodes))


def target_groups_for_query(query, *, source, index, coordinate_mode='auto'):
    """Verify complete query membership before deriving extra-proposal groups.

    Byte and character interpretations must each agree with actual compiler
    spans across the whole whitelist. A mixed/ambiguous binding fails closed.
    """
    return _for_query(query, source=source, index=index, coordinate_mode=coordinate_mode)


def build_neural_target_sidecar(record, aligned, queries):
    """Independently validate source inputs and seal an additive query sidecar."""
    from .neural_candidates import _source_check
    _source_check(record, aligned)
    prepared, values, errors = {}, {}, []
    for query in queries:
        ident = query.get('id') if isinstance(query, dict) else None
        try:
            if not isinstance(ident, str) or ident in values:
                raise ValueError('duplicate or invalid query identity')
            path = query['file']; file = aligned['files'][path]
            if path not in prepared:
                prepared[path] = _source_groups(file['source'], file['index'], path)
            values[ident] = _for_query(query, source=file['source'], index=file['index'],
                                      coordinate_mode='auto', prepared=prepared[path])
        except (ValueError, TypeError, KeyError) as error:
            errors.append(dict(query_id=ident, reason=str(error)))
    audit = dict(query_count=len(values), requested_query_count=len(queries), errors=errors,
                 eligible_node_count=sum(n['eligible'] for q in values.values() for n in q['nodes'].values()),
                 ineligible_node_count=sum(not n['eligible'] for q in values.values() for n in q['nodes'].values()))
    return seal_artifact(dict(schema='neural-target-sidecar-v1', queries=values, audit=audit))
