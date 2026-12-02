"""Counterevidence for exact SWC-109 writes, never a contract safety verdict."""
from copy import deepcopy


def _pure(expression):
    if not isinstance(expression, dict):
        return False
    kind = expression.get('kind')
    if kind in ('symbol', 'builtin', 'literal'):
        return True
    if kind == 'member':
        return _pure(expression.get('base'))
    if kind == 'index':
        return _pure(expression.get('base')) and _pure(expression.get('index'))
    if kind == 'binary':
        values = expression.get('operands', [])
        return len(values) == 2 and all(_pure(value) for value in values)
    if kind == 'unary' and expression.get('operator') in ('!', '~', '+', '-'):
        return _pure(expression.get('operand'))
    if kind == 'type_conversion':
        return (expression.get('callee', {}).get('kind') == 'builtin'
                and len(expression.get('arguments', [])) == 1
                and _pure(expression['arguments'][0]))
    return False


def _write_root(operation):
    expression = operation.get('expression', {})
    operands = expression.get('operands', [])
    if (operation.get('kind') != 'operation' or operation.get('indexing_mode') != 'ast'
            or operation.get('operation') not in ('write', 'state_write')
            or expression.get('kind') != 'assignment' or len(operands) != 2
            or not _pure(operands[1]) or not _pure(operands[0])):
        return None
    target = operands[0]
    if target.get('kind') not in ('member', 'index'):
        return None
    while target.get('kind') in ('member', 'index'):
        target = target['base']
    return target if target.get('kind') == 'symbol' else None


def _state_path(expression):
    if not _pure(expression):
        return False
    while expression.get('kind') in ('member', 'index'):
        expression = expression['base']
    return expression.get('kind') == 'symbol' and expression.get('role') == 'state'


def _initialized_storage_relation(packet, candidate, facts, operation, root, metadata):
    entry = facts.get(operation.get('function_id'), {})
    if (packet.get('compiler', {}).get('status') != 'known'
            or entry.get('reference_binding_body') != 'straight_line_reference_assignments'):
        return False
    local = [f for f in facts.values() if f.get('function_id') == entry.get('id')]
    operations = [f for f in local if f.get('kind') == 'operation']
    if ([r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
            if r.get('function_id') == entry.get('id')] != [len(operations)]
            or any(f.get('kind') in ('guard', 'control_transfer', 'call_relation', 'library_summary') for f in local)
            or any(f.get('kind') == 'missing_fact' and entry.get('id') in f.get('related_ids', [])
                   for f in facts.values())):
        return False
    for other in operations:
        expression = other.get('expression', {})
        operands = expression.get('operands', [])
        if (other.get('indexing_mode') != 'ast' or other.get('control_path') != []
                or other.get('operation') not in ('write', 'state_write')
                or type(other.get('order')) is not int
                or expression.get('kind') != 'assignment' or len(operands) != 2
                or operands[0].get('kind') not in ('symbol', 'member', 'index')
                or not all(_pure(value) for value in operands)):
            return False
    # A compiler-canonicalized state lvalue cannot be an uninitialized local
    # storage reference. Keep this permission within the same complete body.
    if root.get('role') == 'state':
        return dict(relation='canonical_state_write', state_symbol_id=root['id'])
    reference = metadata.get('local_reference', {})
    if (reference.get('data_location') != 'storage'
            or reference.get('declaration_initializer_status') != 'present'):
        return False
    assignments = [other for other in operations
        if other['expression']['operands'][0].get('kind') == 'symbol'
        and other['expression']['operands'][0].get('id') == root.get('id')]
    if len(assignments) != 1:
        return False
    initial = assignments[0]
    expression = initial['expression']
    if not (initial['order'] < operation['order'] and expression.get('operator') == '='
            and expression['operands'][0].get('role') == 'local'
            and _state_path(expression['operands'][1])):
        return False
    return dict(relation='initialized_storage_reference_write', data_location='storage',
                reference_symbol_id=root['id'], initializer_operation_id=initial['id'],
                initializer_source_state_path=deepcopy(expression['operands'][1]),
                initializer_precedes_reported_write=True, reference_rebound=False)


def local_reference_relations(packet, candidate, facts, bound):
    """Describe the same checked bindings that permit counterevidence citations.

    The declaration initializer marker does not establish a current pointer
    value. Memory location, in contrast, excludes a persistent-storage lvalue
    for this exact compiler-bound reference even after a memory reassignment.
    """
    if (candidate.get('category') != 'SWC-109' or candidate.get('alignment') != 'aligned'
            or candidate.get('deferred_evidence_ids')):
        return []
    reports = [f for f in facts.values() if f.get('kind') == 'report']
    operations = bound['reported_operations']
    if (not operations or not reports
            or any(r.get('category') != 'SWC-109' or r.get('alignment') != 'aligned'
                   or not r.get('operation_ids')
                   or any(key not in facts or facts[key].get('kind') != 'operation'
                          for key in r['operation_ids']) for r in reports)):
        return []
    rows = packet.get('symbol_types', [])
    types = {row['id']: row for row in rows}
    if len(types) != len(rows):
        return []
    relations = []
    for key in operations:
        root = _write_root(facts[key])
        if root is None or root.get('role') not in ('local', 'referenced_symbol', 'state'):
            return []
        metadata = types.get(root.get('id'), {})
        reference = metadata.get('local_reference', {})
        if (metadata.get('type_basis') != 'compiler_ast' or 'types' in metadata
                or metadata.get('status') == 'ambiguous'):
            return []
        if root.get('role') == 'state':
            relation = _initialized_storage_relation(packet, candidate, facts, facts[key], root, metadata)
            if not relation:
                return []
        else:
            if (metadata.get('type_family') not in ('struct', 'array', 'bytes', 'string')
                    or reference.get('binding_basis') != 'compiler_ast'
                    or reference.get('declared_location') not in ('default', reference.get('data_location'))):
                return []
            if reference.get('data_location') == 'memory':
                relation = dict(relation='memory_reference_write', data_location='memory',
                                reference_symbol_id=root['id'])
            else:
                relation = _initialized_storage_relation(packet, candidate, facts, facts[key], root, metadata)
                if not relation:
                    return []
        relation.update(binding_basis='compiler_ast', function_id=facts[key]['function_id'],
                        reported_write_id=key,
                        reported_write_target=deepcopy(facts[key]['expression']['operands'][0]))
        relations.append(relation)
    return relations


def local_reference_counterevidence(packet, candidate, facts, bound):
    """Keep citation eligibility and rendered relations on one proof path."""
    return [row['reported_write_id'] for row in local_reference_relations(packet, candidate, facts, bound)]
