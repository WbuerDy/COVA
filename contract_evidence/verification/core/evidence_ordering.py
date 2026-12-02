"""Candidate-scoped transaction dependency frames, never execution proofs.

Compiler-bound direct accesses justify making a related entry's guards available
for assessment. They do not prove entry reachability, storage-slot aliasing,
feasible transaction reorderings, harmful loss, or effective protection.
"""
from contract_evidence.evidence.model.evidence_groups import references
from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.evidence.model.evidence_packet import _Projection


def _bound_uses(facts, relation, kind):
    uses = []
    for use in relation.get(kind, []):
        function = facts.get(use['function_id'], {})
        if (function.get('function_kind') not in ('function', 'fallback', 'receive')
                or function.get('visibility') not in ('public', 'external', 'unknown')):
            continue
        orders = set()
        for access in use.get('accesses', []):
            if access.get('binding_basis') != 'compiler_ast' or access.get('access_basis') != 'direct_syntax':
                continue
            if access.get('order') not in use.get('orders', []):
                continue
            # A read is an AST child of its containing expression, so its
            # source-order index need not equal the outer operation's index.
            # This is only retained-inventory corroboration, not dominance.
            if any(f.get('kind') == 'operation' and f.get('indexing_mode') == 'ast'
                   and f.get('function_id') == function['id'] and f.get('order', 0) <= access['order']
                   and relation['state_id'] in references(f.get('expression', {}))
                   and (kind != 'writers' or (f.get('operation') == 'state_write'
                        and relation['state_id'] in _Projection.written_symbols(f.get('expression', {}))))
                   for f in facts.values()):
                orders.add(access['order'])
        if orders:
            uses.append(dict(function_id=function['id'], orders=sorted(orders)))
    return uses


def ordering_context(packet, candidate):
    if candidate['category'] != 'SWC-114':
        return {}
    facts = {f['id']: f for f in _facts(packet, candidate)}
    roots = {facts[o]['function_id'] for f in facts.values() if f['kind'] == 'report'
             for o in f.get('operation_ids', []) if o in facts}
    relations = []
    functions = set()
    for relation in facts.values():
        if relation['kind'] != 'state_relation':
            continue
        readers = _bound_uses(facts, relation, 'readers')
        writers = _bound_uses(facts, relation, 'writers')
        related = {u['function_id'] for u in readers + writers}
        if not writers or not roots.intersection(related) or (not readers and len(related) < 2):
            continue
        relations.append(dict(relation_id=relation['id'], state_id=relation['state_id'],
                              readers=readers, writers=writers))
        functions.update(related)
    if not relations:
        return {}
    frames = []
    for fid in sorted(functions):
        local = sorted((f for f in facts.values() if f.get('function_id') == fid),
                       key=lambda f: (f.get('order', 0), f['id']))
        visibility = facts[fid]['visibility']
        frames.append(dict(function_id=fid, visibility=visibility,
            entry_eligibility=('unverified' if visibility == 'unknown' else 'declared_external_entry'),
            operation_ids=[f['id'] for f in local if f['kind'] == 'operation'],
            guard_ids=[f['id'] for f in local if f['kind'] == 'guard'],
            control_transfer_ids=[f['id'] for f in local if f['kind'] == 'control_transfer'],
            call_relation_ids=[f['id'] for f in local if f['kind'] == 'call_relation'],
            interaction_ids=[f['id'] for f in local if f.get('operation') in ('external_call', 'destruction')],
            write_ids=[f['id'] for f in local if f.get('operation') == 'state_write']))
    complete = (not candidate.get('deferred_evidence_ids')
                and not any(f['kind'] == 'missing_fact' for f in facts.values())
                and not packet.get('coverage', {}).get('omitted_context_operation_count', 0)
                and not packet.get('coverage', {}).get('omitted_context_function_count', 0))
    return dict(scope='retained_candidate_dependencies_only', candidate_context_complete=complete,
        state_relations=relations, functions=frames,
        interpretation=(
            'These are possible transaction dependencies from retained direct compiler-bound accesses, not a loss proof. '
            'Inspect the referenced expressions, guard polarity, receivers and state writes in each function. '
            'Compare A;B and B;A from the same state using independently feasible transactions; include a transaction '
            'that reverts and rolls back in one ordering. Check entry access and sender/nonce constraints separately. '
            'A shared mapping or array symbol does not prove the same slot. Compare payments together with remaining '
            'entitlements; a different payment alone is not unauthorized loss. A callback within one transaction and '
            'constructor initialization are not a second independently reorderable transaction. Source order is not '
            'dominance. Missing dependencies and omitted context are not proof of safety.'))
