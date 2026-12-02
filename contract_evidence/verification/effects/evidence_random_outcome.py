"""Candidate-local possible dependencies, never randomness or exploit verdicts.

Bound compiler expression occurrences and reaching definitions only. Unsupported
calls/aggregate bridges and paths longer than eight facts remain explicit gaps.
The model must still assess actual random use and applicable protection.
"""
import re

import jsonschema

from contract_evidence.common.trees import walk_dicts as _walk
from contract_evidence.verification.effects.evidence_loss import _key
from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression

POLICY = 'local_random_outcome_v1'
_ENVIRONMENT = frozenset(('block_number', 'block_timestamp', 'block_difficulty',
                         'block_prevrandao', 'block_coinbase', 'block_gaslimit'))
_HASHES = frozenset(('blockhash', 'keccak256', 'sha256', 'sha3'))


def check_policy(assessment_policy):
    if assessment_policy not in (None, POLICY):
        raise ValueError('Unknown assessment policy')


def _compatible(left, right):
    branches = {p['guard_id']: p['branch'] for p in left}
    return all(branches.get(p['guard_id'], p['branch']) == p['branch'] for p in right)


def _root(fact):
    expr = fact.get('expression', {})
    if fact.get('kind') == 'guard':
        return fact.get('condition', {})
    if fact.get('effect') == 'function_return':
        return expr
    if expr.get('kind') == 'assignment' and len(expr.get('operands', [])) == 2:
        return expr['operands'][1]
    return None


def _overwritten_state_outcome(outcome, local):
    """Discard only an exact scalar write overwritten before normal exit.

    Earlier payments/returns/copies are evaluated as their own outcomes. Opaque
    exposure, modifiers, loops and unknown control prevent this narrow discard.
    """
    expr = outcome.get('expression', {}); args = expr.get('operands', [])
    if (outcome.get('operation') != 'state_write' or expr.get('kind') != 'assignment'
            or expr.get('operator') != '=' or len(args) != 2
            or args[0].get('kind') != 'symbol' or args[0].get('role') != 'state'
            or expr.get('type_family') not in ('unsigned_integer', 'signed_integer', 'boolean', 'address')):
        return False
    if any(f.get('guard_kind') in ('modifier_application', 'for', 'while', 'do_while')
           or _unknown_expression(f.get('condition', {})) for f in local):
        return False
    # require/assert can consume the seed (or an alias) and control later
    # effects even though they do not write storage. Preserve that opportunity.
    pure = {'revert', 'blockhash', 'keccak256', 'sha256',
            'sha3', 'ripemd160', 'ecrecover', 'addmod', 'mulmod', 'gasleft'}
    for later in local:
        change = later.get('expression', {}); values = change.get('operands', [])
        if (later.get('kind') != 'operation' or later.get('indexing_mode') != 'ast'
                or type(later.get('order')) is not int or later['order'] <= outcome['order']
                or later.get('control_path') != [] or change.get('kind') != 'assignment'
                or change.get('operator') != '=' or len(values) != 2 or values[0] != args[0]
                or values[1].get('kind') != 'literal'):
            continue
        between = [f for f in local if type(f.get('order')) is int
                   and outcome['order'] <= f['order'] < later['order']]
        if any(f.get('kind') == 'control_transfer' or f.get('effect') == 'function_return' for f in between):
            continue
        opaque = False
        for fact in between:
            for node in _walk(fact.get('expression', fact.get('condition', {}))):
                callee = node.get('callee', {})
                if node.get('kind') == 'call' and (callee.get('kind') != 'builtin' or callee.get('role') not in pure):
                    opaque = True
        if not opaque:
            return True
    return False


def policy(packet, candidate):
    if candidate['category'] != 'SWC-120':
        return None
    if 'evidence_sets' in packet or candidate.get('evidence_set_ids'):
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        packet = expand_packet(packet)
        candidate = next(c for c in packet['candidates'] if c['id'] == candidate['id'])
    facts = {f['id']: f for f in _facts(packet, candidate)}
    reported = {oid for f in facts.values() if f.get('kind') == 'report'
                and f.get('category') == 'SWC-120' for oid in f.get('operation_ids', [])}
    sources = []
    for sid in sorted(reported & facts.keys()):
        f = facts[sid]; expr = f.get('expression', {})
        if f.get('kind') != 'operation' or f.get('indexing_mode') != 'ast':
            continue
        if (expr.get('kind') == 'builtin' and expr.get('role') in _ENVIRONMENT | {'blockhash'}
                or expr.get('kind') == 'call' and expr.get('callee') == dict(kind='builtin', role='blockhash')):
            sources.append(sid)
    gaps = set(); cases = []
    if candidate.get('deferred_evidence_ids'):
        gaps.add('deferred_candidate_context')
    for sid in sources:
        source = facts[sid]; function = source.get('function_id')
        local = [f for f in facts.values() if f.get('function_id') == function]
        operations = [f for f in local if f.get('kind') == 'operation']
        inventory = [r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
                     if r.get('function_id') == function]
        if (inventory != [len(operations)] or any(type(f.get('order')) is not int
                or (f.get('indexing_mode') != 'ast' and f.get('operation') not in ('environment','arithmetic')
                    and not any(other.get('indexing_mode') == 'ast' and other.get('order') == f.get('order')
                        and other.get('expression') == f.get('expression') for other in operations))
                or _unknown_expression(f.get('expression')) for f in operations)):
            gaps.add('incomplete_local_operations'); continue
        source_expr = source.get('expression', {})
        seed_ids = [sid]
        if source_expr == dict(kind='builtin', role='blockhash'):
            calls = [f for f in operations if f.get('order') == source.get('order')
                     and f.get('control_path') == source.get('control_path')
                     and f.get('expression', {}).get('callee') == source_expr]
            if len(calls) != 1:
                gaps.add('unbound_native_source'); continue
            source_expr = calls[0]['expression']; seed_ids.append(calls[0]['id'])
        if source_expr.get('kind') == 'call':
            matches = [f for f in operations if f.get('expression') == source_expr
                       and f.get('control_path') == source.get('control_path')]
            if len(matches) != 1:
                gaps.add('ambiguous_native_occurrence'); continue
        # AST preorder places an assignment/return before its nested read. Bind
        # to the closest containing root, never every same-name expression.
        roots = [f for f in local if _root(f) is not None and source_expr in list(_walk(_root(f)))
                 and f.get('control_path') == source.get('control_path')
                 and f.get('order', -1) <= source.get('order', -1)]
        if not roots:
            gaps.add('no_local_outcome_binding'); continue
        order = max(f['order'] for f in roots)
        roots = [f for f in roots if f['order'] == order]
        if len(roots) != 1:
            gaps.add('ambiguous_source_container'); continue
        # A preceding expression with the same builtin is not containment.
        # All matching compiler reads attributed to this container must fit
        # its actual expression occurrences; extra standalone reads make the
        # attribution ambiguous. Reject the container instead of borrowing it.
        later_roots = [f['order'] for f in local if _root(f) is not None
                       and f.get('control_path') == source.get('control_path')
                       and source_expr in list(_walk(_root(f))) and f.get('order', -1) > order]
        end = min(later_roots) if later_roots else float('inf')
        occurrences = [f for f in operations if f.get('indexing_mode') == 'ast'
                       and f.get('expression') == source_expr
                       and f.get('control_path') == source.get('control_path')
                       and order <= f['order'] < end]
        expression_count = sum(node == source_expr for node in _walk(_root(roots[0])))
        if len(occurrences) != expression_count:
            gaps.add('ambiguous_source_container'); continue
        anchor = roots[0]['id']
        writes = [(f['expression']['operands'][0], f) for f in operations
                  if f.get('expression', {}).get('kind') == 'assignment'
                  and len(f['expression'].get('operands', [])) == 2]
        replacements = [(_key(lhs), f) for lhs, f in writes
                        if f['expression'].get('operator') == '=']
        replacements.extend((_key(f['expression'].get('operand')), f) for f in operations
                            if f.get('expression', {}).get('kind') == 'unary'
                            and f['expression'].get('operator') == 'delete')
        def bounded(trace):
            if trace is None:
                return None
            trace = tuple(dict.fromkeys(trace))
            if len(trace) > 8:
                gaps.add('dependency_exceeds_eight_facts'); return None
            return trace
        def best(traces):
            valid = [t for t in traces if t is not None]
            return min(valid, key=lambda t: (len(t), t)) if valid else None
        def dependency(expr, use, path, visiting):
            if not isinstance(expr, dict):
                return None
            kind = expr.get('kind')
            if kind in ('unknown_expression', 'unknown', 'assignment'):
                gaps.add('unsupported_expression'); return None
            # Arguments of arbitrary calls are not their return values.
            if kind == 'call' and expr.get('callee', {}).get('role') not in _HASHES:
                gaps.add('unmodeled_call_return'); return None
            if kind == 'call' and expr.get('callee', {}).get('kind') != 'builtin':
                gaps.add('unmodeled_call_return'); return None
            if use['id'] == anchor and expr == source_expr:
                return tuple(seed_ids)
            key = _key(expr)
            if kind in ('member', 'index'):
                # Stable symbol IDs do not establish stable index values or
                # nonaliasing memory/storage cells. Keep these bridges unknown.
                gaps.add('dynamic_cell_binding' if kind == 'index' else 'aggregate_cell_binding')
                return None
            traces = []
            if key is not None and kind == 'symbol':
                for lhs, origin in writes:
                    if (_key(lhs) != key or origin['order'] >= use['order']
                            or not _compatible(origin.get('control_path', []), path)):
                        continue
                    context = path + [p for p in origin.get('control_path', []) if p not in path]
                    replaced = [write for other, write in replacements if other == key
                                and origin['order'] < write['order'] < use['order']
                                and _compatible(write.get('control_path', []), context)]
                    if replaced:
                        # A conditional replacement may kill the source. Without
                        # a path proof of noninterference the bridge is unknown.
                        gaps.add('intervening_replacement'); continue
                    if origin['id'] in visiting:
                        continue
                    trace = expression(origin, context, visiting | {origin['id']})
                    if trace is not None:
                        traces.append(bounded(trace + (origin['id'],)))
                return best(traces)
            children = []
            if kind == 'binary':
                children = expr.get('operands', [])
            elif kind == 'unary' and expr.get('operator') != 'delete':
                children = [expr.get('operand')]
            elif kind in ('call', 'type_conversion'):
                children = expr.get('arguments', [])
            elif kind == 'tuple':
                children = expr.get('operands', []) if len(expr.get('operands', [])) == 1 else []
            elif kind not in ('literal', 'builtin'):
                gaps.add('unsupported_expression')
            return best(dependency(child, use, path, visiting) for child in children)
        def controlled(use, path, visiting):
            traces = []
            for branch in path:
                guard = facts.get(branch['guard_id'], {})
                if guard.get('function_id') != function or guard.get('kind') != 'guard' or guard['id'] in visiting:
                    continue
                trace = dependency(guard.get('condition'), guard, path, visiting | {guard['id']})
                if trace is not None:
                    traces.append(bounded(trace + (guard['id'],)))
            return best(traces)
        def expression(use, path, visiting):
            return best((dependency(_root(use), use, path, visiting), controlled(use, path, visiting)))
        for outcome in local:
            returned = outcome.get('effect') == 'function_return' and bool(outcome.get('expression'))
            effect = outcome.get('operation') == 'state_write'
            if effect and _overwritten_state_outcome(outcome, local):
                gaps.add('state_outcome_overwritten_before_exit')
                continue
            # A controlled native transfer counts without guessing call target
            # semantics. Arbitrary external/log calls are not random outcomes.
            expr = outcome.get('expression', {}); callee = expr.get('callee', {})
            native = (outcome.get('operation') == 'external_call' and callee.get('kind') == 'member'
                      and callee.get('role') in ('send', 'transfer'))
            if not (returned or effect or native):
                continue
            path = outcome.get('control_path', [])
            if not _compatible(source.get('control_path', []), path):
                continue
            data = dependency(_root(outcome), outcome, path, {outcome['id']}) if returned or effect else None
            control = controlled(outcome, path, {outcome['id']})
            trace = data if data is not None else control
            trace = bounded(trace + (outcome['id'],)) if trace is not None else None
            if trace is None:
                continue
            cases.append(dict(source_id=sid, outcome_id=outcome['id'],
                outcome_kind=('returned_random_value' if returned else 'random_state_value') if data is not None else 'random_decision',
                dependency_ids=list(trace)))
    from contract_evidence.verification.effects.evidence_persistent_randomness import persistent_cases
    cases.extend(persistent_cases(packet, candidate, facts, cases))
    if not cases:
        gaps.add('no_local_outcome_binding')
    return dict(source_ids=sources, cases=sorted(cases, key=lambda c:(c['source_id'],c['outcome_id'],c['outcome_kind'])),
                unresolved_scope=sorted(gaps), scope='local_and_persistent_possible_dependency')


def claim_schema(bound, risk):
    from contract_evidence.evidence.runtime.evidence_inference import _object, REASON_PATTERN
    if risk != 'met':
        return _object(dict(mechanism=dict(type='string', enum=['unestablished'])))
    if not bound['cases']:
        return None
    cases = []
    for case in bound['cases']:
        fields = {k: dict(type='string', enum=[case[k]]) for k in ('source_id','outcome_id','outcome_kind')}
        ids = case['dependency_ids']
        fields.update(mechanism=dict(type='string', enum=['local_random_outcome']),
            dependency_ids=dict(type='array', minItems=len(ids), maxItems=len(ids), items=False,
                prefixItems=[dict(type='string', enum=[i]) for i in ids]),
            outcome_observation=dict(type='string', pattern=REASON_PATTERN.replace('48','80'),
                description='Describe the local random generation/use; a possible dependency alone is not random use.'))
        cases.append(_object(fields))
    return dict(anyOf=cases)


def validate(packet, candidate, review):
    bound = policy(packet, candidate)
    if bound is None:
        if 'randomness_claim' in review:
            raise ValueError('randomness_claim_without_binding')
        return
    schema = claim_schema(bound, review.get('risk_status'))
    if schema is None or not jsonschema.Draft202012Validator(schema).is_valid(review.get('randomness_claim')):
        raise ValueError('randomness_claim_binding')
    if review.get('risk_status') == 'met':
        from contract_evidence.evidence.runtime.evidence_inference import REASON_PATTERN
        if not re.fullmatch(REASON_PATTERN.replace('48','80'), review['randomness_claim']['outcome_observation']):
            raise ValueError('randomness_claim_binding')


def output_reserve(packet):
    longest = max((len(f['id']) for f in packet['evidence']), default=3)
    return 384 + 14 * (longest + 3) if any(c['category'] == 'SWC-120' for c in packet['candidates']) else 0
