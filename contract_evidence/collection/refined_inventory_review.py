"""Operation-level evidence for localization after access/availability families are selected."""
from collections import defaultdict

from contract_evidence.source.alignment_scopes import verified_ast_context

from .general_authority_review import compiler_builtin, general_authority_sites
from .general_impact_review import _Impact, _params, _type
from .progress_operations import _meaningful_comparison
from .review_evidence import relation_review_chains, source_review_chains
from .static_authority_locations import authority_location_evidence
from .static_authority_review import authority_review_chains
from .static_availability_review import one_hop_availability_chains
from .static_stage1_candidates import _chain


_FAMILIES = {'access_control', 'denial_of_service'}
_UNSPECIFIC_WRITES = {'caller_indexed_storage', 'reachable_storage_write'}


def _lines(impact, path):
    """Use direct ABI statements only. Other generators handle explicit one-hop paths."""
    entry, owner, call = path
    if call or entry.get('modifiers') or owner.get('modifiers'):
        return ()
    return [s for s in owner['body']['statements'] if s['id'] not in impact.dead]


def _writers(impact, paths):
    """Bind a direct replacement of the exact state declaration to an entry argument or phase literal."""
    view = impact.view
    writers = defaultdict(list)
    for path, statements in paths:
        entry = path[0]
        params = {p['id'] for p in _params(entry) if not impact.numeric.mutations.get(p['id'])}
        for pos, statement in enumerate(statements):
            write = statement.get('expression') or {}
            lhs, rhs = write.get('leftHandSide') or {}, write.get('rightHandSide') or {}
            slot = view.ref(lhs)
            if write.get('operator') != '=' or not view.state(slot):
                continue
            initial = impact.phase_value(rhs)
            if initial is None and view.ref(rhs) not in params:
                continue
            # A later call/branch or another write could undo this replacement on exit.
            if any(s.get('nodeType') != 'ExpressionStatement' or not impact.simple_effect(s['expression'])
                   or view.external(s['expression']) or any(n.get('nodeType') == 'FunctionCall'
                   or view.writable(n) == slot for n in view.tree(s)) for s in statements[pos + 1:]):
                continue
            writers[entry['scope'], slot].append((entry, write, initial))
    return writers


def _required_call(impact, stmt):
    call = stmt.get('expression') or {}
    if (stmt.get('nodeType') == 'ExpressionStatement' and
            compiler_builtin(call, {'require', 'assert'}, impact.raw) and call.get('arguments')):
        return call
    return {}


def _external_status(impact, cond, previous):
    """A boolean result must be required directly or as the immediately preceding binding."""
    view = impact.view
    if cond.get('nodeType') == 'Identifier':
        decls = previous.get('declarations') or []
        if (previous.get('nodeType') != 'VariableDeclarationStatement' or not decls or not decls[0]
                or decls[0]['id'] != view.ref(cond) or _type(decls[0]) != 't_bool'):
            return
        value = previous.get('initialValue') or {}
    else:
        value = cond
        if _type(value) != 't_bool':
            return
    external = view.external(value)
    if external and external['role'] in {'typed_read', 'typed_effect', 'call', 'staticcall', 'send'}:
        return view.ref(external['receiver']), value


def _state_gate(impact, guard, entry):
    """Identify one direct phase or a nontrivial scalar bound, without looking through disjunctions."""
    cond = guard['arguments'][0]
    phase = impact.phase(cond)
    if phase:
        return phase
    if (cond.get('operator') not in ('<','<=','>','>=','==','!=') or cond.get('function')
            or not _meaningful_comparison(cond)):
        return
    view = impact.view
    left, right = cond['leftExpression'], cond['rightExpression']
    for a, b in ((left, right), (right, left)):
        slot = view.ref(a)
        if (view.state(slot) and _type(a).startswith(('t_int', 't_uint')) and
                (b.get('kind') == 'number' or view.ref(b) in {p['id'] for p in _params(entry)})):
            return slot, None, None


def _guard_relations(impact, entry, stmts, pos, guard):
    phase = _state_gate(impact, guard, entry)
    if phase:
        yield phase, 'cross_entry_state_gate_core_effect', [('dominating_required_guard', guard)]
    cond = guard['arguments'][0]
    status = _external_status(impact, cond, stmts[pos-1] if pos else {})
    if not status:
        return
    receiver, external = status
    links = [('external_result_required', guard), ('checked_external_status', external)]
    if impact.view.state(receiver):
        yield (receiver, None, None), 'cross_entry_required_external_status', links
    # The phase gate can immediately precede the result binding/check. Both must
    # pass on this straight-line path before the same persistent operation.
    previous = pos - (2 if cond.get('nodeType') == 'Identifier' else 1)
    if previous >= 0:
        prior = _required_call(impact, stmts[previous])
        phase = _state_gate(impact, prior, entry) if prior else None
        if phase:
            yield phase, 'cross_entry_state_gate_core_effect', [('dominating_required_guard', prior), *links]


def _joined_progress(impact, known):
    view = impact.view
    # Reorient the full v8 loop relation at the actual effect. Keep the exact writer and
    # condition, including validated helper calls; no lookup by shared names or lines.
    for row in known:
        if row['rule'] != 'cross_entry_dynamic_array_work':
            continue
        roles = {p['role']: p for p in row['related']}
        effect = roles['loop_effect']
        links = [dict(roles['array_growth']), dict(view.point(impact.raw[row['ast_id']]), role='loop_bound')]
        links.extend(p for p in row['related'] if p['role'] not in {'array_growth', 'loop_effect'})
        yield dict(row, **{k: v for k, v in effect.items() if k != 'role'},
                   rule='cross_entry_collection_growth_loop_effect', related=links, related_evidence=links,
                   impact_tier=0)

    paths = [(p, stmts) for p in impact.paths if (stmts := _lines(impact, p))]
    writers = _writers(impact, paths)
    for path, stmts in paths:
        entry = path[0]
        for pos, (statement, following) in enumerate(zip(stmts, stmts[1:])):
            guard = _required_call(impact, statement)
            effect = following.get('expression') or {}
            if (not guard or following.get('nodeType') != 'ExpressionStatement' or
                    not impact.simple_effect(effect)):
                continue
            for (slot, expected, equal), rule, dependencies in _guard_relations(impact, entry, stmts, pos, guard):
                text = ('A distinct entry writes the state checked by a dominating requirement on this '
                        'operation. Duration and recovery require review.')
                if rule == 'cross_entry_required_external_status':
                    text = ('A distinct entry can replace this stored service. The operation follows a required '
                            'successful boolean response from that exact receiver.')
                for writer, write, value in writers[entry['scope'], slot]:
                    if writer['id'] == entry['id'] or (equal is not None and value is not None and
                                                       (value == expected) == equal):
                        continue
                    links = [('other_entry_state_write', write), *dependencies]
                    yield impact.row(path, 'denial_of_service', rule, effect, links, .82, text,
                                     state_declaration_id=slot, writer_entry_ast_id=writer['id'], impact_tier=1)


def refined_inventory_sites(index, ctx, path):
    """Return distinct bound chains before family/operation budgeting. None can nominate a family."""
    if not ctx:
        return []
    if not isinstance(path, str) or not path or verified_ast_context(index) != ctx:
        raise ValueError('Refined evidence inventory requires the verified source and compilation context')
    if ctx['root'].get('nodeType') != 'SourceUnit':
        return []
    # Older generators walk raw control flow and then bind normalized parents; a missing
    # statement cannot safely be interpreted as absence of a check or a state transition.
    for ident in ctx['raw'].keys() - ctx['nodes'].keys():
        node = ctx['raw'][ident]
        if not (node.get('nodeType') == 'ParameterList' and node.get('parameters') == []
                and node.get('src', '').split(':')[1:2] == ['0']):
            return []

    impact = _Impact(index, ctx, path)
    known = [r for r in impact.availability() if r]
    old_source = (dict(row, rank=rank) for rank, row in
                  source_review_chains(index, ctx, path, localize_policies=True, retrieve_operations=True))
    groups = (
        ('principal_effect', general_authority_sites(index, ctx, path)),
        ('joined_progress', _joined_progress(impact, known)),
        ('impact', known),
        ('source_review', old_source),
        ('entry_relation', relation_review_chains(index, ctx, path)),
        ('authority_effect', authority_review_chains(index, ctx, path)),
        ('authority_location', authority_location_evidence(index, ctx, path)),
        ('availability_helper', one_hop_availability_chains(index, ctx, path)),
    )
    rows = {}
    for origin, records in groups:
        for row in records:
            family = row.get('family') or row.get('category')
            if family not in _FAMILIES or row['rule'] in _UNSPECIFIC_WRITES:
                continue
            point = _chain(row, ctx, index['source'])
            links = point['related_evidence']
            if not point['concrete'] or not links:
                continue
            key = (family, row['rule'], row.get('entry_ast_id'), point['ast_id'],
                   tuple((p['role'], p['ast_id']) for p in links))
            if key in rows:
                continue
            # Preserve verified mismatch and unresolved scope as distinct explanations.
            # Even a precisely joined effect only helps localize an already selected family.
            rows[key] = dict(point, family=family, category=family, related=links,
                             inventory_origin=origin, admission_eligible=False,
                             location_only=True, static_vote=False)
    return list(rows.values())
