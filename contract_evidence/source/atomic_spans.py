"""Source-owned atomic statement coordinates; no reports, categories or truth.

Contexts remain metadata attached to individual operations. Sharing a statement
never supplies a graph edge, association, precise anchor or consensus vote.
"""
import hashlib
from contract_evidence.common.schema import digest

from .alignment_scopes import ScopeIdentityError, verified_ast_context
from .semantic_dependencies import _ASTView, _children
from .slice_boundaries import STATEMENTS, _EXPRESSIONS, _span, syntax_boundary
from .source_index import _mask, _node_kind

_POLICY = dict(policy_id='atomic-statement-v1', coordinate_system='half-open-python-characters',
               statements=sorted(STATEMENTS), headers=['IfStatement', 'ForStatement'],
               optional_verified_body_open_brace=True, whole_control_bodies=False,
               origin_identity_preserved=True, for_clause_membership='source-delimited-and-ast-verified')


def policy_metadata():
    return dict(policy_id=_POLICY['policy_id'], policy_sha256=digest(_POLICY))


def _for_header(raw, child, origin, ancestry, view, source):
    """Recognize one actual for header, including statement-shaped clauses.

    Legacy omitted clause fields are recovered only by unique direct-child
    correspondence to all three source-delimited clauses. Explicit native
    fields, including nulls, must agree with that correspondence.
    """
    outer = _span(raw, view, source)
    if not outer:
        return None
    masked = _mask(source, keep_string_bounds=True)
    start, limit = outer
    if masked[start:start+3] != 'for':
        return None
    pos = start + 3
    while pos < limit and masked[pos].isspace():
        pos += 1
    if pos >= limit or masked[pos] != '(':
        return None
    opening, depth, closing, semis = pos, 0, None, []
    for pos in range(opening, limit):
        if masked[pos] == '(':
            depth += 1
        elif masked[pos] == ')':
            depth -= 1
            if depth == 0:
                closing = pos
                break
        elif masked[pos] == ';' and depth == 1:
            semis.append(pos)
    if closing is None or len(semis) != 2:
        return None
    intervals = [(opening+1, semis[0]), (semis[0]+1, semis[1]), (semis[1]+1, closing)]
    children = _children(raw)
    if 'nodeType' in raw:
        body = raw.get('body')
    else:
        body_candidates = [n for n in children if _span(n, view, source)
                           and _span(n, view, source)[0] > closing]
        if len(body_candidates) != 1:
            return None
        body = body_candidates[0]
    arm = _span(body, view, source)
    if not arm or not closing < arm[0] < arm[1] <= limit or masked[closing+1:arm[0]].strip():
        return None
    clauses = [None, None, None]
    for node in children:
        if node.get('id') == body.get('id'):
            continue
        span = _span(node, view, source)
        matches = [i for i,(a,b) in enumerate(intervals)
                   if span and a <= span[0] < span[1] <= b]
        if len(matches) != 1 or clauses[matches[0]] is not None:
            return None
        clauses[matches[0]] = node
    native = raw if 'nodeType' in raw else raw.get('attributes', {})
    for i,key in enumerate(('initializationExpression', 'condition', 'loopExpression')):
        clause = clauses[i]
        a,b = intervals[i]
        if clause is None:
            if masked[a:b].strip():
                return None
        else:
            ca,cb = _span(clause, view, source)
            if masked[a:ca].strip() or masked[cb:b].strip():
                return None
        if key in native:
            explicit = native[key]
            if (explicit is None) != (clause is None):
                return None
            if explicit is not None and (not isinstance(explicit, dict) or explicit.get('id') != clause['id']):
                return None
    clause_ids = [n['id'] if n else None for n in clauses]
    if child.get('id') not in clause_ids:
        # A validated unbraced body is still its own executable statement.
        # It never acquires the loop header or any surrounding body range.
        if child.get('id') == body.get('id') and _node_kind(child) in STATEMENTS:
            start,end = arm
            if source[end:end+1] == ';':
                end += 1
            return child, start, end, dict(kind='executable_statement',
                origin_ast_id=origin['id'], statement_ast_id=child['id'], ancestry_ast_ids=ancestry)
        return None
    brace = arm[0] if _node_kind(body) == 'Block' else None
    if brace is not None and masked[brace] != '{':
        return None
    end = brace+1 if brace is not None else closing+1
    return raw, start, end, dict(kind='for_header', origin_ast_id=origin['id'],
        for_ast_id=raw['id'], clause_ast_ids=clause_ids, body_ast_id=body['id'],
        ancestry_ast_ids=ancestry+[raw['id']], open_paren=opening, close_paren=closing,
        header_semicolons=semis, body_open_brace=brace)


def _boundary(origin, view, parents, source):
    # Check direct loop-clause membership before ordinary statements: init and
    # update clauses often are statement nodes themselves.
    raw, ancestry, seen = origin, [origin['id']], set()
    while raw['id'] not in seen:
        seen.add(raw['id'])
        parent = parents.get(raw['id'], {})
        if _node_kind(parent) == 'ForStatement':
            return _for_header(parent, raw, origin, ancestry, view, source)
        if _node_kind(raw) not in _EXPRESSIONS:
            break
        if _node_kind(parent) not in _EXPRESSIONS | STATEMENTS:
            break
        if view.owner(parent) != view.owner(origin):
            return None
        raw = parent
        ancestry += [raw['id']]
    return syntax_boundary(origin, view, parents, source)


def atomic_statement_spans(index, file_path, anchors):
    """Return deterministic bounded contexts for already bound operation anchors.

    Unsupported or contradictory origins retain explicit unavailable entries;
    callers can still evaluate their unchanged strict operation coordinates.
    """
    anchors = list(anchors)
    value = dict(**policy_metadata(), spans=[], unavailable=[])
    try:
        context = verified_ast_context(index)
    except (ScopeIdentityError, TypeError, ValueError) as error:
        for anchor in anchors:
            value['unavailable'].append(dict(origin_node_id=anchor.get('id'),
                origin_ast_id=anchor.get('ast_id'), file=file_path, reason=str(error)))
        value['unavailable'].sort(key=digest)
        return value
    source = index['source']
    view = _ASTView(index, file_path)
    parents = {ident:context['raw'].get(node.get('parent_id'), {}) for ident,node in context['nodes'].items()}
    for anchor in anchors:
        ident = anchor.get('ast_id')
        raw, normal = context['raw'].get(ident), context['nodes'].get(ident)
        owner, seen = normal, set()
        while owner and owner['id'] not in seen and owner['kind'] not in {'FunctionDefinition', 'ModifierDefinition'}:
            seen.add(owner['id'])
            owner = context['nodes'].get(owner.get('parent_id'))
        reason = None
        if (not isinstance(anchor.get('id'), str) or not anchor['id'] or not raw or not normal
                or anchor.get('file') != file_path or anchor.get('snapshot_id') != context['snapshot_id']
                or (anchor.get('start'),anchor.get('end')) != (normal['start'],normal['end'])
                or anchor.get('kind') != normal['kind'] or not owner or owner['kind'] != 'FunctionDefinition'
                or owner['id'] != anchor.get('function_ast_id')
                or not view.owner(raw) or view.owner(raw)['ast_id'] != owner['id']):
            reason = 'invalid_origin_binding'
        elif _node_kind(raw) not in _EXPRESSIONS | STATEMENTS:
            reason = 'unsupported_origin_kind'
        boundary = _boundary(raw, view, parents, source) if reason is None else None
        if reason is None and boundary is None:
            reason = 'unsupported_or_invalid_atomic_boundary'
        if reason:
            value['unavailable'].append(dict(origin_node_id=anchor.get('id'), origin_ast_id=ident,
                                             file=file_path, reason=reason))
            continue
        node,start,end,witness = boundary
        span = dict(origin_node_id=anchor['id'], origin_ast_id=ident, file=file_path,
                    snapshot_id=context['snapshot_id'], function_ast_id=owner['id'],
                    boundary_ast_id=node['id'], boundary_kind=_node_kind(node), start=start, end=end,
                    quote_sha256=hashlib.sha256(source[start:end].encode()).hexdigest(), witness=witness)
        span['id'] = 'atomic:' + digest(span)
        value['spans'].append(span)
    value['spans'].sort(key=lambda s:(s['file'],s['start'],s['end'],s['origin_node_id'],s['id']))
    value['unavailable'].sort(key=digest)
    return value


def group_atomic_statement_spans(files, anchors):
    """One group envelope across files, suitable for finalized anchor inventories."""
    anchors = list(anchors)
    value = dict(**policy_metadata(), spans=[], unavailable=[])
    for path in sorted({a.get('file') for a in anchors}, key=str):
        selected = [a for a in anchors if a.get('file') == path]
        result = atomic_statement_spans(files.get(path, {}).get('index', {}), path, selected)
        value['spans'].extend(result['spans'])
        value['unavailable'].extend(result['unavailable'])
    value['spans'].sort(key=lambda s:(s['file'],s['start'],s['end'],s['origin_node_id'],s['id']))
    value['unavailable'].sort(key=digest)
    return value
