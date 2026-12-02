"""Bind affirmative native tool coordinates to compiler operations for candidate review."""
from collections import defaultdict

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES
from contract_evidence.source.alignment_scopes import ScopeIdentityError, function_owner_id, verified_ast_context
from .report_locations import normalize_report_coordinates
from .semantic_alignment import _origin_tools


_FAMILIES = {category: family for family, categories in SMARTBUGS_FAMILIES.items() for category in categories}


def concrete_operation(raw):
    kind = raw.get('nodeType', raw.get('name'))
    if kind == 'FunctionCall':
        return raw.get('kind', raw.get('attributes', {}).get('kind')) == 'functionCall'
    return kind in {'Assignment', 'BinaryOperation', 'UnaryOperation', 'IndexAccess', 'IndexRangeAccess',
                    'MemberAccess', 'NewExpression', 'Conditional'}


def _attributable_value(raw):
    field = {'Return': 'expression', 'ExpressionStatement': 'expression',
             'VariableDeclarationStatement': 'initialValue'}.get(raw.get('nodeType', raw.get('name')))
    if field is None:
        return None
    if 'nodeType' in raw:
        value = raw.get(field)
    else:
        children = [c for c in raw.get('children', []) if c.get('name') != 'VariableDeclaration']
        value = children[0] if len(children) == 1 else None
    if isinstance(value, dict) and concrete_operation(value):
        return value.get('id')
    return None


def _bind(alert, loc, audit, file, ctx, ordinal):
    path, source, ident = alert['file'], file['source'], loc.get('ast_id')
    snapshot = ctx['snapshot_id']
    if (type(ident) is not int or type(loc.get('function_ast_id')) is not int
            or audit.get('status') != 'mapped' or loc.get('status') != 'mapped'
            or loc.get('association_precision') != 'native_exact' or loc.get('is_ambiguous_expansion')
            or loc.get('basis') != 'compiler_ast_operation' or loc.get('compilation_id') != ctx['compilation_id']
            or any(r.get('file') != path or r.get('snapshot_id') != snapshot for r in (alert, loc, audit))):
        return None
    node = ctx['nodes'].get(ident)
    if (node is None or any(type(loc.get(k)) is not int or loc[k] != node[k] for k in ('start','end'))
            or function_owner_id(node, ctx['nodes']) != loc['function_ast_id']):
        return None
    original = audit.get('original', {})
    if (original.get('id') != alert['id'] or original.get('file', path) != path
            or original.get('snapshot_id', snapshot) != snapshot or original.get('source') != alert['source']):
        return None
    # Recalculate the original tool coordinate, including column base and encoding.
    fields = {k:original[k] for k in ('source_point','source_byte_range') if k in original}
    if not fields or any(alert.get(k) != v for k,v in fields.items()):
        return None
    _, actual = normalize_report_coordinates([dict(id=alert['id'], file=path, **fields)],
        files={path:file}, primary_file=path, compiler_artifact=None)
    check = actual[alert['id']]
    if (check['status'] != 'mapped' or any(check['coordinates'][k] != audit.get('coordinates', {}).get(k)
                                          for k in fields)):
        return None
    coords = check['coordinates']
    if 'source_byte_range' in coords:
        coord = coords['source_byte_range']
        if (coord['start'], coord['end']) != (node['start'], node['end']):
            return None
        basis = 'exact_bytes'
    else:
        coord = coords['source_point']
        if (len(node['lines']) != 1 or not node['start'] <= coord['start'] < coord['end'] <= node['end']
                or node['lines'][0] != source.count('\n', 0, coord['start']) + 1):
            return None
        basis = 'single_line_column'
    op = node
    if not concrete_operation(ctx['raw'][ident]):
        value = _attributable_value(ctx['raw'][ident]) if basis == 'exact_bytes' else None
        op = ctx['nodes'].get(value)
        if not op or op['parent_id'] != ident or function_owner_id(op, ctx['nodes']) != loc['function_ast_id']:
            return None
        basis = 'exact_statement_value'
    start, end = op['start'], op['end']
    lines = list(range(source.count('\n', 0, start) + 1, source.count('\n', 0, end-1) + 2))
    if not 0 <= start < end <= len(source) or not source[start:end].strip() or lines != op['lines']:
        return None
    return dict(file=path, snapshot_id=snapshot, compilation_id=ctx['compilation_id'], ast_id=op['id'],
                function_ast_id=loc['function_ast_id'], start=start, end=end, lines=lines, line=lines[0],
                quote=source[start:end], concrete=True, category=alert['category'], report_id=alert['id'],
                tool=alert['source'], tool_run_id=alert['tool_run_id'], basis=basis, source_ast_id=ident,
                coordinate_start=coord['start'], coordinate_end=coord['end'], ordinal=ordinal,
                evidence_role='native_tool_coordinate', static_vote=False)


def native_review_sites(aligned, *, contexts=None):
    """Return source-ordered nine-family coordinates for live, original native tool reports."""
    reports, runs = aligned.get('normalized_evidence', []), aligned.get('tool_runs', [])
    origins = _origin_tools(reports, runs)
    live = {r['id']:r['tool'] for r in runs if r['status'] == 'ok'}
    excluded = set(aligned.get('excluded_category_report_ids', []))
    contexts = {} if contexts is None else dict(contexts)
    families = defaultdict(list)
    for j, report in enumerate(reports):
        rid, run, path = report['id'], report.get('tool_run_id'), report.get('file')
        family = _FAMILIES.get(report['category'])
        if (not family or rid in excluded or run not in live or not origins[rid]
                or report['source'] not in {run, live[run]} or report.get('status') != 'ok'
                or report.get('polarity', 'support') != 'support' or path not in aligned['files']):
            continue
        file = aligned['files'][path]
        if path not in contexts:
            try:
                contexts[path] = verified_ast_context(file['index'], source=file['source'], snapshot_id=file['snapshot_id'])
            except ScopeIdentityError:
                contexts[path] = None
        if contexts[path]:
            loc = aligned['semantic_alignment'].get('report_locations', {}).get(rid, {})
            audit = aligned.get('coordinate_audit', {}).get(rid, {})
            site = _bind(report, loc, audit, file, contexts[path], j)
            if site:
                families[family].append(site)
    return {f:sorted(sites, key=lambda s:(s['file'],s['coordinate_start'],s['coordinate_end'],s['ordinal']))
            for f,sites in families.items()}


def _key(site):
    return (site['file'], site['snapshot_id'], site['compilation_id'], site['ast_id'])


def _related(site):
    return site.get('related_evidence', site.get('related', ()))


def _concrete_lines(sites):
    return {(_key(s)[:3], s['lines'][0]) for s in sites if s.get('concrete')}


def reserve_native_operations(ranked, native):
    """Reserve within three slots, preserving as many distinct original concrete lines as possible."""
    source, tools = {}, {}
    for site in ranked:
        source.setdefault(_key(site), site)
    for site in native:
        tools.setdefault(_key(site), site)
    chosen = list(source.values())[:3]
    if len(chosen) == 3 and tools and not any(_key(s) in tools for s in chosen):
        primary = _concrete_lines(chosen)
        linked = _concrete_lines(child for s in chosen for child in _related(s))
        best = None
        # Try only one native substitution. Keep the existing source chain if the native node
        # also occurs below rank three. On ties prefer retaining earlier source and receipt order.
        for j,(key,receipt) in enumerate(tools.items()):
            replacement = source.get(key, receipt)
            for index in range(3):
                trial = [*chosen]
                trial[index] = replacement
                lines = _concrete_lines(trial)
                detail = _concrete_lines(child for s in trial for child in _related(s))
                score = (len(primary & lines), len(linked & (lines | detail)),
                         sum(bool(s.get('concrete')) for s in trial), len(lines | detail), index, -j)
                if best is None or score > best[0]:
                    best = score, trial
        chosen = best[1]
    elif len(chosen) < 3:
        covered = {_key(p) for s in chosen for p in [s,*_related(s)]}
        for key,receipt in tools.items():
            if key not in covered:
                chosen.append(receipt)
                covered.add(key)
                if len(chosen) == 3:
                    break
        # The only native evidence may already be linked. Give it a primary receipt
        # when none of the selected primaries carries one.
        if tools and not any(_key(s) in tools for s in chosen):
            chosen.append(next(iter(tools.values())))
    return [dict(s, native={k:tools[_key(s)][k] for k in ('report_id','tool','basis','source_ast_id')
                            if k in tools[_key(s)]}) if _key(s) in tools else s for s in chosen]
