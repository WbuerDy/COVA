"""Verified contextual grouping and conservative opaque review policy."""
import re
from contract_evidence.common.schema import digest
from contract_evidence.source.alignment_scopes import resolve_report_scope, verified_ast_context, ScopeIdentityError
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind, _mask

HIGH_CATEGORIES = {'SWC-'+str(n) for n in (101,104,105,107,112,115,116,120,124,128)}
# Reviewed exact tool-native identifiers; never match arbitrary prose/substrings.
STYLE_RULES = {('slither', rule) for rule in ('naming-convention','solc-version','pragma','constable-states','external-function','immutable-states')}


def native_rule(report):
    return report.get('detector') or report.get('native_category') or report.get('category', 'unknown')


def report_context(report, files, location, graphs):
    scope = resolve_report_scope(report, files, location)
    graph = graphs.get(scope.get('file'), {})
    risks = [n for n in graph.get('nodes', {}).values() if n.get('sink_kind') and scope.get('verified')
             and (scope.get('function_ast_id') == n.get('function_ast_id') if scope.get('function_ast_id') is not None
                  else scope.get('display_range', {}).get('start', -1) <= n.get('start', -2)
                  and n.get('end', -1) <= scope.get('display_range', {}).get('end', -2))]
    reasons = sorted(set(location.get('reasons', []))) or ['unresolved_report_location']
    known_security = bool(re.fullmatch(r'SWC-\d{3}', report.get('category', '')))
    if report.get('bytecode_location') and location.get('status') not in {'mapped','expanded'}:
        tier, uncertainty = 'BOUNDARY', ['unresolved_bytecode_location']
    elif not known_security and (report.get('source'), native_rule(report)) in STYLE_RULES:
        tier, uncertainty = 'NOISE', ['reviewed_native_style_rule']
    elif not known_security and (harmless_declaration(report, scope, files) or not risks and harmless_scope(scope, files)):
        tier, uncertainty = 'NOISE', ['verified_harmless_scope']
    else:
        tier, uncertainty = 'HIGH', ([] if risks else ['unresolved_scope_risk'])
    key = (scope.get('file'), scope.get('snapshot_id'), scope.get('contract_ast_id'), scope.get('scope_id'),
           report.get('source'), native_rule(report), tuple(reasons))
    if not scope.get('verified'):
        key += (report['id'],)
    return dict(scope=scope, key=key, tier=tier, reasons=reasons, uncertainty=uncertainty, risk_nodes=risks)


def coverage_markers(runs, reports, contexts):
    markers=[]
    for run in runs:
        if run['status'] in {'timeout','failed','unsupported'}:
            marker=dict(kind='analyzer_boundary',run_id=run['id'],tool=run['tool'],
                        reason='analyzer_'+run['status'],files=(run.get('scope') or {}).get('files',[]),
                        observation='TIMEOUT' if run['status']=='timeout' else 'UNKNOWN')
            marker['id']='B'+digest(marker)[:24]
            markers.append(marker)
    for report in reports:
        context=contexts[report['id']]
        if context['tier']=='BOUNDARY':
            marker=dict(kind='location_boundary',report_ids=[report['id']],tool=report['source'],
                        reason='unresolved_bytecode_location',files=[report['file']],scope=context['scope'],observation='UNKNOWN')
            marker['id']='B'+digest(marker)[:24]
            markers.append(marker)
    return sorted(markers,key=lambda m:m['id'])


def harmless_scope(scope, files):
    """Prove a tiny harmless readonly grammar and absence of risky caller context.

    Mutability alone is insufficient: only literal returns and declaration
    syntax qualify, with no callers, modifiers, builtin reads or computation.
    """
    if not scope.get('verified') or scope.get('function_ast_id') is None:
        return False
    try:
        context=verified_ast_context(files[scope['file']]['index'])
    except (ScopeIdentityError, KeyError):
        return False
    raw=context['raw'].get(scope['function_ast_id'], {})
    attrs=_attrs(raw)
    if attrs.get('stateMutability') not in {'pure','view'} and not attrs.get('constant'):
        return False
    allowed={'FunctionDefinition','ParameterList','VariableDeclaration','ElementaryTypeName','Block','Return','Literal'}
    if any(_node_kind(n) not in allowed for n,_ in _ast_walk(raw)):
        return False
    # Any caller makes this deliberately small absence proof unavailable.
    return not any(_attrs(n).get('referencedDeclaration') == raw.get('id') for n in context['raw'].values())


def harmless_declaration(report, scope, files):
    """Only exact compiler declaration containment may establish this tier."""
    if not scope.get('verified'):
        return False
    path=scope['file']
    try:
        context=verified_ast_context(files[path]['index'])
    except (ScopeIdentityError, KeyError):
        return False
    raw_nodes=context['raw']
    contract=raw_nodes.get(scope.get('contract_ast_id'), {})
    if _attrs(contract).get('contractKind') == 'interface':
        declarations={n['id'] for n,_ in _ast_walk(contract) if type(n.get('id')) is int}
        return not any(_attrs(n).get('referencedDeclaration') in declarations for n in raw_nodes.values())
    from .report_locations import normalize_report_coordinates
    _, audits=normalize_report_coordinates([report],files=files,
        compiler_artifact=files[path]['index']['compiler_ast'],primary_file=path)
    audit=audits[report['id']]
    if audit['status'] != 'mapped':
        return False
    groups=[[span] for span in audit['ranges']]
    groups.extend(audit['coordinates'].get('quotes', {}).get('matches', []))
    if not groups:
        masked=_mask(files[path]['source'],keep_string_bounds=True)
        for span in audit['coordinates'].get('lines', {}).get('ranges', []):
            tokens=[p for p in range(span['start'],span['end']) if not masked[p].isspace()]
            if tokens:
                groups.append([dict(start=tokens[0],end=tokens[-1]+1)])
    if not groups:
        return False
    eligible=[]
    for ident, raw in raw_nodes.items():
        attrs=_attrs(raw);kind=_node_kind(raw)
        constant=(kind == 'VariableDeclaration' and attrs.get('constant') is True
                  and all(_node_kind(n) in {'VariableDeclaration','ElementaryTypeName','Literal'} for n,_ in _ast_walk(raw)))
        if kind != 'EventDefinition' and not constant:
            continue
        span=context['nodes'].get(ident)
        if not span:
            continue
        # An optional trailing semicolon belongs to the declaration statement.
        end=span['end'] + (files[path]['source'][span['end']:span['end']+1] == ';')
        if all(all(span['start'] <= r['start'] < r['end'] <= end for r in choices) for choices in groups):
            eligible.append(ident)
    if len(eligible) != 1:
        return False
    return not any(_attrs(n).get('referencedDeclaration') == eligible[0] for n in raw_nodes.values())
