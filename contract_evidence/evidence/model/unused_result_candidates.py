"""Inventory discarded return values of direct, source-resolved internal pure calls."""
from copy import deepcopy

from contract_evidence.collection.no_effect_declaration_review import _verified
from contract_evidence.source.source_index import _ast_walk
from . import diagnostic_publication as publication


CATEGORY = 'SWC-135'


def _callees(build):
    declarations = {}
    inherited = {base for _, c in build.contracts for base in c.get('linearizedBaseContracts', [])
                 if base != c['id']}
    for path, contract in build.contracts:
        for fn in contract['nodes']:
            if (fn.get('nodeType') != 'FunctionDefinition' or fn.get('kind', 'function') != 'function'
                    or fn.get('isConstructor') or fn.get('name') == contract.get('name')
                    or fn.get('visibility') not in ('private', 'internal') or fn.get('stateMutability') != 'pure'
                    or fn.get('virtual') or fn.get('overrides') or fn.get('baseFunctions')):
                continue
            # Before 0.6, an internal function need not declare itself virtual.
            if build.version < (0, 6, 0) and fn['visibility'] == 'internal' and contract['id'] in inherited:
                continue
            source = build.sources[path]
            span, body = source.span(fn), source.span(fn.get('body'))
            outputs = [r.get('typeDescriptions', {}).get('typeString')
                       for r in (fn.get('returnParameters') or {}).get('parameters', [])]
            if not outputs or not all(outputs) or not span or not body or not span[0] < body[0] < body[1] <= span[1]:
                continue
            declarations[fn['id']] = dict(callee_ast_id=fn['id'], callee_name=fn['name'], callee_file=path,
                callee_snapshot=build.files[path]['snapshot_id'], return_types=outputs,
                callee_signature=source.data[span[0]:body[0]].decode().strip(),
                callee_byte_range=dict(start=span[0], length=span[1] - span[0]))
    return declarations


def _witnesses(build):
    declarations = _callees(build)
    for path, contract in build.contracts:
        source = build.sources[path]
        for statement, _ in _ast_walk(contract):
            if statement.get('nodeType') != 'ExpressionStatement':
                continue
            call = statement.get('expression') or {}
            callee = call.get('expression') or {}
            target = declarations.get(callee.get('referencedDeclaration'))
            if (not target or call.get('nodeType') != 'FunctionCall' or call.get('kind', 'functionCall') != 'functionCall'
                    or callee.get('nodeType') != 'Identifier' or callee.get('name') != target['callee_name']
                    or not callee.get('typeDescriptions', {}).get('typeIdentifier', '').startswith('t_function_internal_pure')
                    or not call.get('typeDescriptions', {}).get('typeString')):
                continue
            span, identifier = source.span(call), source.span(callee)
            if (not span or not identifier or span != source.span(statement)
                    or not span[0] <= identifier[0] < identifier[1] <= span[1]
                    or source.data[identifier[0]:identifier[1]].decode() != target['callee_name']):
                continue
            observation = (f'This expression discards the return value of the pure function {target["callee_name"]}. '
                           'The call or its arguments may revert and its arguments may have effects. '
                           'Discarding the value alone does not establish that removing the statement is safe.')
            yield build.witness(path, statement, 'solc:discarded_internal_pure_result', observation,
                                span, call_ast_id=call['id'], **target)


def expand(raw, material, candidate, audit, scope):
    """Add candidate sites and native observations while preserving archived decisions."""
    updated, ledger = deepcopy(candidate), deepcopy(audit)
    if CATEGORY not in scope:
        return updated, ledger
    if not raw.get('id') or raw['id'] != candidate['id']:
        raise ValueError('Candidate and compiler input IDs differ')
    build = _verified(raw, [CATEGORY])
    if build is None:
        return updated, ledger
    native = list(_witnesses(build))
    sites = publication.assemble(raw, material, native, []).get(CATEGORY, [])
    if not sites:
        return updated, ledger
    version = '.'.join(map(str, build.version))
    if any(unit.get('compiler') != version for unit in material['sources']):
        raise ValueError('Judgment source compiler differs from the selected build')

    matching = [c for c in updated['categories'] if c['family'] == CATEGORY]
    if len(matching) > 1:
        raise ValueError('Duplicate candidate category')
    if matching:
        card = matching[0]
    else:
        card = dict(family=CATEGORY, categories=[CATEGORY], entry_ids=[], report_ids=[], source_sites=[], neural_sites=[])
        updated['categories'].append(card)
    prior = ledger.setdefault('sites', {}).setdefault(CATEGORY, [])
    recorded = {s['site_id']: s for s in prior}
    signals = {s['signal_id']: s for s in card['source_sites']}
    if (len(recorded) != len(prior) or len(signals) != len(card['source_sites'])
            or len(set(card['entry_ids'])) != len(card['entry_ids'])):
        raise ValueError('Duplicate existing SWC-135 sites or entries')
    for site in sites:
        sid = site['site_id']
        projected = publication._candidate_site(site)
        if sid in signals and signals[sid] != projected:
            raise ValueError('Candidate signal ID collides with a different source occurrence')
        if sid not in signals:
            card['source_sites'].append(projected)
        if sid not in card['entry_ids']:
            card['entry_ids'].append(sid)
        if sid not in recorded:
            prior.append(site)
            continue
        old = recorded[sid]
        if any(old.get(k) != v for k, v in site.items() if k not in ('native', 'source_model')):
            raise ValueError('Review site ID collides with a different source occurrence')
        old['native'].extend(w for w in site['native'] if w not in old['native'])
    return updated, ledger
