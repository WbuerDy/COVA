"""Source declarations and conservative call/modifier relations."""
from __future__ import annotations
import re
import contract_evidence.source.source_index as base

def _modifier(declaration):
    return declaration['kind'] in {'modifier', 'ModifierDefinition'}


def _lexical_ancestors(masked):
    """Keep named source inheritance candidates without resolving linearization."""
    parents = {}
    parens = base._pairs(masked, '(', ')')
    for header in re.finditer(r'\b(?:contract|library|interface)\s+(\w+)([^;{]*)\{', masked):
        inherited = re.search(r'\bis\b', header.group(2))
        direct = set()
        if inherited:
            start = header.start(2) + inherited.end()
            cursor = start
            for name in re.finditer(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*', masked[start:header.end()-1]):
                position = start + name.start()
                if position < cursor:
                    continue
                direct.add(name.group())
                after = start + name.end()
                while after < header.end() and masked[after].isspace():
                    after += 1
                cursor = parens.get(after, after) + 1
        parents[header.group(1)] = direct
    ancestors = {}
    for contract in parents:
        seen, pending = set(), list(parents[contract])
        while pending:
            parent = pending.pop()
            if parent == contract or parent in seen:
                continue
            seen.add(parent)
            pending.extend(parents.get(parent, ()))
        ancestors[contract] = seen
    return ancestors


def _recover_parameterless_modifiers(index, masked):
    """Cover Solidity's legacy ``modifier m { ... }`` without shifting offsets."""
    braces = base._pairs(masked)
    for match in re.finditer(r'\bmodifier\s+(\w+)\s*\{', masked):
        if any(d['start'] == match.start() for d in index['declarations']):
            continue
        body = match.end() - 1
        end = braces.get(body)
        if end is None:
            continue
        contracts = [m for m in re.finditer(r'\b(?:contract|library|interface)\s+(\w+)[^{;]*\{', masked)
                     if m.start() < body < braces.get(m.end()-1, 0)]
        declaration = dict(id=base._id(index['snapshot_id'], 'declaration', match.start(), end),
                           name=match.group(1), kind='modifier', contract=contracts[-1].group(1) if contracts else '',
                           start=match.start(), end=end, lines=base._range_lines(index['line_starts'], match.start(), end),
                           indexing_mode='lexical_fallback', ast_id=None)
        index['declarations'].append(declaration)
        prefix = 'function recovered() '
        fragment = prefix + index['source'][body:end]
        child = base.build_program_index(fragment, index['snapshot_id'])
        shift = body - len(prefix)
        for anchor in child['anchors']:
            anchor['start'] += shift
            anchor['end'] += shift
            anchor.update(id=base._id(index['snapshot_id'], 'anchor', anchor['kind'], anchor['start'], anchor['end']),
                          declaration_id=declaration['id'],
                          lines=base._range_lines(index['line_starts'], anchor['start'], anchor['end']),
                          block_path=[b['id'] for b in index['blocks'] if b['start'] <= anchor['start'] and anchor['end'] <= b['end']])
            index['anchors'].append(anchor)
    index['declarations'].sort(key=lambda d: d['start'])
    index['anchors'].sort(key=lambda a: (a['start'], a['end'], a['kind']))


def _ast_relations(index, lexical):
    nodes = index['ast_nodes']
    if not nodes:
        return lexical
    declarations = index['declarations']
    ast_declarations = {d['ast_id']: d for d in declarations if d['ast_id'] is not None}
    raw = {n.get('id'): n for n, _ in base._ast_walk(index['compiler_ast'])}
    contracts = [n for n in nodes if n['kind'] == 'ContractDefinition']
    result = list(lexical)
    for node in nodes:
        if node['kind'] not in {'ModifierInvocation', 'FunctionCall'}:
            continue
        owners = [d for d in declarations if d['start'] <= node['start'] and node['end'] <= d['end']]
        if not owners:
            continue
        owner = min(owners, key=lambda d: d['end']-d['start'])
        original = raw.get(node['id'], {})
        expression = original.get('modifierName') if node['kind'] == 'ModifierInvocation' else original.get('expression')
        if expression is None:
            expression = (original.get('children') or [{}])[0]
        reference = base._attrs(expression).get('referencedDeclaration')
        target = ast_declarations.get(reference)
        is_modifier = node['kind'] == 'ModifierInvocation'
        name = base._attrs(expression).get('name') or base._attrs(expression).get('value')
        if is_modifier:
            source_name = re.match(r'\w+', index['source'][node['start']:node['end']])
            name = source_name.group() if source_name else name
            owner_contract = next((c for c in contracts if c['start'] <= owner['start'] < c['end']), None)
            allowed = {owner['contract']}
            if owner_contract:
                inherited = base._attrs(raw.get(owner_contract['id'], {})).get('linearizedBaseContracts', [])
                allowed.update(c['name'] for c in contracts if c['id'] in inherited)
            if target and (not _modifier(target) or target['name'] != name or target['contract'] not in allowed):
                target = None
            choices = [target] if target else [d for d in declarations if _modifier(d) and d['name'] == name and d['contract'] in allowed]
            result = [r for r in result if not (r['source_declaration_id'] == owner['id'] and r['start'] == node['start'])]
            order = sum(n['kind'] == 'ModifierInvocation' and owner['start'] <= n['start'] < node['start'] for n in nodes)
        else:
            if target is None:
                continue
            choices, order = [target], None
        result.append(dict(id=base._id(index['snapshot_id'], 'modifier' if is_modifier else 'call_reference', owner['id'], node['start']),
                           kind='modifier_application' if is_modifier else 'call_reference',
                           source_declaration_id=owner['id'], target_declaration_id=target['id'] if target else None,
                           candidate_declaration_ids=[d['id'] for d in choices],
                           resolution='resolved' if target else 'unknown',
                           basis='ast_referenced_declaration' if target else 'unresolved_ast_reference',
                           referenced_declaration=reference, application_order=order,
                           start=node['start'], placeholder_offsets=[]))
    return sorted(result, key=lambda r: (r['start'], r['id']))


def build_program_index(source: str, snapshot_id: str, ast: dict | None = None) -> dict:
    """Extend the source index with scoped modifier applications and their order."""
    index = base.build_program_index(source, snapshot_id, ast)
    masked = base._mask(source)
    _recover_parameterless_modifiers(index, masked)
    parens = base._pairs(masked, '(', ')')
    ancestors = _lexical_ancestors(masked)
    modifiers = [d for d in index['declarations'] if _modifier(d)]
    relations = []
    for declaration in index['declarations']:
        opening = masked.find('{', declaration['start'], declaration['end'])
        parameter_start = masked.find('(', declaration['start'], declaration['end'])
        parameter_end = parens.get(parameter_start)
        if opening < 0:
            continue
        if _modifier(declaration):
            declaration['placeholder_offsets'] = [m.start() for m in re.finditer(r'\b_\s*;', masked)
                                                   if opening < m.start() < declaration['end']]
            continue
        if parameter_end is None:
            continue
        suffix = masked[parameter_end:opening]
        names = list(re.finditer(r'\b[A-Za-z_$][\w$]*\b', suffix))
        applications = []
        # Consume argument groups so identifiers inside arguments never apply modifiers.
        cursor = parameter_end
        for token in names:
            start = parameter_end + token.start()
            if start < cursor:
                continue
            name = token.group()
            after = parameter_end + token.end()
            while after < opening and masked[after].isspace():
                after += 1
            cursor = parens.get(after, after)
            choices = [m for m in modifiers if m['contract'] == declaration['contract'] and m['name'] == name]
            inherited = False
            if not choices:
                choices = [m for m in modifiers if m['contract'] in ancestors.get(declaration['contract'], ())
                           and m['name'] == name]
                inherited = bool(choices)
            if not choices:
                continue
            applications.append((start, choices, inherited))
        for order, (start, choices, inherited) in enumerate(applications):
            resolved = len(choices) == 1 and not inherited
            relation = dict(id=base._id(snapshot_id, 'modifier', declaration['id'], start),
                            kind='modifier_application', source_declaration_id=declaration['id'],
                            target_declaration_id=choices[0]['id'] if resolved else None,
                            candidate_declaration_ids=[m['id'] for m in choices],
                            resolution='resolved' if resolved else 'unknown',
                            basis=('lexical_inheritance_candidate' if inherited else
                                   'same_contract_unique_lexical' if resolved else 'overloaded_modifier'),
                            application_order=order, start=start,
                            placeholder_offsets=[])
            relations.append(relation)
    relations = _ast_relations(index, relations)
    declarations = {d['id']: d for d in index['declarations']}
    for relation in relations:
        target = declarations.get(relation.get('target_declaration_id'))
        if target:
            relation['placeholder_offsets'] = target.get('placeholder_offsets', [])
    index['declaration_relations'] = relations
    index['relation_resolution_mode'] = 'ast' if any(r['basis'] == 'ast_referenced_declaration' for r in relations) else 'lexical_fallback'
    index['limitations'].append('Modifier order describes source structure, not reachable paths or exploitability')
    return index

