"""Conservative, whole-declaration condition groups with shared source lines.

Keeping the full body preserves branch context and statement order. It is a
deliberate over-approximation, not a proof of complete interprocedural paths.
"""
import re

from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _mask
from contract_evidence.source.program import _lexical_ancestors


def build_groups(integrated):
    index = integrated['index']
    declarations = {d['id']: d for d in index['declarations']}
    anchors = {a['id']: a for a in index['anchors']}
    masked = _mask(index['source'])
    ancestors = _lexical_ancestors(masked)
    graph = {i: set() for i in declarations}
    for relation in index['declaration_relations']:
        graph[relation['source_declaration_id']].update(relation['candidate_declaration_ids'])
    # Missing compiler references: retain every same-contract named helper.
    # Ambiguous overloads stay in the closure rather than being guessed away.
    for key, dec in declarations.items():
        code = masked[dec['start']:dec['end']]
        for other, target in declarations.items():
            if target['contract'] in {dec['contract'], *ancestors.get(dec['contract'], ())} and re.search(r'\b' + re.escape(target['name']) + r'\s*\(', code):
                graph[key].add(other)
    declaration_lines = {n for d in declarations.values() for n in d['lines']}
    lines = index['source'].splitlines()
    masked_lines = masked.splitlines()
    # Imports, contract headers, storage declarations and closing braces.
    base_lines = [n for n in range(1, len(lines) + 1)
                  if n not in declaration_lines and masked_lines[n-1].strip()]
    outside = '\n'.join(lines[n-1] for n in base_lines)
    names = set(re.findall(r'\b([A-Za-z_$][\w$]*)\s*(?:;|=)', _mask(outside)))
    references = {i: {name for name in names if re.search(r'\b' + re.escape(name) + r'\b',
                    masked[d['start']:d['end']])} for i, d in declarations.items()}
    for key, dec in declarations.items():
        for other, target in declarations.items():
            related = (target['contract'] in {dec['contract'], *ancestors.get(dec['contract'], ())}
                       or dec['contract'] in ancestors.get(target['contract'], ()))
            if related and references[key] & references[other]:
                graph[key].add(other)
    # Entry guards and applicable modifiers are part of a helper's context.
    # Preserve all possible callers rather than inventing a unique entry path.
    for key, targets in list(graph.items()):
        for target in list(targets):
            graph[target].add(key)

    def closure(roots):
        seen, pending = set(), list(roots)
        while pending:
            key = pending.pop()
            if key not in seen:
                seen.add(key)
                pending.extend(graph.get(key, ()))
        return seen

    groups = []
    for record in integrated['records']:
        if record['location_status'] == 'rejected':
            continue
        roots = {anchors[a]['declaration_id'] for a in record['candidates']}
        fact_lines = {line for f in integrated['facts'] if f['id'] in record['fact_ids'] for line in f['lines']}
        roots.update(d['id'] for d in declarations.values() if set(d['lines']) & fact_lines)
        members = closure(roots)
        selected = {n for key in members for n in declarations[key]['lines']} | fact_lines
        groups.append(dict(id='G' + digest(record['id'])[:12], record_ids=[record['id']],
                           candidates=record['candidates'], declarations=sorted(members), lines=sorted(selected),
                           relation_status='conservative_source_closure'))
    # Source-only locations remain eligible even if every analyzer failed.
    reported = {a for g in groups for a in g['candidates']}
    for anchor in anchors.values():
        if anchor['id'] in reported:
            continue
        members = closure({anchor['declaration_id']})
        groups.append(dict(id='G' + anchor['id'], record_ids=[], candidates=[anchor['id']],
                           declarations=sorted(members),
                           lines=sorted({n for key in members for n in declarations[key]['lines']}),
                           relation_status='conservative_source_closure'))
    return base_lines, groups
