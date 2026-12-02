"""Align records without category voting; share source facts, retain provenance.

Text similarity never establishes fact identity. Exact restatements share a
claim only with declared ancestry and identical grounded location sets. Source
excerpts share storage independently of the interpretations made about them.
"""
import copy
import re

from contract_evidence.source.program import build_program_index
from contract_evidence.common.schema import digest, source_digest
from contract_evidence.source.source_index import _mask, _range_lines

KINDS = {
    'SWC-101': {'arithmetic'}, 'SWC-104': {'external_call'},
    'SWC-105': {'external_call', 'destruction'}, 'SWC-107': {'external_call'},
    'SWC-116': {'environment'}, 'SWC-120': {'environment'},
}


def _validate_graph(evidence):
    if not isinstance(evidence, list) or any(not isinstance(e, dict) for e in evidence):
        raise ValueError('evidence must be a list of records')
    identifiers = [e.get('id') for e in evidence]
    if any(not isinstance(i, str) or not i for i in identifiers) or len(set(identifiers)) != len(identifiers):
        raise ValueError('Record IDs must be nonempty and unique')
    graph = {}
    for e in evidence:
        if not isinstance(e.get('source'), str) or not e['source']:
            raise ValueError('Every record requires a source ID')
        edges = []
        for field in ('parents', 'reused_from'):
            values = e.get(field, [])
            if not isinstance(values, list) or any(not isinstance(p, str) or not p for p in values):
                raise ValueError(field + ' must be a list of IDs')
            edges.extend(values)
        graph[e['id']] = set(edges)
    active, done = set(), set()

    def visit(node):
        if node in active:
            raise ValueError('Cyclic record provenance')
        if node in done or node not in graph:
            return
        active.add(node)
        for parent in graph[node]:
            visit(parent)
        active.remove(node)
        done.add(node)
    for node in graph:
        visit(node)
    return graph


def _match_function(name, dec):
    name = name.split('(')[0].strip()
    aliases = {dec['name']}
    if dec['name'] == '<fallback>':
        aliases.add('fallback')
    # Before Solidity 0.5, constructors use the enclosing contract's name.
    # This only associates a report; it makes no execution/safety assertion.
    if dec['name'] == dec['contract']:
        aliases.add('constructor')
    return name in aliases | {dec['contract'] + '.' + alias for alias in aliases}


def _scope(raw, index):
    name = raw.get('function', '')
    if not isinstance(name, str):
        raise ValueError('function must be text')
    owners = {d['id'] for d in index['declarations'] if not name or _match_function(name, d)}
    if name and not owners:
        raise ValueError('unknown function')
    expanded = set(owners)
    for relation in index['declaration_relations']:
        if relation['source_declaration_id'] in owners:
            expanded.update(relation['candidate_declaration_ids'])
    return expanded


def _locations(raw, index):
    if raw.get('snapshot_id') != index['snapshot_id']:
        raise ValueError('record snapshot mismatch')
    if raw.get('status', 'ok') != 'ok':
        raise ValueError('record source did not complete')
    lines = raw.get('lines', [])
    quotes = raw.get('quotes', [])
    if (not isinstance(lines, list) or any(type(n) is not int or not 1 <= n <= index['line_count'] for n in lines)
            or not isinstance(quotes, list) or any(not isinstance(q, str) or not q.strip() for q in quotes)):
        raise ValueError('invalid lines or quotes')
    expanded = _scope(raw, index)
    declarations = index['declarations']
    if raw.get('function') and any(not any(d['id'] in expanded and n in d['lines'] for d in declarations) for n in lines):
        raise ValueError('coordinates contradict declaration')
    spans = []
    for quote in quotes:
        matches = [(m.start(), m.end()) for m in re.finditer(re.escape(quote), index['source'])
                   if _mask(index['source'])[m.start():m.end()].strip() and any(
                       d['id'] in expanded and d['start'] <= m.start() and m.end() <= d['end'] for d in declarations)]
        if lines:
            matches = [(a, b) for a, b in matches if set(_range_lines(index['line_starts'], a, b)) & set(lines)]
        if not matches:
            raise ValueError('quote is not grounded at the reported coordinates')
        spans.extend(matches)
    if 'location_range' in raw:
        location=raw['location_range']
        if not isinstance(location,dict) or set(location)!={'start','end','quote'}:
            raise ValueError('Invalid exact report location')
        start,end,quote=location['start'],location['end'],location['quote']
        if (type(start) is not int or type(end) is not int or not 0<=start<end<=len(index['source']) or
                quote!=index['source'][start:end] or not _mask(index['source'])[start:end].strip() or
                not any(d['id'] in expanded and d['start']<=start<end<=d['end'] for d in declarations) or
                lines and not set(_range_lines(index['line_starts'],start,end)) & set(lines) or
                spans and (start,end) not in spans):
            raise ValueError('Exact report location contradicts source coordinates')
        # One exact coordinate disambiguates one quote; it cannot discard the
        # additional sites named by a multi-quote report.
        if len(quotes) <= 1:
            spans=[(start,end)]
    anchors = [a for a in index['anchors'] if a['declaration_id'] in expanded
               and (a['kind'] in KINDS.get(raw.get('category'), {a['kind']})
                    or raw.get('category') == 'SWC-120' and a['kind'] == 'call'
                    and (a['start'], a['end']) in spans
                    and re.match(r'blockhash\s*\(', _mask(a['text'])))]
    # A validated exact arithmetic expression denotes its AST operation, not
    # every enclosing/contained arithmetic node sharing the same source text.
    # Broad excerpts and multi-site reports retain overlap-based uncertainty.
    if (raw.get('category') == 'SWC-101' and 'location_range' in raw
            and len(quotes) <= 1 and index.get('indexing_mode') == 'ast'):
        exact = [a for a in anchors if (a['start'], a['end']) == spans[0]]
        if len(exact) == 1:
            return exact
    located = [a for a in anchors if (spans and any(a['start'] < b and s < a['end'] for s, b in spans))
               or (not spans and set(a['lines']) & set(lines))]
    if located:
        return located
    if lines or spans:
        grounded_owners = {d['id'] for d in declarations if d['id'] in expanded and (
            (spans and any(d['start'] <= a and b <= d['end'] for a, b in spans))
            or (not spans and set(d['lines']) & set(lines)))}
        if not grounded_owners:
            raise ValueError('coordinates contradict declaration')
        # A check/write alone does not identify one call site. Keep all sites.
        ranges = spans or [(index['line_starts'][line-1],
                           index['line_starts'][line] if line < len(index['line_starts']) else len(index['source']))
                          for line in lines]
        blocks = index['blocks']
        paths = [{b['id'] for b in blocks if b['start'] <= s and e <= b['end']} for s, e in ranges]
        return [a for a in anchors if a['declaration_id'] in grounded_owners
                and any(path <= set(a['block_path']) or set(a['block_path']) <= path for path in paths)]
    return anchors if raw.get('function') else []


def integrate(record):
    source = record.get('source')
    if not isinstance(source, str) or not source.strip():
        raise ValueError('A nonempty Solidity source snapshot is required')
    snapshot = source_digest(source)
    if record.get('snapshot_id', snapshot) != snapshot:
        raise ValueError('Source snapshot hash mismatch')
    evidence = record.get('evidence', [])
    graph = _validate_graph(evidence)
    index = build_program_index(source, snapshot, record.get('compiler_ast'))
    records, facts, claims = [], {}, []
    masked = _mask(source)
    for raw in evidence:
        item = dict(id=raw['id'], source=raw['source'], parents=sorted(graph[raw['id']]),
                    category=raw.get('category'), polarity=raw.get('polarity', 'support'),
                    claim=raw.get('description', raw.get('claim', '')), fact_ids=[], candidates=[],
                    location_status='unlocated', diagnostics=[])
        if item['polarity'] not in {'support', 'refute', 'neutral'} or not isinstance(item['claim'], str):
            raise ValueError('Invalid claim or polarity')
        try:
            candidates = _locations(raw, index)
            item['candidates'] = sorted(a['id'] for a in candidates)
            item['location_status'] = 'aligned' if len(candidates) == 1 else 'ambiguous' if candidates else 'unlocated'
        except ValueError as error:
            item.update(location_status='rejected', diagnostics=[str(error)])
        if item['location_status'] != 'rejected':
            raw_facts = raw.get('facts', [])
            if not isinstance(raw_facts, list):
                raise ValueError('facts must be a list of source excerpts')
            raw_facts = list(raw_facts)
            scope = _scope(raw, index)
            for quote in raw.get('quotes', []):
                for match in re.finditer(re.escape(quote), source):
                    a, b = match.span()
                    if raw.get('location_range') is not None and (a,b)!=(raw['location_range']['start'],raw['location_range']['end']):
                        continue
                    in_scope = any(d['id'] in scope and d['start'] <= a and b <= d['end'] for d in index['declarations'])
                    if (in_scope and masked[a:b].strip() and (not raw.get('lines') or
                            set(_range_lines(index['line_starts'], a, b)) & set(raw['lines']))):
                        raw_facts.append(dict(start=a, end=b, quote=quote))
            for fact in raw_facts:
                if not isinstance(fact, dict):
                    raise ValueError('Each fact must be an object')
                a, b, quote = fact.get('start'), fact.get('end'), fact.get('quote')
                if (type(a) is not int or type(b) is not int or not 0 <= a < b <= len(source)
                        or quote != source[a:b] or not masked[a:b].strip()):
                    item['diagnostics'].append('Unverified fact excluded')
                    continue
                fid = 'E' + digest([snapshot, a, b])[:12]
                facts.setdefault(fid, dict(id=fid, start=a, end=b, quote=quote,
                                          lines=_range_lines(index['line_starts'], a, b), record_ids=[]))
                if raw['id'] not in facts[fid]['record_ids']:
                    facts[fid]['record_ids'].append(raw['id'])
                if fid not in item['fact_ids']:
                    item['fact_ids'].append(fid)
        records.append(item)
    by_id = {r['id']: r for r in records}

    def ancestors(identifier):
        pending, seen = list(graph.get(identifier, [])), set()
        while pending:
            parent = pending.pop()
            if parent not in seen:
                seen.add(parent)
                pending.extend(graph.get(parent, []))
        return seen

    for item in records:
        if item['location_status'] == 'rejected':
            continue
        identity = (item['claim'], item['category'], item['polarity'], item['candidates'])
        shared = next((c for c in claims if c['_identity'] == identity and item['candidates']
                       and any(r in ancestors(item['id']) or item['id'] in ancestors(r) for r in c['record_ids'])), None)
        if shared is None:
            shared = dict(id='C' + digest(item['id'])[:12], text=item['claim'],
                          category=item['category'], polarity=item['polarity'], record_ids=[], _identity=identity)
            claims.append(shared)
        shared['record_ids'].append(item['id'])
        item['claim_id'] = shared['id']
    for claim in claims:
        claim.pop('_identity')
    return dict(snapshot_id=snapshot, index=index, records=records, facts=list(facts.values()), claims=claims,
                raw_records=copy.deepcopy(evidence),
                external_parents=sorted({p for ps in graph.values() for p in ps if p not in by_id}),
                limitations=index['limitations'] + ['Source excerpts establish content identity, not semantic equivalence of arbitrary claims'])
