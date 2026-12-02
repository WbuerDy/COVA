"""Full evidence projection with shared verbatim sources and reversible metadata.

Short evidence names are a bijective presentation map, retained in the audit
record. No source/protection text is truncated and no analyzer warning is dropped.
Source-derived fields are implicit only after exact equality has been checked.
"""
import bisect
import copy
import re
from collections import Counter, defaultdict, deque

from contract_evidence.common.schema import digest, dumps, source_digest

REASON_PATTERN = r'^[\x20\x21\x23-\x5b\x5d-\x7e]{1,120}$'


RULES = (
    'The full_evidence dictionary is a lossless structured evidence package. '
    'Each allowed_evidence value names an evidence_sets entry: its integers index evidence_ids '
    'and identify that candidate\'s allowed citation IDs (expand any $int_runs first); '
    '{except: indexes} selects all evidence_ids except those indexes, in original universe order. '
    '$sN means strings[N]; $vN means values[N] recursively; indexes are zero-based. '
    '$object=[schema,values...] restores field names from object_schemas[schema]. '
    'Within the packed dictionary a negative integer -N denotes evidence ID EN; '
    '$number preserves a literal negative number. Arithmetic $int_runs/$ids parameters remain literal integers. '
    '$ids expands its integer list (or $int_runs) to E-prefixed evidence IDs in the same order. '
    '$literal: prefixes a literal string beginning with $. '
    'Top-level analyzer_hypothesis candidates inherit their unchanged fields from original_candidates '
    'by ID; source_review candidates question the category across every source file, with no analyzer '
    'record or asserted anchor. Each hypothesis is the category definition in labels. '
    'A $table is [schemas,rows]: each row starts with its schema index, then values '
    'for that schema\'s field names in order. Other arrays retain their order and duplicates. '
    'A $default_table=[defaults,schemas,rows] additionally restores default fields before row fields. '
    'A $column_table=[defaults,schemas,groups] restores the same records column-wise: each '
    'group is [original_row_indexes,columns] for the corresponding schema. Expand the columns, '
    'zip their values with that schema, overlay defaults, and restore original row order. '
    '$repeat=[value,count] repeats a value; $singletons wraps each expanded item in a one-item list. '
    '$int_runs expands to an ordered integer list: a scalar is literal; [first,step,count] '
    'expands that arithmetic progression, including repeated values when step=0. '
    '$matrix_by_run groups explicit tool observations by run; each row\'s candidate_id is its '
    'original matrix key, and all other fields are the unchanged observation. '
    '$matrix_from_tool_runs=true is the complete original_candidates x tool_runs matrix: '
    'record_ids are candidate.record_ids whose risk_evidence.tool_run_id equals run.id, in report order. '
    'support=unknown if run.supports is null or category=unknown, otherwise supported iff the category '
    'is in run.supports, else unsupported. scope=unknown if run.scope.files is absent, otherwise covered '
    'iff candidate.file is in it, else outside. observation=reported if record_ids is nonempty; otherwise '
    'unsupported if support or run.status is unsupported; otherwise unavailable for failed/timeout; '
    'otherwise silent only for supported+covered+ok; otherwise unknown. polarity is the sole distinct '
    'report polarity, mixed for multiple, neutral for none. run_id/tool/status come directly from the run. '
    'The dictionary root contains evidence and source_references. In source_ref/source_refs/source_pointers, '
    'integer references index source_references groups in concatenated spans order. Each group '
    'supplies source_id, mask, fields; cumulative start_deltas give absolute starts and '
    'the parallel lengths give each span length. '
    'An end_rule instead of lengths derives each end from the complete source: identifier ends '
    'at that identifier token; call ends just after its matching closing parenthesis, with comments '
    'and strings masked for balancing. These rules are used only after exact span equality checks. '
    '$name_from_ref=true restores the source call name at the first source_ref. '
    'context.$call_pages_from_source_order=32 restores deferred call page IDs: combine detailed '
    'uncertain calls and deferred_call_facts, sort by ascending numeric E-ID suffix, then stably '
    'by ascending numeric source_code_id E-suffix and first source offset; assign P1 to the first32, '
    'P2 to the next32, etc. Use positive N for EN or packed -N, never lexical E-string or negative-number order. '
    '$source_span=[source_id,start,end,mask,remaining] references complete source_files; '
    'character offsets are zero-based, end exclusive. Restore fields selected by mask: '
    '1=file from source_paths, 2=SHA256 of that source, 4=the complete inclusive line list, '
    '8=text=source[start:end], 16=quote=the same text. Remaining fields are literal. '
    'A source line is 1 plus the preceding newline count; a range ends at max(start,end-1). '
    '$call_gap=relation_id restores a call gap from that relation, then overlays the other object fields: kind is unresolved_call, '
    'ambiguous_call or dynamic_dispatch matching resolution; detail is "Runtime target or overload of " '
    '+ name + " is not established from the supplied source."; relevance=callee_specific_behavior, '
    'source_refs come from the relation, state_relation_id is its ID. '
    '$candidate_relations=[domain,source_order,scope_relation,exceptions] expands the indexed '
    'context.candidate_anchor_domains list of [candidate_id,anchor_id] pairs in order. Each pair '
    'has the stated default source_order/scope_relation; each exception [order,scope,indexes] '
    'overrides those values for the indexed pairs. All candidate bindings, scope and order are retained. '
    '$candidate_from_report names the sole report: inherit category, file, anchor_ids and '
    'alignment=location_status, record_ids=[that report], trigger="", state_variables=[]; '
    'retain the candidate\'s explicit id. $missing_id_derived restores the canonical source-derived '
    'gap ID from the unchanged candidate and gap fields; it is not a separate safety fact. '
    '$state_refs_from_roles=true restores aggregate source_refs by concatenating the state source_ref, '
    'reader source_refs and writer source_refs in that order, preserving duplicates; an integer list '
    'instead of true selects/reorders that concatenation by those indexes. '
    'Evidence aliases identify unchanged audit objects; they do not assert truth. '
    'Read guards with their scope, modifier order and continuation; library preconditions '
    'are assumptions, checks are observed, effects are conditional. State/call relationships '
    'are conservative dependencies. Tool capability null means unknown. Tool silence/failure '
    'is never counterevidence. All original analyzer claims/categories and report bindings '
    'remain in the dictionary, including auxiliary reports outside the target taxonomy. '
    'Whole-program category questions extend candidate generation; they are not tool findings. '
    'Complete source is present once. Any advertised supplement adds explicit catalogue '
    'bindings; it does not imply that source bytes were hidden. Cite only allowed_evidence '
    'for the current candidate, preferably a source ID and the decisive guard/report ID. '
    'When metadata_coverage is present, detailed uncertain-call annotations and verbatim '
    'analyzer claim details have advertised metadata pages. Every report category, detector, '
    'polarity, tool provenance, anchor and source pointer remains in the upfront index. '
    'Unread claim details are not evidence of safety. '
    'context.deferred_call_facts retains every uncertain call\'s source, targets, resolution and '
    'candidate bindings upfront; its page contains the complete repeated annotations. '
    'Request at most one available page ID for an insufficient check when that detail is needed. '
    'Supported findings must already have decisive evidence independent of requested unread pages. '
    'At most two metadata pages can be added across the entire contract workflow; complete source, guards, library '
    'conditions, state dependencies and decisive missing definitions remain present. '
    'Candidates in insufficient_ids have an unavailable modifier bound to their withdrawal '
    'operation; their authorization cannot be resolved and their verdict must remain insufficient.'
    ' Write reasons in printable ASCII, at most120 characters, without double quotes or backslashes.'
)


def _source_order(aligned):
    items = list(aligned['files'].items())
    return items[:1] + sorted(items[1:], key=lambda item: item[1]['source'])


def build_full_context(aligned, labels, taxonomy_review=True):
    """Retain grounded hypotheses and add explicitly marked taxonomy questions."""
    from contract_evidence.source.context import build_complete_context
    grounded = [copy.deepcopy(c) for c in aligned['candidates']
                if c['category'] in labels and c['alignment'] not in {'unlocated', 'rejected'}]
    context = build_complete_context(dict(aligned, candidates=grounded))
    snapshots = {path: file['snapshot_id'] for path, file in aligned['files'].items()}
    questions = []
    if taxonomy_review or not grounded or any(c['alignment'] in {'unlocated', 'rejected'}
                                             for c in aligned['candidates'] if c['category'] in labels):
        questions = [dict(id='Q' + digest(['full-method-review', category, snapshots])[:16],
            category=category, file=next(iter(aligned['files'])), scope_files=sorted(snapshots),
            anchor_ids=[], record_ids=[], alignment='source_review', origin='source_review',
            trigger='', state_variables=[]) for category in labels if category != 'no_target']
    source_ids = []
    for index, (path, file) in enumerate(_source_order(aligned), 1):
        identifier = 'S' + str(index)
        source_ids.append(identifier)
        context['code'].append(dict(id=identifier, kind='complete_source_snapshot', file=path,
            snapshot_id=file['snapshot_id'], start=0, end=len(file['source']),
            lines=list(range(1, len(file['source'].splitlines()) + 1)), text=file['source']))
    for binding in context['bindings'].values():
        binding['code_ids'] = sorted(set(binding['code_ids']) | set(source_ids))
    complete = {field: [row['id'] for row in context[collection]] for collection, field in (
        ('code', 'code_ids'), ('guards', 'guard_ids'), ('summaries', 'summary_ids'),
        ('state_relations', 'state_relation_ids'))}
    for question in questions:
        context['bindings'][question['id']] = copy.deepcopy(complete)
    context['source_review_scope'].update(origin='source_review', files=snapshots,
        categories=[q['category'] for q in questions],
        extension='Whole-program taxonomy questions extend upstream analyzer candidate coverage.')
    context['limitations'].append(
        'All provided source bytes accompany every request; optional expansions add explicit evidence bindings.')
    return grounded + questions, context


def _walk(value, transform):
    if isinstance(value, dict):
        return {transform(k): _walk(v, transform) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(v, transform) for v in value]
    return transform(value) if isinstance(value, str) else value


def compact_allowed_evidence(allowed):
    universe = sorted({value for values in allowed.values() for value in values})
    positions = {value: i for i, value in enumerate(universe)}
    sets, indexes, bindings = {}, {}, {}
    for candidate, values in allowed.items():
        key = tuple(values)
        if key not in indexes:
            indexes[key] = 'A' + str(len(indexes) + 1)
            included = [positions[value] for value in values]
            encoded = _integer_runs(included)
            if included == sorted(included):
                complement = {'except': _integer_runs([i for i in range(len(universe)) if i not in set(included)])}
                if len(dumps(complement)) < len(dumps(encoded)): encoded = complement
            sets[indexes[key]] = encoded
        bindings[candidate] = indexes[key]
    return dict(allowed_evidence=bindings, evidence_sets=sets, evidence_ids=universe)


def allowed_evidence(view):
    def indexes(value):
        if isinstance(value, dict) and 'except' in value:
            excluded = set(_expand_integers(value['except']))
            return [i for i in range(len(view['evidence_ids'])) if i not in excluded]
        return _expand_integers(value)
    return {candidate: [view['evidence_ids'][i] for i in indexes(view['evidence_sets'][key])]
            for candidate, key in view['allowed_evidence'].items()}


def _integer_runs(item):
    if len(item) < 4 or any(type(v) is not int for v in item): return item
    runs, index = [], 0
    while index < len(item):
        end = index + 1
        step = item[end] - item[index] if end < len(item) else 0
        while end < len(item) and item[end] == item[index] + (end - index) * step:
            end += 1
        if end - index >= 4:
            runs.append([item[index], step, end - index]); index = end
        else:
            runs.append(item[index]); index += 1
    encoded = {'$int_runs': runs}
    return encoded if len(dumps(encoded)) < len(dumps(item)) else item


def _expand_integers(item):
    if not isinstance(item, dict): return item
    result = []
    for run in item['$int_runs']:
        result.extend(run[0] + i * run[1] for i in range(run[2])) if isinstance(run, list) else result.append(run)
    return result


def _call_gap(relation):
    resolution = relation.get('resolution')
    if relation.get('kind') != 'call_dependency' or resolution not in {'unresolved', 'ambiguous', 'dynamic'}:
        return None
    return dict(kind={'unresolved': 'unresolved_call', 'ambiguous': 'ambiguous_call',
                      'dynamic': 'dynamic_dispatch'}[resolution],
        detail='Runtime target or overload of ' + relation['name'] + ' is not established from the supplied source.',
        relevance='callee_specific_behavior', source_refs=relation['source_refs'], state_relation_id=relation['id'])


def _role_refs(row):
    result = [row['state']['source_ref']]
    for role in ('readers', 'writers'):
        for item in row[role]: result.extend(item['source_refs'])
    return result


def _source_geometry(sources):
    from contract_evidence.source.source_index import _mask, _pairs, _CALL
    result = {}
    for source in sources:
        masked = _mask(source['source']); pairs = _pairs(masked, '(', ')')
        calls = {m.start(): (pairs[m.end()-1], re.sub(r'\s+', '', m.group(1)))
                 for m in _CALL.finditer(masked) if m.end()-1 in pairs}
        result[source['id']] = dict(call={start:end for start,(end,_) in calls.items()},
            names={start:name for start,(_,name) in calls.items()},
            identifier={m.start():m.end() for m in re.finditer(r'[A-Za-z_$][\w$]*',masked)})
    return result


def _matrix_from_runs(metadata):
    from contract_evidence.collection.candidates import _observation
    reports = defaultdict(list)
    for position, report in enumerate(metadata['risk_evidence']): reports[report['id']].append((position,report))
    result = {}
    for candidate in metadata['original_candidates']:
        matched = [report for _,report in sorted(entry for identifier in set(candidate['record_ids'])
                   for entry in reports[identifier])]
        result[candidate['id']] = [_observation(run,candidate,matched) for run in metadata['tool_runs']]
    return result


def _call_page_order(context):
    calls = [row for row in context.get('state_relations',[]) if _call_gap(row)] + context.get('deferred_call_facts',[])
    def order(identifier):
        return (0,int(identifier[1:])) if re.fullmatch(r'E[1-9][0-9]*',identifier) else (1,identifier)
    return sorted(sorted(calls,key=lambda row:order(row['id'])),
                  key=lambda row:(order(row['source_code_id']),min(r['start'] for r in row['source_refs'])))


def _fact_projection(metadata, geometry=None, paths=None):
    relations = {r['id']: r for r in metadata.get('context', {}).get('state_relations', [])}
    def visit(item):
        if isinstance(item, list): return [visit(v) for v in item]
        if not isinstance(item, dict): return copy.deepcopy(item)
        relation = relations.get(item.get('state_relation_id'))
        derived = _call_gap(relation) if relation else None
        if derived and all(key in item and item[key] == value for key, value in derived.items()):
            return dict({'$call_gap': relation['id']}, **visit({k: v for k, v in item.items() if k not in derived}))
        result = {k: visit(v) for k, v in item.items()}
        if geometry and item.get('source_refs') and 'name' in item and 'source_code_id' in item:
            ref = item['source_refs'][0]; sid = paths.get(ref.get('file'))
            if sid and geometry[sid]['names'].get(ref.get('start')) == item['name']:
                result.pop('name'); result['$name_from_ref'] = True
        if item.get('kind') == 'state_dependency':
            combined = _role_refs(item)
            if item.get('source_refs') == combined:
                result.pop('source_refs'); result['$state_refs_from_roles'] = True
            elif len(item.get('source_refs', [])) == len(combined):
                positions = defaultdict(deque)
                for i, ref in enumerate(combined): positions[dumps(ref)].append(i)
                order = []
                for ref in item['source_refs']:
                    available = positions[dumps(ref)]
                    if not available: break
                    order.append(available.popleft())
                if len(order) == len(combined):
                    result.pop('source_refs'); result['$state_refs_from_roles'] = order
        return result
    result = visit(metadata)
    context = metadata.get('context',{})
    deferred = context.get('deferred_call_facts',[])
    if deferred:
        page_ids = {row['id']:'P'+str(i//32+1) for i,row in enumerate(_call_page_order(context))}
        if all(row['page_id']==page_ids[row['id']] for row in deferred):
            result['context']['$call_pages_from_source_order'] = 32
            for row in result['context']['deferred_call_facts']: row.pop('page_id')
    reports = {r['id']: r for r in metadata.get('risk_evidence', [])}
    for i, candidate in enumerate(metadata.get('original_candidates', [])):
        refs = candidate.get('record_ids', [])
        report = reports.get(refs[0]) if len(refs) == 1 else None
        if report:
            expected = dict(id=candidate['id'], category=report['category'], file=report['file'],
                anchor_ids=report['anchor_ids'], record_ids=refs, alignment=report['location_status'],
                trigger='', state_variables=[])
            if candidate == expected:
                result['original_candidates'][i] = dict(id=candidate['id'], **{'$candidate_from_report': report['id']})
    from contract_evidence.source.context import _id
    for raw, projected in zip(metadata.get('context', {}).get('missing', []), result.get('context', {}).get('missing', [])):
        basis = {k: v for k, v in raw.items() if k != 'id'}
        if raw.get('id') == _id('missing', raw.get('candidate_id'), basis):
            projected.pop('id', None); projected['$missing_id_derived'] = True
    domains, domain_ids = [], {}
    for guard in result.get('context', {}).get('guards', []):
        rows = guard.get('candidate_relations')
        if rows and all(set(row) == {'candidate_id', 'anchor_id', 'source_order', 'scope_relation'} for row in rows):
            domain = [[row['candidate_id'], row['anchor_id']] for row in rows]
            key = dumps(domain)
            if key not in domain_ids:
                domain_ids[key] = len(domains); domains.append(domain)
            common = Counter((r['source_order'], r['scope_relation']) for r in rows).most_common(1)[0][0]
            exceptions = {}
            for i, row in enumerate(rows):
                pair = (row['source_order'], row['scope_relation'])
                if pair != common: exceptions.setdefault(pair, []).append(i)
            guard['candidate_relations'] = {'$candidate_relations': [domain_ids[key], *common,
                [[*pair, positions] for pair, positions in exceptions.items()]]}
    if domains:
        result['context']['candidate_anchor_domains'] = domains
    matrix = result.get('tool_matrix')
    if (matrix and metadata.get('original_candidates') is not None and metadata.get('tool_runs') is not None
            and matrix == _matrix_from_runs(metadata)):
        result['tool_matrix'] = {'$matrix_from_tool_runs': True}
    elif matrix and all(isinstance(rows, list) and rows for rows in matrix.values()):
        runs = [[row.get('run_id') for row in rows] for rows in matrix.values()]
        if all(run == runs[0] for run in runs) and len(set(runs[0])) == len(runs[0]):
            result['tool_matrix'] = {'$matrix_by_run': [[dict(row, candidate_id=cid)
                for cid, rows in matrix.items() for row in rows if row['run_id'] == run_id]
                for run_id in runs[0]]}
    return result


def _restore_facts(metadata, geometry=None, paths=None):
    def names(item):
        if isinstance(item,list): return [names(v) for v in item]
        if not isinstance(item,dict): return item
        result={k:names(v) for k,v in item.items() if k!='$name_from_ref'}
        if item.get('$name_from_ref'):
            ref=result['source_refs'][0]
            result['name']=geometry[paths[ref['file']]]['names'][ref['start']]
        return result
    metadata=names(metadata)
    context=metadata.get('context',{})
    if context.pop('$call_pages_from_source_order',None):
        page_ids={row['id']:'P'+str(i//32+1) for i,row in enumerate(_call_page_order(context))}
        for row in context['deferred_call_facts']: row['page_id']=page_ids[row['id']]
    relations = {r['id']: r for r in metadata.get('context', {}).get('state_relations', [])}
    def visit(item):
        if isinstance(item, list): return [visit(v) for v in item]
        if not isinstance(item, dict): return item
        if '$call_gap' in item:
            return dict(copy.deepcopy(_call_gap(relations[item['$call_gap']])),
                        **visit({k: v for k, v in item.items() if k != '$call_gap'}))
        result = {k: visit(v) for k, v in item.items() if k != '$state_refs_from_roles'}
        if '$state_refs_from_roles' in item:
            combined = _role_refs(result)
            order = item['$state_refs_from_roles']
            result['source_refs'] = combined if order is True else [combined[i] for i in order]
        return result
    result = visit(metadata)
    reports = {r['id']: r for r in result.get('risk_evidence', [])}
    for i, candidate in enumerate(result.get('original_candidates', [])):
        if '$candidate_from_report' in candidate:
            report = reports[candidate['$candidate_from_report']]
            result['original_candidates'][i] = dict(id=candidate['id'], category=report['category'], file=report['file'],
                anchor_ids=report['anchor_ids'], record_ids=[report['id']], alignment=report['location_status'],
                trigger='', state_variables=[])
    from contract_evidence.source.context import _id
    for gap in result.get('context', {}).get('missing', []):
        if gap.pop('$missing_id_derived', False):
            gap['id'] = _id('missing', gap['candidate_id'], gap)
    domains = result.get('context', {}).pop('candidate_anchor_domains', [])
    for guard in result.get('context', {}).get('guards', []):
        rows = guard.get('candidate_relations')
        if isinstance(rows, dict) and set(rows) == {'$candidate_relations'}:
            domain, order, scope, exceptions = rows['$candidate_relations']
            records = [dict(candidate_id=cid, anchor_id=anchor, source_order=order, scope_relation=scope)
                       for cid, anchor in domains[domain]]
            for order, scope, indexes in exceptions:
                for index in indexes: records[index].update(source_order=order, scope_relation=scope)
            guard['candidate_relations'] = records
    matrix = result.get('tool_matrix', {})
    if isinstance(matrix, dict) and matrix == {'$matrix_from_tool_runs': True}:
        result['tool_matrix'] = _matrix_from_runs(result)
    elif isinstance(matrix, dict) and set(matrix) == {'$matrix_by_run'}:
        restored = {}
        for group in matrix['$matrix_by_run']:
            for row in group:
                restored.setdefault(row['candidate_id'], []).append({k: v for k, v in row.items() if k != 'candidate_id'})
        result['tool_matrix'] = restored
    return result


def _reference_projection(metadata, geometry):
    references, indexes = [], {}
    def reference(item):
        if not isinstance(item, dict) or set(item) != {'$source_span'}: return visit(item)
        value = item['$source_span']
        key = dumps(value)
        if key not in indexes:
            indexes[key] = len(references); references.append(value)
        return indexes[key]
    def visit(item):
        if isinstance(item, list): return [visit(v) for v in item]
        if not isinstance(item, dict): return item
        return {k: [reference(v) for v in value] if k in {'source_refs', 'source_pointers'} and isinstance(value, list)
                else reference(value) if k == 'source_ref' and isinstance(value, dict)
                else visit(value) for k, value in item.items()}
    projected = visit(metadata)
    groups, group_ids, old_groups = [], {}, []
    for index, (sid, start, end, mask, fields) in enumerate(references):
        rule = next((rule for rule in ('identifier','call') if geometry[sid][rule].get(start)==end),None)
        key = dumps([sid, mask, fields,rule])
        if key not in group_ids:
            group_ids[key] = len(groups)
            groups.append(dict(source_id=sid, mask=mask, fields=fields, spans=[],end_rule=rule))
            old_groups.append([])
        group = group_ids[key]
        groups[group]['spans'].append([start, end - start]); old_groups[group].append(index)
    for group, old in zip(groups, old_groups):
        ordered = sorted(zip(group['spans'], old))
        old[:] = [index for _, index in ordered]
        spans = [span for span, _ in ordered]
        group.pop('spans')
        starts = [span[0] for span in spans]
        group['start_deltas'] = [value - (starts[i - 1] if i else 0) for i, value in enumerate(starts)]
        if not group['end_rule']:
            group.pop('end_rule'); group['lengths'] = [span[1] for span in spans]
    remap = {old: new for new, old in enumerate(i for group in old_groups for i in group)}
    def remap_refs(item):
        if isinstance(item, list): return [remap_refs(v) for v in item]
        if not isinstance(item, dict): return item
        return {k: [remap[v] if type(v) is int else remap_refs(v) for v in value]
                if k in {'source_refs', 'source_pointers'} and isinstance(value, list)
                else remap[value] if k == 'source_ref' and type(value) is int
                else remap_refs(value) for k, value in item.items()}
    return dict(evidence=remap_refs(projected), source_references=groups)


def _restore_references(projected, geometry):
    references = []
    for group in projected['source_references']:
        start = 0
        for index, delta in enumerate(group['start_deltas']):
            start += delta
            end=(geometry[group['source_id']][group['end_rule']][start] if 'end_rule' in group else start+group['lengths'][index])
            references.append({'$source_span': [group['source_id'], start, end, group['mask'], group['fields']]})
    def visit(item):
        if isinstance(item, list): return [visit(v) for v in item]
        if not isinstance(item, dict): return item
        return {k: [copy.deepcopy(references[v]) if type(v) is int else visit(v) for v in value]
                if k in {'source_refs', 'source_pointers'} and isinstance(value, list)
                else copy.deepcopy(references[value]) if k == 'source_ref' and type(value) is int
                else visit(value) for k, value in item.items()}
    return visit(projected['evidence'])


def _span_projection(value, sources, paths):
    by_id = {s['id']: s for s in sources}
    snapshots = {s['id']: source_digest(s['source']) for s in sources}
    starts = {s['id']: [0] + [i + 1 for i, ch in enumerate(s['source']) if ch == '\n'] for s in sources}

    def visit(item):
        if isinstance(item, list):
            return [visit(v) for v in item]
        if not isinstance(item, dict):
            return copy.deepcopy(item)
        sid = paths.get(item.get('file'))
        start, end = item.get('start'), item.get('end')
        if sid and type(start) is int and type(end) is int and 0 <= start <= end <= len(by_id[sid]['source']):
            source = by_id[sid]['source']
            rest = copy.deepcopy(item)
            mask = 1
            for field in ('file', 'start', 'end'):
                rest.pop(field)
            snapshot = snapshots[sid]
            if rest.get('snapshot_id') == snapshot:
                rest.pop('snapshot_id'); mask |= 2
            lines = list(range(bisect.bisect_right(starts[sid], start),
                               bisect.bisect_right(starts[sid], max(start, end - 1)) + 1))
            if rest.get('lines') == lines:
                rest.pop('lines'); mask |= 4
            for field, flag in (('text', 8), ('quote', 16)):
                if field in rest and rest[field] == source[start:end]:
                    rest.pop(field); mask |= flag
            return {'$source_span': [sid, start, end, mask, visit(rest)]}
        return {k: visit(v) for k, v in item.items()}
    return visit(value)


def _expand_spans(value, sources, paths):
    by_id = {s['id']: s for s in sources}
    snapshots = {s['id']: source_digest(s['source']) for s in sources}
    reverse_paths = {sid: path for path, sid in paths.items()}
    starts = {s['id']: [0] + [i + 1 for i, ch in enumerate(s['source']) if ch == '\n'] for s in sources}

    def visit(item):
        if isinstance(item, list):
            return [visit(v) for v in item]
        if not isinstance(item, dict):
            return item
        if set(item) == {'$source_span'}:
            sid, start, end, mask, rest = item['$source_span']
            source = by_id[sid]['source']
            result = dict(start=start, end=end)
            if mask & 1: result['file'] = reverse_paths[sid]
            if mask & 2: result['snapshot_id'] = snapshots[sid]
            if mask & 4:
                result['lines'] = list(range(bisect.bisect_right(starts[sid], start),
                                            bisect.bisect_right(starts[sid], max(start, end - 1)) + 1))
            if mask & 8: result['text'] = source[start:end]
            if mask & 16: result['quote'] = source[start:end]
            result.update(visit(rest))
            return result
        return {k: visit(v) for k, v in item.items()}
    return visit(value)


def _pack(value):
    strings, objects, shapes = Counter(), Counter(), Counter()
    def count(item):
        if isinstance(item, str):
            strings[item] += 1
        elif isinstance(item, (dict, list)):
            if isinstance(item, dict) and len(item) >= 2 and not any(k.startswith('$') for k in item):
                shapes[tuple(sorted(item))] += 1
            key = dumps(item)
            if len(key) >= 60: objects[key] += 1
            for child in (item.values() if isinstance(item, dict) else item): count(child)
    count(value)
    symbols = sorted(s for s, count in strings.items() if count > 1 and len(s) >= 12 and not s.startswith('$'))
    symbol_ids = {s: '$s' + str(i) for i, s in enumerate(symbols)}
    schemas = [list(keys) for keys, amount in sorted(shapes.items())
               if amount >= 3 and (len(dumps(keys)) - 10) * (amount - 1) > len(dumps(keys)) + 40]
    schema_ids = {tuple(keys): i for i, keys in enumerate(schemas)}
    references, values = {}, []

    def encode(item, defining=False):
        if isinstance(item, str):
            if item.startswith('$'): return '$literal:' + item
            if re.fullmatch(r'E[1-9][0-9]*', item): return -int(item[1:])
            return symbol_ids.get(item, item)
        if type(item) is int and item < 0: return {'$number': item}
        if not isinstance(item, (dict, list)): return item
        key = dumps(item)
        if not defining and objects[key] > 1:
            if key not in references:
                references[key] = len(values)
                values.append(None)
                values[references[key]] = encode(item, True)
            return '$v' + str(references[key])
        if isinstance(item, dict):
            shape = tuple(sorted(item))
            if shape in schema_ids:
                return {'$object': [schema_ids[shape]] + [encode(item[k]) for k in shape]}
            return {k: encode(v) for k, v in item.items()}
        if len(item) >= 4 and all(isinstance(v, str) and re.fullmatch(r'E(?:0|[1-9][0-9]*)', v) for v in item):
            ids = {'$ids': _integer_runs([int(v[1:]) for v in item])}
            if len(dumps(ids)) < len(dumps(item)): return ids
        if len(item) >= 4 and all(type(v) is int for v in item):
            encoded = _integer_runs(item)
            if isinstance(encoded, dict): return encoded
        if len(item) >= 4 and all(dumps(v) == dumps(item[0]) for v in item):
            return {'$repeat': [encode(item[0]), len(item)]}
        if len(item) >= 4 and all(isinstance(v, list) and len(v) == 1 for v in item):
            return {'$singletons': encode([v[0] for v in item])}
        if len(item) >= 2 and all(isinstance(v, dict) for v in item):
            defaults = {}
            for field in set.intersection(*(set(v) for v in item)):
                counts = Counter(dumps(row[field]) for row in item)
                common, amount = counts.most_common(1)[0]
                if amount >= max(2, len(item) // 2):
                    defaults[field] = next(row[field] for row in item if dumps(row[field]) == common)
            schemas, indexes, rows, grouped = [], {}, [], []
            for position, row in enumerate(item):
                schema = tuple(sorted(k for k in row if k not in defaults or dumps(row[k]) != dumps(defaults[k])))
                if schema not in indexes:
                    indexes[schema] = len(schemas); schemas.append(list(schema))
                    grouped.append([])
                grouped[indexes[schema]].append(position)
                rows.append([indexes[schema]] + [encode(row[k]) for k in schema])
            encoded_defaults = encode(defaults)
            row_table = ({'$default_table': [encoded_defaults, schemas, rows]} if defaults
                         else {'$table': [schemas, rows]})
            if len(item) < 4: return row_table
            groups = [[encode(positions), [encode([item[i][field] for i in positions]) for field in schema]]
                      for schema, positions in zip(schemas, grouped)]
            column_table = {'$column_table': [encoded_defaults, schemas, groups]}
            return min((row_table, column_table), key=lambda value: len(dumps(value)))
        return [encode(v) for v in item]
    root = encode(value)
    return dict(format='full-evidence-dictionary-v2', strings=symbols, values=values,
                object_schemas=schemas, root=root)


def _unpack(packed):
    if packed.get('format') != 'full-evidence-dictionary-v2':
        raise ValueError('Unknown full-method dictionary format')
    def decode(item):
        if type(item) is int and item < 0: return 'E' + str(-item)
        if isinstance(item, str):
            if item.startswith('$literal:'): return item[len('$literal:'):]
            if re.fullmatch(r'\$s\d+', item): return packed['strings'][int(item[2:])]
            if re.fullmatch(r'\$v\d+', item): return decode(packed['values'][int(item[2:])])
            return item
        if isinstance(item, list): return [decode(v) for v in item]
        if not isinstance(item, dict): return item
        if set(item) == {'$number'}: return item['$number']
        if set(item) == {'$object'}:
            row = item['$object']
            return dict(zip(packed['object_schemas'][row[0]], (decode(v) for v in row[1:])))
        if set(item) == {'$ids'}:
            return ['E' + str(n) for n in _expand_integers(item['$ids'])]
        if set(item) == {'$int_runs'}:
            return _expand_integers(item)
        if set(item) == {'$repeat'}:
            value, count = item['$repeat']
            return [copy.deepcopy(decode(value)) for _ in range(count)]
        if set(item) == {'$singletons'}:
            return [[value] for value in decode(item['$singletons'])]
        if set(item) == {'$column_table'}:
            defaults, schemas, groups = item['$column_table']
            restored = {}
            for schema, (positions, columns) in zip(schemas, groups):
                positions, columns = decode(positions), [decode(column) for column in columns]
                for i, position in enumerate(positions):
                    restored[position] = dict(decode(defaults), **{field: column[i] for field, column in zip(schema, columns)})
            return [restored[i] for i in range(len(restored))]
        if set(item) == {'$table'}:
            schemas, rows = item['$table']
            return [dict(zip(schemas[row[0]], (decode(v) for v in row[1:]))) for row in rows]
        if set(item) == {'$default_table'}:
            defaults, schemas, rows = item['$default_table']
            return [dict(decode(defaults), **dict(zip(schemas[row[0]], (decode(v) for v in row[1:])))) for row in rows]
        return {k: decode(v) for k, v in item.items()}
    return decode(packed['root'])


def project_metadata(metadata, sources, source_paths, canonical_ids=None):
    """Encode semantic metadata; canonical hashes/IDs remain in the audit map."""
    identifiers, literal_strings = set(), set()
    def gather(item):
        if isinstance(item, dict):
            for key, value in item.items():
                literal_strings.add(key)
                if key != 'snapshot_id' and (key == 'id' or key.endswith('_id')) and isinstance(value, str):
                    identifiers.add(value)
                elif key.endswith('_ids') and isinstance(value, list):
                    identifiers.update(v for v in value if isinstance(v, str))
                gather(value)
        elif isinstance(item, list):
            for value in item: gather(value)
        elif isinstance(item, str):
            literal_strings.add(item)
    gather(metadata)
    active_candidates = set(metadata.get('context', {}).get('bindings', {}))
    identifiers = sorted(i for i in identifiers if i not in active_candidates and not re.fullmatch(r'S[1-9][0-9]*', i))
    aliases, number = {}, 0
    for identifier in identifiers:
        number += 1
        while 'E' + str(number) in literal_strings:
            number += 1
        aliases[identifier] = 'E' + str(number)
    if canonical_ids is not None:
        aliases = {canonical: alias for alias, canonical in canonical_ids.items()}
    geometry = _source_geometry(sources)
    span_view = _span_projection(_fact_projection(metadata,geometry,source_paths), sources, source_paths)
    projected = _walk(_reference_projection(span_view,geometry), lambda value: aliases.get(value, value))
    packed = _pack(projected)
    packed['source_paths'] = dict(source_paths)
    audit = dict(canonical_ids={alias: identifier for identifier, alias in aliases.items()},
                 metadata_sha256=digest(metadata), source_paths=dict(source_paths))
    return packed, audit


def expand_metadata(packed, sources, audit):
    result = _walk(_unpack(packed), lambda value: audit['canonical_ids'].get(value, value))
    geometry = _source_geometry(sources)
    return _restore_facts(_expand_spans(_restore_references(result,geometry), sources, audit['source_paths']),geometry,audit['source_paths'])


def _pages(metadata):
    optional = [r for r in metadata['context']['state_relations']
                if r['kind'] == 'call_dependency' and r.get('resolution') in {'unresolved', 'dynamic', 'ambiguous'}]
    optional.sort(key=lambda row: (row['source_code_id'],
                                  min(ref['start'] for ref in row['source_refs'])))
    claim_details = list(metadata['risk_evidence'])
    pages = []
    for kind, items, width in (('uncertain_call_annotations', optional, 32), ('analyzer_claims', claim_details, 4)):
        for start in range(0, len(items), width):
            rows = items[start:start + width]
            page = dict(id='P' + str(len(pages) + 1), kind=kind,
                record_ids=[r['id'] for r in rows],
                names=sorted({r.get('name', r.get('detector', r.get('category'))) for r in rows}))
            if kind == 'uncertain_call_annotations':
                refs = [ref for row in rows for ref in row['source_refs']]
                page['source_ranges'] = [dict(file=file, start=min(r['start'] for r in refs if r['file'] == file),
                    end=max(r['end'] for r in refs if r['file'] == file)) for file in sorted({r['file'] for r in refs})]
            pages.append(page)
    return pages


def render_view(view, audit, extras=()):
    """Materialize precisely the advertised metadata pages already requested."""
    if not audit.get('metadata_pages'):
        if extras: raise ValueError('No metadata pages are available')
        return copy.deepcopy(view)
    pages = {p['id']: p for p in audit['metadata_pages']}
    if set(extras) - set(pages): raise ValueError('Unknown metadata page')
    missing = {identifier: page for page in pages.values() if page['id'] not in extras
               for identifier in page['record_ids']}
    omitted_relations = {identifier for identifier, page in missing.items()
                         if page['kind'] == 'uncertain_call_annotations'}
    metadata = copy.deepcopy(audit['complete_metadata'])
    context = metadata['context']
    if omitted_relations:
        candidate_bindings = defaultdict(set)
        for gap in context['missing']:
            if gap.get('state_relation_id') in omitted_relations:
                candidate_bindings[gap['state_relation_id']].add(gap['candidate_id'])
        context['deferred_call_facts'] = [dict(
            {k: row[k] for k in ('id', 'name', 'source_code_id', 'target_code_ids', 'source_refs', 'resolution')},
            page_id=missing[row['id']]['id'], candidate_ids=sorted(candidate_bindings[row['id']]),
            meaning='Runtime target or overload is uncertain; detailed facts remain in the advertised page.')
            for row in context['state_relations'] if row['id'] in omitted_relations]
    context['state_relations'] = [r for r in context['state_relations'] if r['id'] not in omitted_relations]
    for binding in context['bindings'].values():
        omitted = set(binding['state_relation_ids']) & omitted_relations
        binding['state_relation_ids'] = [i for i in binding['state_relation_ids'] if i not in omitted_relations]
        if omitted:
            binding['optional_relation_page_ids'] = sorted({missing[i]['id'] for i in omitted})
    context['missing'] = [g for g in context['missing'] if g.get('state_relation_id') not in omitted_relations]
    context['source_review_scope']['unresolved_facts'] = [
        g for g in context['source_review_scope']['unresolved_facts'] if g.get('state_relation_id') not in omitted_relations]
    for report in metadata['risk_evidence']:
        if report['id'] in missing and missing[report['id']]['kind'] == 'analyzer_claims':
            report.pop('claim', None)
            report.update(claim_page_id=missing[report['id']]['id'], claim_status='available_in_advertised_metadata_page')
    packed, _ = project_metadata(metadata, view['source_files'], audit['source_paths'], audit['canonical_ids'])
    result = dict(view, full_evidence=packed,
        metadata_coverage=dict(complete_source=True, all_guards_summaries_state_dependencies=True,
            included_page_ids=sorted(extras), unread_page_ids=sorted(set(pages) - set(extras)),
            unread_meaning='Optional metadata remains available; unread detail is not evidence of safety.'))
    return result


def page_catalog(audit, extras=()):
    """Present index entries without repeatedly transporting canonical hashes."""
    aliases = {canonical: alias for alias, canonical in audit['canonical_ids'].items()}
    return [_walk(dict({k: v for k, v in page.items() if k != 'record_ids'}, record_count=len(page['record_ids'])),
                  lambda value: aliases.get(value, value))
            for page in audit.get('metadata_pages', []) if page['id'] not in extras]


def build_view(record, aligned, candidates, context, tokenizer=None, context_window=None,
               max_output_tokens=4096):
    from contract_evidence.baselines.direct_baseline import source_material, source_material_sha256
    sources = source_material(record)
    source_paths = {path: 'S' + str(i) for i, (path, _) in enumerate(_source_order(aligned), 1)}
    metadata = dict(context=context, risk_evidence=aligned['risk_evidence'],
        original_candidates=aligned['candidates'], tool_runs=aligned['tool_runs'], tool_matrix=aligned['tool_matrix'],
        taxonomy_mapping=dict(policy='Original categories retained; auxiliary alerts inform explicitly named taxonomy questions.',
            unmapped_report_ids=[r['id'] for r in aligned['risk_evidence']
                                 if r['category'] not in {c['category'] for c in candidates}]))
    packed, audit = project_metadata(metadata, sources, source_paths)
    aliases = {canonical: alias for alias, canonical in audit['canonical_ids'].items()}
    originals = {c['id']: c for c in aligned['candidates']}
    projected = []
    for candidate in candidates:
        original = originals.get(candidate['id'])
        if candidate.get('origin') == 'source_review' or original == {k: v for k, v in candidate.items() if k != 'hypothesis'}:
            projected.append(dict(id=candidate['id'], category=candidate['category'],
                                  origin=candidate.get('origin', 'analyzer_hypothesis')))
        else:
            projected.append(_walk(candidate, lambda value: aliases.get(value, value)))
    allowed = {}
    for c in candidates:
        identifiers = set(source_paths.values())
        if c.get('origin') == 'source_review':
            identifiers.update(g['id'] for g in context['guards'])
            identifiers.update(s['id'] for s in context['summaries'])
        if c.get('origin') != 'source_review':
            binding = context['bindings'][c['id']]
            identifiers.update(c['record_ids'])
            identifiers.update(binding['guard_ids'])
            identifiers.update(binding['summary_ids'])
            identifiers.update(r['id'] for r in context['state_relations']
                               if r['kind'] == 'state_dependency' and r['id'] in binding['state_relation_ids'])
        allowed[c['id']] = sorted(aliases.get(identifier, identifier) for identifier in identifiers)
    audit.update(source_material_sha256=source_material_sha256(record),
                 projection='complete_source_and_lossless_structured_evidence',
                 candidate_generation_extension=context['source_review_scope']['extension'])
    audit['allowed_evidence'] = allowed
    view = dict(source_files=sources, candidates=projected, **compact_allowed_evidence(allowed),
                full_evidence=packed, representation_rules=RULES)
    from contract_evidence.source.source_prompt import build_view as source_constraints
    requirements = {k: context[k] for k in ('code', 'guards', 'missing')}
    view['insufficient_ids'] = source_constraints(aligned, candidates, requirements)['insufficient_ids']
    if tokenizer is not None:
        reserve = max_output_tokens + 184 * len(candidates) + 3000
        messages = [dict(role='system', content=RULES), dict(role='user', content=dumps(view))]
        if tokenizer.count(messages) + reserve > context_window:
            pages = _pages(metadata)
            if pages:
                audit.update(metadata_pages=pages, complete_metadata=metadata)
                view = render_view(view, audit)
    return view, audit


def expand_view(view, audit):
    """Decode model-visible evidence for semantic audits and regression tests."""
    return expand_metadata(view['full_evidence'], view['source_files'], audit)
