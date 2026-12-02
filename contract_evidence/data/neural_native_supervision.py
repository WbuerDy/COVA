"""Conservative external-native supervision; never opens benchmark or test rows.

The original train/validation compiler inputs and frozen connected components
are authoritative. Native alarms remain weak evidence, never safety labels.
"""
from collections import defaultdict
import copy
import json
from pathlib import Path, PurePosixPath

from contract_evidence.learning.small_model_training import file_sha256, sha256
from contract_evidence.learning.neural_anchor_schema import ALLOWED_SWC_IDS
from contract_evidence.collection.alignment_context import STYLE_RULES
from contract_evidence.common.taxonomy import TOOL_CATEGORY_MAPS

SCHEMA = 'neural-native-supervision-v1'
MINIMUM_YIELD = {'train': {'targets': 30, 'groups': 10},
                 'validation': {'targets': 10, 'groups': 5}}


def frozen_assignments(frozen):
    hashes, groups = frozen['source_hashes'], frozen['groups']
    if len(hashes) != len(groups):
        raise ValueError('frozen source/group length mismatch')
    assigned, by_group, denied = {}, {}, set()
    for source_hash, group in zip(hashes, groups):
        if group.get('split') not in {'train', 'validation', 'test'} or type(group.get('excluded')) is not bool:
            raise ValueError('invalid frozen assignment')
        if source_hash in assigned and assigned[source_hash] != group:
            raise ValueError('conflicting frozen source assignments')
        key = group['group_id']
        state = (group['split'], group['excluded'])
        if key in by_group and by_group[key] != state:
            raise ValueError('conflicting frozen group assignments')
        assigned[source_hash], by_group[key] = dict(group), state
        if group['excluded'] or group['split'] == 'test': denied.add(key)
    return assigned, denied


def validate_compiler_cache(row, cache):
    """Verify complete original inputs, executable and every query byte binding."""
    p = row['provenance']; filename = cache['filename']; inp = cache['input']
    files = inp.get('sources', {})
    if filename not in files or any(set(v) != {'content'} or not isinstance(v['content'], str) for v in files.values()):
        raise ValueError('original literal compiler sources required')
    for name in files:
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or '\\' in name or not path.parts:
            raise ValueError('compiler source path must be unchanged relative filename')
    source = files[filename]['content']; source_hash = sha256(source)
    binding = dict(filename=filename, input_sha256=sha256(inp), source_sha256=source_hash)
    expected = {'compiler_primary_filename': filename, 'compiler_input_sha256': binding['input_sha256'],
                'source_sha256': source_hash, 'compiler_source_id': cache['source_id'],
                'compiler_sha256': cache['compiler_sha256'], 'compiler': cache['compiler']}
    if any(p.get(k) != v for k, v in expected.items()) or any(cache.get(k) != v for k, v in binding.items()):
        raise ValueError('compiler cache provenance/input mismatch')
    if cache.get('cache_binding') != binding or p.get('compiler_cache_key') != sha256(binding):
        raise ValueError('compiler cache key mismatch')
    binary = Path(cache['compiler_path'])
    if not binary.is_file() or file_sha256(binary) != cache['compiler_sha256']:
        raise ValueError('compiler binary hash mismatch')
    ast = cache['ast']; sid = cache['source_id']
    if type(sid) is not int or ast.get('nodeType') != 'SourceUnit' or ast.get('absolutePath') != filename:
        raise ValueError('primary AST filename/source id mismatch')
    try:
        root_start, root_length, root_sid = map(int, ast['src'].split(':'))
    except (KeyError, ValueError, AttributeError):
        raise ValueError('invalid primary AST source coordinates') from None
    if root_sid != sid or not 0 <= root_start <= root_start + root_length <= len(source.encode()):
        raise ValueError('primary AST source id/range mismatch')
    nodes = {}
    def visit(value):
        if isinstance(value, dict):
            if type(value.get('id')) is int and 'nodeType' in value:
                if value['id'] in nodes: raise ValueError('duplicate AST identity')
                nodes[value['id']] = value
            for child in value.values():
                if isinstance(child, (dict, list)): visit(child)
        elif isinstance(value, list):
            for child in value: visit(child)
    visit(ast)
    raw = source.encode()
    for node in row['query']['allowed_nodes']:
        ident = node['ast_node_id']; actual = nodes.get(ident); bound = row['query']['bindings'][str(ident)]
        if actual is None: raise ValueError('query AST missing from original compiler output')
        start, length, node_sid = map(int, actual['src'].split(':'))
        if (node_sid != sid or bound['start'] != start or bound['end'] != start + length
                or bound['kind'] != actual['nodeType'] or bound['snapshot_id'] != source_hash
                or not 0 <= start < start + length <= len(raw)):
            raise ValueError('query original byte coordinates mismatch')
        # Old public queries use contract.sol as their stable prompt alias; the
        # actual original primary filename remains in compiler provenance.
        raw[start:start + length].decode('utf-8')
    return dict(source=source, source_sha256=source_hash, filename=filename,
                dependencies={n: v['content'] for n, v in files.items() if n != filename},
                input_sha256=binding['input_sha256'], input=copy.deepcopy(inp),
                compiler=cache['compiler'], compiler_path=str(binary),
                compiler_sha256=cache['compiler_sha256'], source_id=sid,
                compiler_cache_key=p['compiler_cache_key'])


def build_native_allowlist(corpus_directory, *, root=None, expected_counts=None):
    """Read only train/validation rows and immutable exclusion/split metadata."""
    corpus = Path(corpus_directory).resolve(); root = Path(root or Path.cwd()).resolve()
    accessed = []
    def read(path):
        path = Path(path); accessed.append(str(path)); return json.loads(path.read_text())
    manifest = read(corpus / 'manifest.json')
    if manifest.get('protocol') != 'neural-anchors-v1' or manifest.get('compiler_binding_schema') != 'primary-source-v2':
        raise ValueError('original primary-source-v2 corpus required')
    assigned, denied = frozen_assignments(read(corpus / 'frozen-groups.json'))
    hits = read(corpus / 'frozen-exclusion-hits.json')
    bound_inputs = {}
    for name, expected in manifest['inputs'].items():
        # Acquisition files and old corpora are not source selectors. Only the
        # authoritative all-family exclusion scope/index are required here.
        if Path(name).name != 'elsa-exclusion-scope.json' and not Path(name).name.startswith('exclusion-index'):
            continue
        path = Path(name) if Path(name).is_absolute() else root / name
        accessed.append(str(path))
        if file_sha256(path) != expected: raise ValueError('stale ELSA exclusion scope/index hash')
        bound_inputs[str(path)] = expected
    if len(bound_inputs) != 2: raise ValueError('both all-ELSA exclusion scope and index bindings required')
    sources, counts = {}, {}
    rows_by_source = defaultdict(list)
    for split in ('train', 'validation'):
        path = corpus / (split + '.jsonl'); accessed.append(str(path))
        if file_sha256(path) != manifest['outputs'][split]['sha256']: raise ValueError('stale original split hash')
        for line in path.read_text().splitlines():
            if not line.strip(): continue
            row = json.loads(line); p = row['provenance']; h = p['source_sha256']
            frozen = assigned.get(h)
            if (not frozen or frozen['split'] != split or frozen['excluded']
                    or frozen['group_id'] in denied or frozen['group_id'] != p['group_id']
                    or p.get('assigned_split') != split or h not in hits or hits[h]):
                raise ValueError('source rejected by frozen holdout/ELSA exclusion assignment')
            cache_path = corpus / 'compiler' / (p['compiler_cache_key'] + '.json')
            checked = validate_compiler_cache(row, read(cache_path))
            item = dict(checked, split=split, group_id=p['group_id'], compiler_cache_path=str(cache_path),
                        compiler_cache_sha256=file_sha256(cache_path))
            if h in sources and sources[h] != item: raise ValueError('conflicting primary source/compiler assignment')
            sources[h] = item; rows_by_source[h].append(row)
        selected = [s for s in sources.values() if s['split'] == split]
        counts[split] = dict(sources=len(selected), groups=len({s['group_id'] for s in selected}))
    expected_counts = expected_counts or {'train': {'sources': 218, 'groups': 147}, 'validation': {'sources': 53, 'groups': 39}}
    if counts != expected_counts: raise ValueError('unexpected admitted train/validation source inventory')
    entries = [dict(sources[h], public_rows=rows_by_source[h]) for h in sorted(sources)]
    sealed = dict(schema='neural-native-allowlist-v1', original_manifest_sha256=file_sha256(corpus / 'manifest.json'),
                  original_corpus=str(corpus), counts=counts, sources=entries,
                  denied_test_groups=sorted(g for g in denied if any(a['group_id'] == g and a['split'] == 'test' for a in assigned.values())),
                  denied_groups=sorted(denied), exclusion_inputs=bound_inputs,
                  frozen_inputs={n: file_sha256(corpus / n) for n in ('frozen-groups.json', 'frozen-exclusion-hits.json')},
                  accessed_files=sorted(set(accessed)))
    sealed['integrity_sha256'] = sha256(sealed)
    return sealed


def classify_native_match(report, positive):
    rule = report.get('native_rule_id', report.get('detector', report.get('rule_id', '')))
    tool = report.get('source', report.get('tool'))
    if (tool, rule) in STYLE_RULES:
        return dict(accepted=False, reason='reviewed_style_rule')
    if not positive.get('geometry_verified'):
        return dict(accepted=False, reason='unverified_operation_geometry')
    if positive.get('quality') not in {'exact_quoted_operation', 'source_bound_operation'}:
        return dict(accepted=False, reason='ambiguous_public_accusation')
    category = TOOL_CATEGORY_MAPS.get(tool, {}).get(rule, report.get('category', 'unknown'))
    if category in ALLOWED_SWC_IDS and category != positive['target']['swc_id']:
        return dict(accepted=False, reason='incompatible_known_category')
    if category not in ALLOWED_SWC_IDS and category != 'unknown':
        return dict(accepted=False, reason='incompatible_native_category')
    return dict(accepted=True, quality='known_swc_auxiliary' if category in ALLOWED_SWC_IDS else 'unmapped_rule_risk_context',
                reason=None, native_category=category)


def summarize_native_yield(matches):
    result = dict(deployable={}, auxiliary={}, minimum=copy.deepcopy(MINIMUM_YIELD))
    for quality, field in [('unmapped_rule_risk_context', 'deployable'), ('known_swc_auxiliary', 'auxiliary')]:
        for split in ('train', 'validation'):
            rows = [r for r in matches if r['split'] == split and r['quality'] == quality]
            result[field][split] = dict(targets=len({(r['source_sha256'], r['finding_id'], r['atomic_group_id']) for r in rows}),
                                        groups=len({r['group_id'] for r in rows}))
    result['training_authorized'] = all(result['deployable'][s][key] >= threshold
        for s, limits in MINIMUM_YIELD.items() for key, threshold in limits.items())
    return result


def bind_public_positive(row, *, source, index, file_path, groups=None):
    """Rebind a published operation uniquely to fresh actual compiler geometry."""
    from contract_evidence.collection.neural_target_groups import source_target_groups
    from contract_evidence.learning.small_model_schema import strip_comments
    from contract_evidence.data.neural_anchor_corpus import _compatible
    import re
    p = row['provenance']; target = row['target']; anchor = p.get('annotation_anchor') or {}
    if target.get('ast_node_id') is None: return dict(accepted=False, reason='scoped_zero_is_not_native_negative')
    method = anchor.get('method')
    if method not in {'exact_unique_operation_quote', 'historical_yaml_line'}:
        return dict(accepted=False, reason='ambiguous_public_accusation')
    if p.get('source_sha256') != sha256(source): return dict(accepted=False, reason='public_source_hash_mismatch')
    bound = row['query']['bindings'].get(str(target['ast_node_id']))
    if not bound: return dict(accepted=False, reason='public_target_binding_missing')
    raw = source.encode(); a, b = bound['start'], bound['end']
    try:
        start, end = len(raw[:a].decode()), len(raw[:b].decode())
        code = raw[a:b].decode()
    except UnicodeError: return dict(accepted=False, reason='invalid_public_utf8_boundary')
    if not 0 <= a < b <= len(raw): return dict(accepted=False, reason='invalid_public_byte_range')
    all_groups = groups if groups is not None else source_target_groups(source=source,index=index,file_path=file_path)
    matches = [value for value in all_groups.values()
        if value['source_ast_binding']['start'] == start and value['source_ast_binding']['end'] == end
        and value['source_ast_binding']['kind'] == bound['kind']]
    if len(matches) != 1: return dict(accepted=False, reason='fresh_compiler_target_not_unique')
    entry = matches[0]
    if not entry['eligible']: return dict(accepted=False, reason='public_target_without_supported_atomic_boundary')
    node = entry['source_ast_binding']
    compat = dict(kind=node['kind'], code=code, callee=code)
    # This check accepts only the established source-compatible operation
    # categories. The public annotation alone cannot change operation semantics.
    if not _compatible(compat, target['swc_id']): return dict(accepted=False, reason='incompatible_public_operation')
    lo, hi = source.count('\n',0,start)+1, source.count('\n',0,end-1)+1
    if not anchor.get('start_line',lo) <= hi or not anchor.get('end_line',hi) >= lo:
        return dict(accepted=False, reason='public_annotation_line_mismatch')
    quality = 'source_bound_operation'
    if method == 'exact_unique_operation_quote':
        quote = anchor.get('quoted_snippet')
        if not isinstance(quote,str) or not quote.strip(): return dict(accepted=False,reason='public_quote_missing')
        clean = lambda s: re.sub(r'\s+','',strip_comments(s))
        if clean(code) not in clean(quote): return dict(accepted=False,reason='public_quote_operation_mismatch')
        # Original admission already supplied an exact unique quote anchor. We
        # independently require that quote in the original source at these lines.
        line_start = source.rfind('\n',0,start)+1
        line_end = source.find('\n',end); line_end = len(source) if line_end < 0 else line_end
        if clean(quote) not in clean(source[line_start:line_end]):
            return dict(accepted=False,reason='public_quote_source_mismatch')
        quality = 'exact_quoted_operation'
    positive = dict(target=dict(swc_id=target['swc_id'],ast_node_id=node['ast_node_id']),
        atomic_group_id=entry['group_id'], finding_id=p['finding_id'],finding_ids=[p['finding_id']],
        geometry_verified=True, quality=quality,
        source_binding=dict(file=file_path,snapshot_id=sha256(source),start=start,end=end,kind=node['kind'],source_quote_sha256=sha256(code)),
        boundary=entry['boundary'], original_target=copy.deepcopy(target), original_annotation_anchor=copy.deepcopy(anchor))
    return dict(accepted=True,positive=positive)


def report_atomic_groups(report_id, aligned, groups):
    """A native location must select one actual atomic operation, not its scope."""
    from contract_evidence.source.source_index import _mask
    audit = aligned.get('coordinate_audit',{}).get(report_id,{})
    if audit.get('status') != 'mapped' or audit.get('file') not in aligned['files']: return set()
    source = aligned['files'][audit['file']]['source']
    spans = list(audit.get('ranges',[]))
    quotes = audit.get('coordinates',{}).get('quotes',{}).get('matches',[])
    for alternatives in quotes:
        if len(alternatives) != 1: return set()
        spans.extend(alternatives)
    if not spans:
        # A line-only report cannot decide among distinct operations on that
        # line. Keep exactly one independently source-owned atomic alternative.
        spans = audit.get('coordinates',{}).get('lines',{}).get('ranges',[])
    if not spans: return set()
    boundaries = {g['group_id']:g['boundary'] for g in groups.values() if g.get('eligible')}
    selected = set()
    for ident, boundary in boundaries.items():
        a,b = boundary['start'],boundary['end']
        def compatible(span):
            s,e = span['start'],span['end']
            if a <= s < e <= b: return True
            if s <= a < b <= e:
                extra = source[s:a]+source[b:e]
                return not _mask(extra).strip(' \t\r\n;')
            return False
        if all(compatible(span) for span in spans): selected.add(ident)
    return selected if len(selected) == 1 else set()


def build_source_supervision(record, public_rows, *, split, group_id):
    """Build the actual deployment inventory before examining public targets."""
    from contract_evidence.collection.candidates import align_candidates
    from contract_evidence.collection.neural_candidates import _inventory, _query
    from contract_evidence.collection.neural_query_pages import build_neural_paged_queries
    from contract_evidence.collection.neural_target_groups import source_target_groups, build_neural_target_sidecar
    from contract_evidence.source.alignment_scopes import resolve_report_scope
    from contract_evidence.collection.alignment_context import native_rule
    from contract_evidence.data.neural_anchor_corpus import _compatible
    aligned = align_candidates(record)
    built = build_neural_paged_queries(record, aligned, paging_options={})
    queries = list(built['queries'])
    inventory, _ = _inventory(aligned)
    reports = {r['id']:r for r in record.get('evidence',[])}
    normalized = {r['id']:r for r in aligned['normalized_evidence']}
    auxiliary = set()
    # Recognized categories are skipped by deployment mapping. Preserve them as
    # explicitly auxiliary source-owned queries, never deployable yield.
    for report in reports.values():
        category = normalized[report['id']].get('category')
        path = report.get('file',record.get('filename','contract.sol'))
        if category not in ALLOWED_SWC_IDS or path not in inventory: continue
        scope = resolve_report_scope(report,aligned['files'],aligned['semantic_alignment']['report_locations'].get(report['id'],{}))
        owner = scope.get('function_ast_id') if scope.get('verified') else None
        nodes = inventory[path]['nodes']
        if owner is not None: nodes = [n for n in nodes if n['binding']['function_ast_id']==owner]
        query = _query(path,owner,nodes,aligned,dict(max_nodes=24,max_code_chars=6500),
            task='map_report',tool=report.get('source',''),rule_id=native_rule(report),
            description=report.get('description',report.get('claim','')),parent_ids=[report['id']],
            uncertainty='verified_function' if owner is not None else 'coarse_source_scope')
        if query: queries.append(query); auxiliary.add(query['id'])
    unique_queries = {q['id']:q for q in queries}
    queries = [unique_queries[k] for k in sorted(unique_queries)]
    sidecar = build_neural_target_sidecar(record,aligned,queries)
    filename = record.get('filename','contract.sol'); source = record['source']; h = sha256(source)
    groups = source_target_groups(source=source,index=aligned['files'][filename]['index'],file_path=filename)
    verified, rejected = {}, []
    for old in public_rows:
        result = bind_public_positive(old,source=source,index=aligned['files'][filename]['index'],file_path=filename,groups=groups)
        if not result['accepted']:
            rejected.append(dict(row_id=old.get('id'),finding_id=old['provenance'].get('finding_id'),reason=result['reason']))
            continue
        positive = result['positive']
        key = (positive['finding_id'],positive['atomic_group_id'],positive['target']['swc_id'])
        verified[key] = positive
    required = [dict(source_sha256=h,group_id=group_id,split=split,finding_id=p['finding_id'],
        swc_id=p['target']['swc_id'],atomic_group_id=p['atomic_group_id'],quality=p['quality'],
        source_binding=p['source_binding'],boundary=p['boundary']) for p in verified.values()]
    report_groups = {ident:report_atomic_groups(ident,aligned,groups) for ident in reports}
    rows, matches, match_rejections = [], [], []
    run_status = {r['id']:r['status'] for r in aligned['tool_runs']}
    for query in queries:
        if query['file'] != filename or query['id'] not in sidecar['queries']: continue
        positive_map, qualities, parent_matches = {}, set(), []
        qgroups = sidecar['queries'][query['id']]['nodes']
        for parent in query.get('parent_report_ids',[]):
            report = reports.get(parent)
            if not report: continue
            run = report.get('tool_run_id')
            if report.get('status','ok') != 'ok' or (run and run_status.get(run) != 'ok'): continue
            for positive in verified.values():
                if positive['atomic_group_id'] not in report_groups.get(parent,set()): continue
                classified = classify_native_match(dict(report,category=normalized[parent].get('category'),native_rule_id=native_rule(report)),positive)
                if not classified['accepted']:
                    match_rejections.append(dict(query_id=query['id'],report_id=parent,finding_id=positive['finding_id'],reason=classified['reason']))
                    continue
                if query['id'] in auxiliary and classified['quality'] != 'known_swc_auxiliary': continue
                candidates = [n for n in query['allowed_nodes'] if qgroups[str(n['ast_node_id'])]['eligible']
                    and qgroups[str(n['ast_node_id'])]['group_id'] == positive['atomic_group_id']]
                original = [n for n in candidates if n['ast_node_id']==positive['target']['ast_node_id']]
                if original: candidates = original
                else:
                    candidates = [n for n in candidates if _compatible(dict(kind=n['kind'],code=n['code'],callee=n['code']),positive['target']['swc_id'])]
                if not candidates: continue
                for node in candidates:
                    target = dict(swc_id=positive['target']['swc_id'],ast_node_id=node['ast_node_id'])
                    key = (positive['atomic_group_id'],canonical_target(target))
                    stored = positive_map.setdefault(key,dict(target=target,atomic_group_id=positive['atomic_group_id'],
                        finding_ids=[],quality=positive['quality'],source_binding=positive['source_binding'],
                        boundary=positive['boundary'],native_report_ids=[]))
                    stored['finding_ids'] = sorted(set(stored['finding_ids']+[positive['finding_id']]))
                    stored['native_report_ids'] = sorted(set(stored['native_report_ids']+[parent]))
                qualities.add(classified['quality']); parent_matches.append(parent)
                match = dict(source_sha256=h,split=split,group_id=group_id,finding_id=positive['finding_id'],
                             atomic_group_id=positive['atomic_group_id'],quality=classified['quality'])
                matches.append(match)
        if not positive_map: continue
        # A query with both known and unknown parents retains separate quality
        # slices. Current native inventories normally have one detector parent.
        quality = 'unmapped_rule_risk_context' if 'unmapped_rule_risk_context' in qualities else 'known_swc_auxiliary'
        row = dict(id=sha256([query['id'],sorted(positive_map)]),query=query,split=split,group_id=group_id,
            source_sha256=h,quality=quality,positive_targets=list(positive_map.values()),
            required_positive_targets=required,provenance=dict(native_analyzer_report=True,
                public_labels_are_weak=True,observed_three_tool_silence=False,source_compiled_unchanged=True,
                source_filename=filename,matched_native_report_ids=sorted(set(parent_matches))))
        rows.append(row)
    return dict(rows=rows,required_positive_targets=required,matches=matches,sidecar=sidecar,
        audit=dict(source_sha256=h,split=split,group_id=group_id,native_reports=len(reports),
            actual_runtime_queries=len(built['queries']),auxiliary_queries=len(auxiliary),supervised_queries=len(rows),
            public_positive_targets=len(required),public_rejections=rejected,native_match_rejections=match_rejections,
            query_audit=built.get('audit'),page_audit=built.get('page_audit'),sidecar_audit=sidecar['audit']))


def canonical_target(target):
    from contract_evidence.learning.neural_anchor_schema import canonical_json
    return canonical_json(dict(swc_id=target['swc_id'],ast_node_id=target['ast_node_id']))


def build_native_corpus(output_directory, archive_directory):
    """Seal a new corpus from completed original-byte archives; no tool reruns."""
    from contract_evidence.common.schema import seal_artifact
    from contract_evidence.learning.small_model_training import atomic_json
    output, archive = Path(output_directory).resolve(),Path(archive_directory).resolve()
    if (output/'manifest.json').exists(): raise ValueError('native corpus already sealed; fresh destination required')
    allow_path = output/'allowlist.json'; allow = json.loads(allow_path.read_text())
    original = build_native_allowlist(allow['original_corpus'],root=Path.cwd())
    if original != allow: raise ValueError('original admitted sources changed since collection preflight')
    collected = json.loads((archive/'collection-manifest.json').read_text())
    if collected['allowlist_sha256'] != file_sha256(allow_path) or collected['errors']:
        raise ValueError('collection is incomplete or unbound')
    if collected['integrity_sha256'] != sha256({k:v for k,v in collected.items() if k!='integrity_sha256'}):
        raise ValueError('collection manifest integrity mismatch')
    sources = {s['source_sha256']:s for s in allow['sources']}
    if set(sources) != {b['source_sha256'] for b in collected['bindings']}: raise ValueError('native source inventory incomplete')
    rows = {'train':[],'validation':[]}; audits=[]; required={'train':[],'validation':[]}; matches=[]; sidecars={}
    from concurrent.futures import ProcessPoolExecutor, as_completed
    implementation = {str(p): file_sha256(p) for directory in ('collection','source','compiler','evidence')
        for p in sorted((Path(__file__).parents[1]/directory).rglob('*.py'))}
    implementation[str(Path(__file__))] = file_sha256(__file__)
    implementation_hash = sha256(implementation)
    atomic_json(archive/'supervision-implementation.json',dict(files=implementation,sha256=implementation_hash))
    checkpoint_dir = archive/'source-supervision'; checkpoint_dir.mkdir(exist_ok=True)
    completed, failures = 0, []
    with ProcessPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(_build_source_checkpoint,b,sources[b['source_sha256']],checkpoint_dir,implementation_hash):b
                   for b in collected['bindings']}
        for future in as_completed(futures):
            binding=futures[future]; item=sources[binding['source_sha256']]
            try:
                result=future.result()
            except Exception as error:
                import traceback
                failures.append(dict(source_sha256=item['source_sha256'],error=type(error).__name__+': '+str(error),traceback=traceback.format_exc()))
                print(json.dumps(dict(stage='supervision_source_error',**failures[-1])),flush=True)
                continue
            rows[item['split']].extend(result['rows']); required[item['split']].extend(result['required_positive_targets'])
            audits.append(result['audit']); matches.extend(result['matches'])
            for row in result['rows']: sidecars[row['query']['id']]=result['sidecar']['queries'][row['query']['id']]
            completed += 1
            if completed % 10 == 0:
                print(json.dumps(dict(stage='supervision',sources=completed,rows={s:len(r) for s,r in rows.items()},
                    partial_yield=summarize_native_yield(matches))),flush=True)
    if failures:
        atomic_json(archive/'supervision-errors.json',failures)
        raise ValueError('native supervision source failures: '+str([f['source_sha256'] for f in failures]))
    for split in required:
        required[split].sort(key=lambda t:(t['source_sha256'],t['finding_id'],t['atomic_group_id'],t['swc_id']))
    audits.sort(key=lambda a:a['source_sha256'])
    yield_report = summarize_native_yield(matches)
    for split in rows:
        with (output/(split+'.jsonl')).open('x',encoding='utf-8') as stream:
            for row in sorted(rows[split],key=lambda r:r['id']): stream.write(json.dumps(row,sort_keys=True,ensure_ascii=False,allow_nan=False)+'\n')
        atomic_json(output/(split+'-required-positive-targets.json'),required[split])
    atomic_json(output/'source-audits.json',audits)
    atomic_json(output/'yield.json',yield_report)
    atomic_json(output/'target-groups.json',seal_artifact(dict(schema='neural-target-sidecar-v1',queries=sidecars,
        audit=dict(query_count=len(sidecars),requested_query_count=len(sidecars),errors=[]))))
    old_manifest = json.loads((Path(allow['original_corpus'])/'manifest.json').read_text())
    manifest = dict(schema=SCHEMA,protocol='neural-anchors-v1',compiler_binding_schema='primary-source-v2',
        native_supervision_schema=SCHEMA,objective='decision-constrained',tokenizer=old_manifest['tokenizer'],
        counts={s:len(r) for s,r in rows.items()},source_counts=allow['counts'],yield_report=yield_report,
        training_ready=yield_report['training_authorized'],minimum_native_yield=MINIMUM_YIELD,
        allowlist_sha256=file_sha256(allow_path),collection_manifest_sha256=file_sha256(archive/'collection-manifest.json'),
        outputs={s:dict(sha256=file_sha256(output/(s+'.jsonl'))) for s in rows},
        required_positive_targets={s:dict(path=split+'-required-positive-targets.json',sha256=file_sha256(output/(s+'-required-positive-targets.json'))) for s in rows for split in [s]},
        target_groups=dict(path='target-groups.json',sha256=file_sha256(output/'target-groups.json')),
        implementation={str(p):file_sha256(p) for p in (Path(__file__),Path('scripts/data/prepare_neural_native_data.py'))},
        model_calls=0,benchmark_rows_read=0,old_external_test_rows_read=0,
        limitations=['Published positive targets are external weak hypotheses, not exploitability gold.',
            'Function-level accusations, unrelated peers, failed/partial native outputs and reviewed style rules supply no positives or negatives.',
            'Known SWC native reports are auxiliary and excluded from deployable yield gates.',
            'No benchmark or old external test rows are optimization or policy selection inputs.'])
    atomic_json(output/'manifest.json',manifest)
    return dict(counts=manifest['counts'],yield_report=yield_report,manifest_sha256=file_sha256(output/'manifest.json'))


def validate_supervision_checkpoint(checkpoint, input_hash, implementation_hash):
    if checkpoint.get('schema') != 'neural-native-source-supervision-v1': raise ValueError('invalid supervision checkpoint schema')
    if checkpoint.get('input_sha256') != input_hash: raise ValueError('source supervision input changed')
    if checkpoint.get('implementation_sha256') != implementation_hash: raise ValueError('source supervision implementation changed')
    return checkpoint['result']


def _build_source_checkpoint(binding, item, directory, implementation_hash):
    from contract_evidence.learning.small_model_training import atomic_json
    expected = sha256(dict(binding=binding,admitted_source=item))
    checkpoint = Path(directory)/(item['source_sha256']+'.json')
    if checkpoint.exists():
        return validate_supervision_checkpoint(json.loads(checkpoint.read_text()),expected,implementation_hash)
    path = Path(binding['record_path'])
    if file_sha256(path)!=binding['record_sha256']: raise ValueError('native record archive hash mismatch')
    record = json.loads(path.read_text())
    if (record['source']!=item['source'] or record['filename']!=item['filename']
            or record.get('dependencies',{})!=item['dependencies']): raise ValueError('archived original source input changed')
    result = build_source_supervision(record,item['public_rows'],split=item['split'],group_id=item['group_id'])
    atomic_json(checkpoint,dict(schema='neural-native-source-supervision-v1',input_sha256=expected,
                             implementation_sha256=implementation_hash,result=result))
    return result
