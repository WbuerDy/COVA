"""Conservative candidate alignment with independent tool-run observations.

A warning's source grounding does not depend on whether its tool later failed.
Only a proved, operation-bound verification question permits merging. Tool
silence, capability gaps, and failures never create refutations.
"""
import copy

from contract_evidence.collection.integration import _validate_graph, integrate
from contract_evidence.common.schema import digest, source_digest
from contract_evidence.compiler.compiler_ast import validate_artifact
from contract_evidence.collection.hypotheses import identify_hypothesis


_EVIDENCE_FIELDS = {
    'id', 'source', 'category', 'polarity', 'description', 'claim', 'file',
    'snapshot_id', 'function', 'lines', 'quotes', 'facts', 'parents',
    'reused_from', 'trigger', 'state_variables', 'detector', 'tool_run_id', 'location_range',
    'source_byte_range', 'bytecode_location', 'source_point',
    'native_category',
}
_STATUSES = {'ok', 'failed', 'timeout', 'unsupported', 'unknown'}


def _source_files(record):
    source = record.get('source')
    filename = record.get('filename', 'contract.sol')
    if not isinstance(source, str) or not source.strip():
        raise ValueError('A nonempty Solidity source snapshot is required')
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError('filename must be nonempty text')
    snapshot = source_digest(source)
    if record.get('snapshot_id', snapshot) != snapshot:
        raise ValueError('Source snapshot hash mismatch')
    dependencies = record.get('dependencies', {})
    if not isinstance(dependencies, dict):
        raise ValueError('dependencies must map filenames to source text')
    files = {filename: dict(source=source, snapshot_id=snapshot)}
    for path, dependency in dependencies.items():
        if (not isinstance(path, str) or not path.strip() or path in files
                or not isinstance(dependency, str) or not dependency.strip()):
            raise ValueError('Dependencies require distinct filenames and nonempty source text')
        files[path] = dict(source=dependency, snapshot_id=source_digest(dependency))
    return filename, files


def _status(value):
    aliases = {'success': 'ok', 'completed': 'ok', 'error': 'failed', 'timed_out': 'timeout'}
    if not isinstance(value, str):
        return 'unknown'
    return aliases.get(value, value) if value in _STATUSES or value in aliases else 'unknown'


def _string_list(value, field):
    if not isinstance(value, list) or any(not isinstance(v, str) or not v.strip() for v in value):
        raise ValueError(field + ' must be a list of nonempty strings')
    return sorted(set(value))


def _normalize_runs(raw_runs):
    if not isinstance(raw_runs, list):
        raise ValueError('tool_runs must be a list')
    runs, identifiers = [], set()
    for raw in raw_runs:
        if (not isinstance(raw, dict) or not isinstance(raw.get('id'), str)
                or not raw['id'] or raw['id'] in identifiers
                or not isinstance(raw.get('tool'), str) or not raw['tool']):
            raise ValueError('Tool runs require unique IDs and nonempty tool names')
        supports = raw.get('supports')
        if supports is not None:
            supports = _string_list(supports, 'supports')
        scope = raw.get('scope')
        if scope is not None:
            if not isinstance(scope, dict):
                raise ValueError('scope must be an object or null')
            scope = ({'files': _string_list(scope['files'], 'scope.files')}
                     if 'files' in scope else {})
        run = dict(id=raw['id'], tool=raw['tool'], status=_status(raw.get('status')),
                   supports=supports, scope=scope)
        if 'capability_profile' in raw:
            from contract_evidence.collection.capabilities import resolve_profile
            resolved = resolve_profile(raw)
            run.update(capabilities=resolved['categories'], capability_status=resolved['status'])
        # Do not forward arbitrary run metadata (or benchmark labels) to models.
        for key in ('returncode', 'format'):
            if key in raw and isinstance(raw[key], (str, int, type(None))):
                run[key] = raw[key]
        runs.append(run)
        identifiers.add(run['id'])
    return runs


def _sanitize_evidence(raw, filename):
    if not isinstance(raw, dict):
        raise ValueError('Every evidence record must be an object')
    item = {key: copy.deepcopy(value) for key, value in raw.items() if key in _EVIDENCE_FIELDS}
    item.setdefault('file', filename)
    item.setdefault('category', 'unknown')
    if item['category'] is None:
        item['category'] = 'unknown'
    if not isinstance(item['category'], str) or not item['category'].strip():
        raise ValueError('category must be nonempty text or null')
    if not isinstance(item['file'], str) or not item['file']:
        raise ValueError('Evidence file must be nonempty text')
    if not isinstance(item.get('polarity', 'support'), str) or item.get('polarity', 'support') not in {'support', 'refute', 'neutral'}:
        raise ValueError('Invalid evidence polarity')
    if 'trigger' in item and not isinstance(item['trigger'], str):
        raise ValueError('trigger must be text')
    if 'state_variables' in item:
        item['state_variables'] = _string_list(item['state_variables'], 'state_variables')
    for key in ('description', 'claim', 'function', 'detector'):
        if key in item and not isinstance(item[key], str):
            raise ValueError(key + ' must be text')
    if 'snapshot_id' in item and not isinstance(item['snapshot_id'], str):
        item['snapshot_id'] = None
    if 'native_category' in item and not isinstance(item['native_category'], str):
        item['native_category'] = None
    for key, kind in (('lines', int), ('quotes', str)):
        if key in item and (not isinstance(item[key], list)
                            or any(type(value) is not kind for value in item[key])):
            item[key] = None  # Rejected coordinates, without arbitrary nested metadata.
    for field, fields in {
        'location_range': {'start': int, 'end': int, 'quote': str},
        'source_byte_range': {'start': int, 'length': int},
        'source_point': {'line': int, 'column': int, 'column_base': int, 'column_unit': str},
        'bytecode_location': {'pc': int, 'kind': str, 'contract': str, 'bytecode_sha256': str},
    }.items():
        if field in item:
            value = item[field]
            item[field] = ({key: val if type(val) is fields[key] else None for key, val in value.items() if key in fields}
                           if isinstance(value, dict) else None)
    if 'facts' in item:
        if not isinstance(item['facts'], list) or any(not isinstance(f, dict) for f in item['facts']):
            raise ValueError('facts must be a list of source excerpt objects')
        item['facts'] = [{key: fact.get(key) if type(fact.get(key)) is kind else None
                          for key, kind in (('start', int), ('end', int), ('quote', str))}
                         for fact in item['facts']]
    # integrate()'s status gate applies to a record, not a whole tool run.
    # All other grounding checks (snapshot, coordinates, quotes) remain intact.
    item['status'] = 'ok'
    return item


def _associate_runs(evidence, raw_evidence, runs, diagnostics):
    associations = {}
    inferred = {}
    for item, raw in zip(evidence, raw_evidence):
        explicit = item.get('tool_run_id', raw.get('run_id'))
        if explicit is not None and (not isinstance(explicit, str) or not explicit):
            raise ValueError('tool_run_id must be nonempty text')
        key = (item['source'], explicit)
        matches = [run for run in runs if run['id'] == explicit] if explicit else [
            run for run in runs if run['id'] == item['source'] or run['tool'] == item['source']]
        if len(matches) == 1 and key not in inferred:
            associations[item['id']] = matches[0]['id']
            continue
        if key not in inferred:
            identifier = explicit or 'inferred:' + item['source']
            if any(run['id'] == identifier for run in runs):
                identifier = 'inferred:' + digest(key)[:16]
            inferred[key] = dict(id=identifier, tool=item['source'], status='unknown',
                                 supports=None, scope=None)
            runs.append(inferred[key])
            if explicit or matches:
                diagnostics.append('Unresolved tool-run provenance for evidence ' + item['id'])
        run = inferred[key]
        reported_status = _status(raw.get('status'))
        # Failure dominates success when legacy records disagree about a run.
        priority = {'unknown': 0, 'ok': 1, 'unsupported': 2, 'failed': 3, 'timeout': 4}
        if priority[reported_status] > priority[run['status']]:
            run['status'] = reported_status
        associations[item['id']] = run['id']
    return associations


def _source_pointers(item, integrated, filename):
    pointers = {}
    index = integrated['index']
    for fact in integrated['facts']:
        if fact['id'] in item['fact_ids']:
            pointers[(fact['start'], fact['end'])] = fact
    for anchor in index['anchors']:
        if anchor['id'] in item['candidates']:
            pointers.setdefault((anchor['start'], anchor['end']), dict(
                start=anchor['start'], end=anchor['end'], lines=anchor['lines'],
                quote=index['source'][anchor['start']:anchor['end']]))
    return [dict(file=filename, snapshot_id=index['snapshot_id'],
                 start=fact['start'], end=fact['end'], lines=list(fact['lines']), quote=fact['quote'])
            for _, fact in sorted(pointers.items())]


def _observation(run, candidate, risks):
    reported = [r for r in risks if r['id'] in candidate['record_ids'] and r['tool_run_id'] == run['id']]
    support = (run['capabilities'].get(candidate['category'], 'unknown') if 'capabilities' in run else
               'unknown' if run['supports'] is None or candidate['category'] == 'unknown' else
               'supported' if candidate['category'] in run['supports'] else 'unsupported')
    scope = ('unknown' if run['scope'] is None or 'files' not in run['scope']
             else 'covered' if candidate['file'] in run['scope']['files'] else 'outside')
    if reported:
        observation = 'reported'
    elif support == 'unsupported' or run['status'] == 'unsupported':
        observation = 'unsupported'
    elif run['status'] in {'failed', 'timeout'}:
        observation = 'unavailable'
    elif support == 'supported' and scope == 'covered' and run['status'] == 'ok':
        observation = 'silent'
    else:
        observation = 'unknown'
    polarities = sorted({r['polarity'] for r in reported})
    return dict(run_id=run['id'], tool=run['tool'], status=run['status'], support=support,
                scope=scope, observation=observation, record_ids=[r['id'] for r in reported],
                polarity=polarities[0] if len(polarities) == 1 else 'mixed' if polarities else 'neutral')


def align_candidates(record, *, alignment_k_hop=3, max_ambiguity_sinks=3,
                     neural_signals=None, neural_query_options=None, neural_paging_options=None,
                     include_category_candidates=False):
    """Return per-file indexes, candidates, grounded risk evidence, and tool state.

    Native rule semantics and source facts may establish question identity even
    without report trigger/state fields. Unproved identities remain separate.
    The local alignment audit is not a safety judgment or model input.
    """
    from .report_locations import normalize_report_coordinates, bind_report_locations
    from .semantic_alignment import _neural_origin, build_alignment, validate_k
    validate_k(alignment_k_hop)
    if type(max_ambiguity_sinks) is not int or max_ambiguity_sinks <= 0:
        raise ValueError("max_ambiguity_sinks must be a positive integer")
    filename, files = _source_files(record)
    raw_evidence = record.get('evidence', [])
    if not isinstance(raw_evidence, list):
        raise ValueError('evidence must be a list')
    original_evidence = [{key: value for key, value in _sanitize_evidence(raw, filename).items() if key in raw}
                         for raw in raw_evidence]
    _validate_graph(original_evidence)
    runs = _normalize_runs(record.get('tool_runs', []))
    for raw in raw_evidence:
        explicit = raw.get('tool_run_id', raw.get('run_id'))
        if explicit is not None and (not isinstance(explicit, str) or not explicit):
            raise ValueError('tool_run_id must be nonempty text')
    # Reuse the reviewed native-category recovery, without benchmark-family
    # projection or source/prose/truth inputs. Its exact tool/run provenance
    # gate runs before coordinate/category-specific sink refinement.
    from contract_evidence.evidence.model.evidence_normalization import normalize_record
    category_fields = {'id', 'source', 'category', 'detector', 'native_category', 'tool_run_id'}
    category_input = dict(tool_runs=runs, evidence=[{key: value for key, value in raw.items() if key in category_fields}
                                                  for raw in raw_evidence])
    native_scope = {'SWC-' + str(n).zfill(3) for n in range(1000)} | {'short_address'}
    recovered, report_normalization = normalize_record(category_input, native_scope)
    category_evidence = [dict(raw, **({'category': mapped['category']} if 'category' in mapped else {}))
                         for raw, mapped in zip(raw_evidence, recovered['evidence'])]
    normalized, coordinate_audit = normalize_report_coordinates(category_evidence, files=files,
        compiler_artifact=record.get('compiler_ast'), primary_file=filename)
    for original in original_evidence:
        if original.get('id') in coordinate_audit:
            coordinate_audit[original['id']]['original'] = copy.deepcopy(original)
    evidence = [_sanitize_evidence(raw, filename) for raw in normalized]
    _validate_graph(evidence)  # Validate IDs and ancestry across file boundaries.
    ordered = sorted(zip(evidence, raw_evidence), key=lambda pair: pair[0]['id'])
    evidence = [pair[0] for pair in ordered]
    raw_evidence = [pair[1] for pair in ordered]
    diagnostics = []
    associations = _associate_runs(evidence, raw_evidence, runs, diagnostics)
    integrated_records = {}
    ast_check = validate_artifact(record.get('compiler_ast'), files, filename)
    for path, file in files.items():
        material = dict(source=file['source'], snapshot_id=file['snapshot_id'],
                        evidence=[e for e in evidence if e['file'] == path])
        if path in ast_check['files']:
            material['compiler_ast'] = ast_check['files'][path]
        file['ast_validation'] = {key: value for key, value in ast_check.items() if key != 'files'}
        integrated = integrate(material)
        file.update(index=integrated['index'], integrated=integrated)
        for item in integrated['records']:
            integrated_records[item['id']] = (item, integrated)
    candidates, risk_evidence, merged, alignment_audit = [], [], {}, []
    for item in evidence:
        existing = integrated_records.get(item['id'])
        if existing:
            located, integrated = existing
            pointers = _source_pointers(located, integrated, item['file'])
        else:
            located = dict(candidates=[], location_status='rejected',
                           diagnostics=['Evidence file has no supplied source snapshot'],
                           polarity=item.get('polarity', 'support'),
                           claim=item.get('description', item.get('claim', '')))
            if located['polarity'] not in {'support', 'refute', 'neutral'} or not isinstance(located['claim'], str):
                raise ValueError('Invalid claim or polarity')
            pointers = []
        risk = dict(id=item['id'], source=item['source'], category=item['category'],
                    polarity=located['polarity'], claim=located['claim'], file=item['file'],
                    anchor_ids=list(located['candidates']), location_status=located['location_status'],
                    diagnostics=list(located['diagnostics']), source_pointers=pointers,
                    tool_run_id=associations[item['id']])
        if 'detector' in item and isinstance(item['detector'], str):
            risk['detector'] = item['detector']
        risk_evidence.append(risk)
        trigger = item.get('trigger', '')
        variables = item.get('state_variables', [])
        proof = identify_hypothesis(item, risk, integrated['index'] if existing else None)
        hypothesis = proof.pop('identity')
        key = digest(hypothesis) if hypothesis is not None else None
        # Both proved and independent identities are snapshot/file bound. A
        # proved question is independent of tool/report IDs and polarity.
        identity = (['hypothesis', hypothesis] if key is not None else
                    ['record', item['file'], files.get(item['file'], {}).get('snapshot_id'),
                     item['category'], item['id']])
        candidate = merged.get(key) if key is not None else None
        if candidate is None:
            candidate = dict(id='K' + digest(identity)[:16], category=item['category'],
                             file=item['file'], anchor_ids=list(risk['anchor_ids']), record_ids=[],
                             alignment=risk['location_status'], trigger=trigger,
                             state_variables=list(variables), hypothesis=hypothesis)
            candidates.append(candidate)
            if key is not None:
                merged[key] = candidate
        candidate['record_ids'].append(item['id'])
        alignment_audit.append(dict(record_id=item['id'], candidate_id=candidate['id'], **proof))
    candidates.sort(key=lambda candidate: candidate['id'])
    matrix = {candidate['id']: [_observation(run, candidate, risk_evidence) for run in runs]
              for candidate in candidates}
    locations = bind_report_locations(evidence, files, coordinate_audit, max_ambiguity_sinks=max_ambiguity_sinks)
    normalized_evidence = [dict(item, tool_run_id=associations[item['id']]) for item in evidence]
    semantic = build_alignment(files, normalized_evidence, locations, candidates, runs,
                               alignment_k_hop=alignment_k_hop, original_reports=original_evidence)
    semantic["max_ambiguity_sinks"] = max_ambiguity_sinks
    archived_candidates = [c for c in candidates if c["id"] not in semantic["routed_candidate_ids"]]
    archived_tool_matrix = {c["id"]: matrix[c["id"]] for c in archived_candidates}
    candidates = [c for c in candidates if c["id"] in semantic["routed_candidate_ids"]]
    matrix = {key: value for key, value in matrix.items() if key in semantic["routed_candidate_ids"]}
    result = dict(files=files, candidates=candidates, archived_candidates=archived_candidates,
                archived_tool_matrix=archived_tool_matrix, risk_evidence=risk_evidence,
                tool_runs=runs, tool_matrix=matrix, diagnostics=diagnostics,
                alignment_audit=alignment_audit, semantic_alignment=semantic,
                normalized_evidence=normalized_evidence, original_evidence=original_evidence,
                coordinate_audit=coordinate_audit, report_normalization=report_normalization)

    # Grounding strips origin metadata and normalizes status. Preserve only the exclusions
    # needed to avoid promoting generated or failed reports into first-pass category support.
    original_runs = {run['id']: run for run in record.get('tool_runs', [])}
    declared_tools = {run['tool'] for run in original_runs.values()}
    excluded = []
    for raw in raw_evidence:
        run = original_runs.get(associations[raw['id']])
        explicit = raw.get('tool_run_id', raw.get('run_id'))
        if (_neural_origin(raw) or _neural_origin(run or {}) or
                _status(raw.get('status')) in {'failed', 'timeout', 'unsupported'} or
                ('snapshot_id' in raw and not isinstance(raw['snapshot_id'], str)) or
                (run is None and (explicit is not None or raw['source'] in declared_tools)) or
                (run and raw['source'] not in (run['id'], run['tool']))):
            excluded.append(raw['id'])
    if excluded:
        result['excluded_category_report_ids'] = sorted(excluded)

    if neural_signals is not None:
        from .neural_candidates import augment_candidate_pool
        result['candidate_pool'] = augment_candidate_pool(record, result, neural_signals, query_options=neural_query_options, paging_options=neural_paging_options)
    if include_category_candidates:
        from .category_candidates import build_category_candidates
        result['category_candidates'] = build_category_candidates(result, result.get('candidate_pool'), shortlist=True)
    return result
