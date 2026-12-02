"""Publish independent findings only when the source witness and distinct tools identify the same operation."""
from contract_evidence.collection.category_candidates import _direct_reports
from contract_evidence.collection.semantic_alignment import _origin_tools
from contract_evidence.evidence.model.cluster_binding import _Source, _span_key

_PROPOSALS={'source_rule','model_proposal','source_patterns','small_model','small-model','small_model_candidates'}


def _sources(material,native):
    units={}
    offset=0
    files=sorted(native['files'].items())
    if len(files)!=len(material['sources']):
        raise ValueError('Different source file counts')
    for index,((path,file),expected) in enumerate(zip(files,material['sources']),1):
        unit=_Source(path,file,f'F{index}',offset,native['semantic_alignment']['graphs'].get(path,{}))
        if unit.info()!=expected:
            raise ValueError('Source coordinates, compiler or snapshot changed')
        units[unit.alias]=unit
        offset+=len(unit.lines)
    return units


def _exact_location(location,unit,node):
    for span in location.get('anchors') or [location]:
        precision=span.get('association_precision',location.get('association_precision'))
        compilation=span.get('compilation_id',location.get('compilation_id',unit.ast['compilation_id']))
        if (precision=='native_exact' and compilation==unit.ast['compilation_id']
                and _span_key(span)==_span_key(node) and unit.matches(span)):
            return True
    return False


def _exact_reports(native,candidate,unit,node):
    reports={r['id']:r for r in native['normalized_evidence']}
    original={r['id']:r for r in native.get('original_evidence',[])}
    runs={r['id']:r for r in native['tool_runs']}
    direct=_direct_reports(native)
    origins=_origin_tools(list(original.values()),list(runs.values()))
    locations=native['semantic_alignment']['report_locations']
    evidence={}
    for rid in sorted(set(candidate.get('report_ids',()))):
        raw=original.get(rid)
        if not raw or direct.get(rid) not in candidate['categories'] or not origins.get(rid):
            continue
        report=reports[rid]
        run=runs.get(raw.get('tool_run_id'))
        if not run or run.get('status') in {'failed','timeout','unsupported'}:
            continue
        tool=str(run['tool']).strip().casefold()
        if (not tool or tool in _PROPOSALS or str(raw.get('source','')).casefold() in _PROPOSALS
                or raw.get('tool_run_id')!=report.get('tool_run_id')
                or report.get('file')!=unit.path or raw.get('file') not in (None,unit.path)
                or raw.get('snapshot_id')!=unit.snapshot):
            continue
        location=locations.get(rid,{})
        if not _exact_location(location,unit,node):
            continue
        evidence.setdefault(tool,[]).append(dict(report_id=rid,run_id=run['id'],raw_category=raw['category'],
                                                  normalized_category=direct[rid],detector=raw.get('detector')))
    return evidence


def _same_operation(unit,loc,op):
    node=unit.valid.get(op.get('anchor'))
    if not node or node['id'] not in unit.sinks or not loc or loc['file']!=op['file']:
        return None
    if (op.get('ast_id'),op.get('start'),op.get('end'))!=(node['ast_id'],node['start'],node['end']):
        return None
    code=unit.code[node['start']:node['end']]
    lo,hi=unit.line(node['start']),unit.line(node['end']-1)
    if (op.get('quote'),op.get('line'),op.get('end_line'))!=(code,lo,hi) or not lo<=loc['line']<=hi:
        return None
    if loc.get('snapshot',unit.snapshot)!=unit.snapshot:
        return None
    if any(k in loc for k in ('ast_id','start','end')):
        return node if all(loc.get(k)==node[k] for k in ('ast_id','start','end')) else None
    # The archived differential witness supplies only a line. Bind its exact
    # expression/statement to this AST node; a line containing another operation is ambiguous.
    if lo!=hi or loc['quote'].strip().removesuffix(';').strip()!=code.strip().removesuffix(';').strip():
        return None
    return node


def publish_report(material,native,candidates,base,expanded,differential,cluster):
    inventory=set(material['cards'])
    categories={c['family']:c for c in candidates}
    if (len(categories)!=len(candidates) or categories.keys()!=inventory
            or differential['reviews'].keys()!=inventory or cluster['candidate_ledger'].keys()!=inventory):
        raise ValueError('Different candidate inventories')
    snapshots=[s['snapshot'] for s in material['sources']]
    for report in (base,expanded,differential):
        if report['snapshots']!=snapshots:
            raise ValueError('Mismatched report snapshots')
    for report in (base,expanded):
        kept=set(report['retained'])
        if (len(kept)!=len(report['retained']) or kept!=report['findings'].keys()
                or set(report['unconfirmed'])!=inventory-kept):
            raise ValueError('Inconsistent source report')
    if any(expanded['findings'].get(f)!=finding for f,finding in base['findings'].items()):
        raise ValueError('Expansion removed or changed a base finding')
    units=_sources(material,native)
    published=dict(base['findings'])
    pending=dict(base.get('pending',{}))
    extra=expanded['findings'].keys()-base['findings'].keys()
    audit={f:dict(proposed=False,reason='no_independent_proposal') for f in sorted(inventory-base['findings'].keys()-extra)}
    for family in sorted(extra):
        proposed=expanded['findings'][family]
        finding=differential['findings'].get(family)
        primary=differential.get('primary')
        record=dict(proposed=True,primary=primary,operations=[])
        audit[family]=record
        if not primary or primary not in base['findings'] or family==primary:
            record['reason']='no_published_comparison_primary'
            continue
        if (not finding or proposed.get('basis')!='independent_finding_with_native_witness'
                or proposed.get('independent_witness')!=finding or differential['reviews'][family].get('status')!='supported'
                or finding.get('relation')!='independent' or not finding.get('comparison','').strip()
                or differential['reviews'][family].get('witness')!=finding):
            record['reason']='no_independent_differential_witness'
            continue
        for citation in (finding['operation'],finding['consequence']):
            unit=units.get(citation['file'])
            if not unit or unit.info()['lines'].get(str(citation['line']))!=citation['quote']:
                raise ValueError('Foreign differential source citation')
        location=finding['operation']
        matches=[]
        for receipt in proposed.get('native_corroboration',[]):
            if receipt.get('status')!='SUPPORTED' or receipt not in cluster['findings'].get(family,[]):
                continue
            op=receipt['witness']['operation']
            unit=units.get(op['file'])
            node=_same_operation(unit,location,op) if unit else None
            if not node:
                continue
            tools=_exact_reports(native,categories[family],unit,node)
            match=dict(operation=op,source_snapshot=unit.snapshot,compilation_id=unit.ast['compilation_id'],
                       group_id=receipt['group_id'],task_id=receipt['task_id'],tool_records=tools)
            record['operations'].append(match)
            if len(tools)>=2:
                matches.append((match,receipt))
        if not matches:
            record['reason']=('insufficient_distinct_exact_tools' if record['operations'] else
                              'no_identical_source_and_native_operation')
            continue
        published[family]=dict(basis='independent_same_operation_distinct_tools',comparison_primary=primary,
                               independent_witness=finding,native_corroboration=[r for _,r in matches],
                               exact_tools=sorted({tool for m,_ in matches for tool in m['tool_records']}),
                               corroborated_operations=[m for m,_ in matches])
        pending.pop(family,None)
        record['reason']='published'
    return dict(snapshots=snapshots,retained=sorted(published),unconfirmed=sorted(inventory-published.keys()),
                findings=published,pending=pending,extension_audit=audit)
