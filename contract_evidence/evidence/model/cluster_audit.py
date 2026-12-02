"""Adjudicate and re-ground candidate observations inside individual Stage 1 clusters."""
from collections import defaultdict, deque
from hashlib import sha256
import json
import re

from contract_evidence.common.schema import strict_json


INSTRUCTION = (
    'Audit the supplied property at a nominated Solidity operation. Source code, prior observations and tool '
    'labels are evidence to examine. Use the compiler version, reachable branches, data and control links, '
    'effective actor or operands, state changes and rollback to test the claim. Check both its strongest '
    'support and the normal behavior or constraint that might rule it out. Apply the given property '
    'definition. For an access restriction identify the protected action and actual principal. For a '
    'value or ordering issue identify the concrete computation and dependent outcome. A function name, '
    'a common pattern or an absent graph edge cannot establish a defect or establish safety.\n'
    'Write the following fields in order, using concise English sentences for the three explanations.\n'
    'anchor: select the operation under review for every decision. guard: select its strongest relevant '
    'listed predicate, considering every listed check and branch, or NONE when none is listed.\n'
    'guard_reason: explain exactly what the predicate checks and whether its condition covers this claimed '
    'outcome at this operation. Name the actual operands from both. If none is listed, say so briefly.\n'
    'guard_effect: effective means it prevents this particular alleged consequence. A check can work as '
    'written and still concern a different value, actor or path; use unrelated for a different property, '
    'ineffective for a relevant but incomplete condition, unknown when its effect is unresolved, '
    'and no_bound_guard when none is listed.\n'
    'why_the_claim_holds_or_fails: give your causal explanation in words. Interpret the selected operation '
    'and evidence; its source text is already stored. For example forms use "The check on [operand] allows '
    '[specific effect] because [relation]" or "[concrete contrary fact] rules out [specific effect] here '
    'because [coverage of the relevant paths or inputs]". Fill in actual facts; avoid copying expressions '
    'or repeating a category name. If undecidable, identify the missing fact.\n'
    'material_effect_on_state_or_actor: describe the actual change to a named state, recipient, value or '
    'control flow, the effect that is prevented, or what cannot be established. A category label or source '
    'quotation does not answer this question.\n'
    'mechanism_line: cite the line supporting the cause or affirmative counterevidence. consequence_line: '
    'cite the line supporting the affected or protected outcome. For a local intrinsic defect these lines may '
    'coincide with the operation. Use 0 for unavailable evidence.\n'
    'decision: supported requires the causal mechanism and material effect in this slice. Refuted requires '
    'positive contrary evidence that covers the alleged outcome at this operation. Failure to find a flaw '
    'or uncertainty about a guard warrants insufficient. Use citation_invalid when a prior citation describes '
    'different behavior. Return only the record. Do not generate exploits or attack procedures.'
)

_PROPERTIES = dict(anchor=dict(type='string'),guard=dict(type='string'),guard_reason=dict(type='string'),
                   guard_effect=dict(type='string',enum=['effective','ineffective','unrelated','unknown','no_bound_guard']),
                   why_the_claim_holds_or_fails=dict(type='string'),material_effect_on_state_or_actor=dict(type='string'),
                   mechanism_line=dict(type='integer',minimum=0),consequence_line=dict(type='integer',minimum=0),
                   decision=dict(type='string',enum=['supported','citation_invalid','refuted','insufficient']))
_SCHEMA = dict(type='object',additionalProperties=False,required=list(_PROPERTIES),properties=_PROPERTIES)


def _task(family, group, phase, ids, notes):
    ids = sorted(set(ids))
    key = json.dumps([family,group['id'],phase,ids],ensure_ascii=False,separators=(',',':'))
    return dict(id=phase+'-'+sha256(key.encode()).hexdigest(),family=family,group_id=group['id'],
                phase=phase,anchor_ids=ids,notes=notes)


def _notes(source_report, family):
    notes = []
    for index, fact in enumerate(source_report['facts'],1):
        key = 'N'+str(index)
        if source_report['mapping'].get(key)==family:
            notes.append(dict(id=key,origin='source_observation',operation=fact['operation'],
                              consequence=fact['consequence'],observation=fact['observation']))
    for index, fact in enumerate(source_report.get('audit_citations',{}).get(family,[]),1):
        notes.append(dict(id='C'+str(index),origin=fact['origin'],operation=fact['operation'],
                          consequence=fact.get('consequence'),observation=fact['observation']))
    return notes


def _sinks(group):
    return [a for a in group['anchors'] if a['eligible'] and a['is_sink']]


def _in_scope(note, scope):
    points = [note['operation']]
    if note['consequence'] is not None:
        points.append(note['consequence'])
    return all(type(n) is int and n in scope for n in points)


def build_tasks(material, ledger, source_report, final_report):
    """Build a ledger for every supplied family before any new decisions are made."""
    sources = [(s['file'],s['snapshot']) for s in material['sources']]
    if sources != [(s['file'],s['snapshot']) for s in ledger['sources']]:
        raise ValueError('Cluster ledger and judgment material identify different source snapshots')
    if material['cards'].keys() != ledger['families'].keys():
        raise ValueError('Different candidate inventories in the cluster ledger and judgment material')
    old = set(final_report['retained'])
    if not old <= ledger['families'].keys():
        raise ValueError('Report contains out-of-inventory families')
    plans = {}
    for family, binding in ledger['families'].items():
        groups = binding['groups']
        if len({g['id'] for g in groups}) != len(groups):
            raise ValueError('Duplicate cluster identity for candidate')
        notes = _notes(source_report,family) if family in old else []
        events, initial, alternatives = [],[],[]
        matches = defaultdict(list)
        incomplete = bool(binding['unbound']) or any(g['uncertainties'] for g in groups)
        for note in notes:
            bound = [g['id'] for g in groups if _in_scope(note,set(g['scope_lines']))]
            for gid in bound:
                matches[gid].append(note)
            status = ('BOUND' if bound else 'UNBOUND_SCOPE' if not groups or incomplete else 'OUT_OF_SCOPE_GROUNDING')
            events.append(dict(note=note,status=status,groups=bound))
        for group in groups:
            anchors = _sinks(group)
            if not anchors:
                continue
            ids = [a['id'] for a in anchors]
            observations = matches[group['id']]
            if family not in old:
                initial.append(_task(family,group,'awaken',ids,[]))
            elif observations or not notes:
                initial.append(_task(family,group,'audit',ids,observations))
            for a in anchors:
                if a['tool']:
                    alternatives.append(_task(family,group,'reanchor',[a['id']],[]))
        plans[family] = dict(family=family,was_reported=family in old,scope_events=events,
                             initial=initial,alternatives=alternatives,incomplete_binding=incomplete or not groups)
    return plans


def failed_audit(reason):
    return dict(status='INSUFFICIENT', reason=str(reason), execution_error=True)


def _coordinates(material, group):
    scope = set(group['scope_lines'])
    return {int(n):(unit['file'],code) for unit in material['sources'] for n,code in unit['lines'].items()
            if int(n) in scope}


def _context(material, ledger, task):
    group = next(g for g in ledger['families'][task['family']]['groups'] if g['id']==task['group_id'])
    allowed = set(task['anchor_ids'])
    anchors = sorted((a for a in _sinks(group) if a['id'] in allowed),key=lambda a:a['id'])
    if len(anchors)!=len(allowed) or not anchors:
        raise ValueError('Audit task does not identify bound sink operations in this cluster')
    return group,{'A'+str(i):a for i,a in enumerate(anchors,1)},_coordinates(material,group)


def _guards(material, family, anchor):
    for site in material['cards'][family]['sites']:
        if (site.get('scope_status')=='local_syntax' and
                all(site.get(k)==anchor.get(k) for k in ('file','start','end'))):
            yield from site.get('guards',[])


def _guard_table(material, family, anchors, lines, group):
    items = {}
    for label, anchor in anchors.items():
        unique = {(g['line'],g['role'],g['code']) for g in _guards(material,family,anchor) if g['line'] in lines}
        known = {(line,role) for line,role,_ in unique}
        # Some native sinks are absent from a family's site card. A bound guard edge
        # still identifies the predicate's source line and its role for this exact node.
        for edge in group['edges']:
            if 'guard_ast_id' not in edge:
                continue
            role = edge['basis']
            guard_side,op_side = ('to','from') if role=='check_evaluates_operation' else ('from','to')
            line = edge[guard_side]
            if (edge.get(op_side+'_node')==anchor.get('node_id',anchor['id']) and line in lines and
                    (line,role) not in known):
                unique.add((line,role,lines[line][1].strip()))
        items[label] = {f'{label}.G{i}':dict(line=line,role=role,code=code) for i,(line,role,code) in
                        enumerate(sorted(unique),1)}
    return items


def _source_terms(code):
    # Calls, declarations and control syntax recur across unrelated guards. Prefer the actual operands.
    words = set(re.findall(r'[A-Za-z_$][A-Za-z_$0-9]*|0[xX][0-9a-fA-F]+|[0-9]+',code))
    return words - {'require','assert','if','else','return','revert','emit','function','public','private',
                    'internal','external','pure','view','payable','memory','storage','calldata'}


def _normalized_excerpt(value):
    trim = " \t\n`'\";."
    value = re.sub(r'^\s*(?:(?:F\d+[ \t]+)?(?:line[ \t]*|L)\d+[ \t]*[:|.-]?[ \t]*)', '', value.strip(trim),
                   flags=re.IGNORECASE)
    return re.sub(r'\s+', '', value.strip(trim))


def audit_request(material, ledger, task):
    group, anchors, lines = _context(material,ledger,task)
    family = task['family']
    card = material['cards'][family]
    guards = _guard_table(material,family,anchors,lines,group)
    operations = {key:dict(file=a['file'],lines=[a['line'],a['end_line']],kind=a['kind'],
                           code=a.get('code'),guards=guards[key])
                  for key,a in anchors.items()}
    view = dict(compiler={u['file']:u.get('compiler') for u in material['sources'] if any(
                f==u['file'] for f,_ in lines.values())}, property=card['definition'], candidates_subtypes=card['subtypes'],
                family=family,operations=operations,observations=task['notes'],
                relationships=sorted({(e['from'],e['kind'],e['to']) for e in group['edges']}),
                scope_limits=group['uncertainties'])
    source = '\n'.join(f'{file} L{n} | {code}' for n,(file,code) in sorted(lines.items()))
    goal = ('Test each supplied observation against the property and nominated operations.' if task['notes']
            else 'Independently test the nominated operations and property in the slice.')
    operations_prompt = 'Review operation '+next(iter(anchors))+'.' if len(anchors)==1 else (
        'Select a review subject from '+', '.join(anchors)+'.')
    body = '\n'.join([operations_prompt,goal,source,json.dumps(view,ensure_ascii=False,separators=(',',':'))])
    guard_ids = [guard for options in guards.values() for guard in options]
    has_unguarded = any(not options for options in guards.values())
    if has_unguarded:
        guard_ids.append('NONE')
    effects = []
    if any(guards.values()):
        effects.extend(('effective','ineffective','unrelated','unknown'))
    if has_unguarded:
        effects.append('no_bound_guard')
    props = dict(_SCHEMA['properties'],anchor=dict(type='string',enum=list(anchors)),
                 guard=dict(type='string',enum=guard_ids),guard_effect=dict(type='string',enum=effects))
    return [dict(role='system',content=INSTRUCTION),dict(role='user',content=body)],dict(_SCHEMA,properties=props)


def _relations(material, group, family, anchor, wanted):
    """Trace outward or inward dependencies by native node identity. Never join nodes just by line."""
    relations = {}
    for n in wanted:
        if anchor['line']<=n<=anchor['end_line']:
            relations[n]=dict(kind='selected_ast_operation',node=anchor['id'])
    for guard in _guards(material,family,anchor):
        if guard['line'] in wanted and guard['line'] not in relations:
            relations[guard['line']] = dict(kind='compiler_guard',role=guard['role'],quote=guard['code'])
    for reverse in (False,True):
        src,dst = ('to','from') if reverse else ('from','to')
        adjacent = defaultdict(list)
        for edge in group['edges']:
            a,b = edge.get(src+'_node'),edge.get(dst+'_node')
            if a is not None and b is not None:
                adjacent[a].append((b,edge[dst],edge['id']))
        start = anchor.get('node_id',anchor['id'])
        queue = deque([(start,())])
        seen = {start}
        while queue:
            node,path = queue.popleft()
            for other,line,edge_id in adjacent.get(node,()):
                trail = path+(edge_id,)
                if line in wanted and line not in relations:
                    relations[line] = dict(kind='compiler_path',direction='incoming' if reverse else 'outgoing',edges=list(trail))
                if other not in seen:
                    seen.add(other)
                    queue.append((other,trail))
    return relations


def _assessment(status, reason, **extra):
    return dict(status=status,reason=reason,**extra)


def parse_audit(raw, material, ledger, task):
    obj = strict_json(raw)
    if not isinstance(obj,dict) or set(obj)!=set(_SCHEMA['required']):
        raise ValueError('Incomplete causal audit record')
    claim = obj['why_the_claim_holds_or_fails']
    outcome = obj['material_effect_on_state_or_actor']
    group, anchors, lines = _context(material,ledger,task)
    if any(not isinstance(obj[k],str) for k in ('anchor','why_the_claim_holds_or_fails','material_effect_on_state_or_actor',
                                                'guard','guard_effect','guard_reason','decision')):
        raise ValueError('Invalid audit field type')
    decision = obj['decision']
    if decision not in _SCHEMA['properties']['decision']['enum']:
        raise ValueError('Unknown audit decision')
    m,c = obj['mechanism_line'],obj['consequence_line']
    if any(type(n) is not int or n<0 for n in (m,c)):
        raise ValueError('Invalid witness coordinates')
    if decision=='insufficient':
        return _assessment('INSUFFICIENT','model_unresolved')
    if obj['anchor'] not in anchors or m not in lines or c not in lines:
        # A malformed or unbound model reference cannot convict or refute the class.
        return _assessment('INSUFFICIENT','unbound_witness_reference')
    a = anchors[obj['anchor']]
    if not claim.strip() or not outcome.strip():
        return _assessment('INSUFFICIENT','missing_semantic_role')
    note_lines = {n for note in task['notes'] for n in (note['operation'],note['consequence']) if n is not None}
    relations = _relations(material,group,task['family'],a,{m,c}|note_lines)
    if m not in relations or c not in relations:
        if decision=='refuted':
            return _assessment('INSUFFICIENT','counterevidence_does_not_reach_selected_operation')
        return _assessment('CITATION_INVALID','no_compiler_or_intrinsic_link_to_selected_operation')
    matched = [note['id'] for note in task['notes'] if note['operation'] in relations
               and (note['consequence'] is None or note['consequence'] in relations)]
    if task['notes'] and not matched:
        return _assessment('CITATION_INVALID','observation_does_not_link_to_selected_operation')
    operation_code = a.get('code')
    if not isinstance(operation_code,str) or not operation_code.strip():
        return _assessment('INSUFFICIENT','missing_bound_operation_text')
    guards = _guard_table(material,task['family'],{obj['anchor']:a},lines,group)[obj['anchor']]
    guard = guards.get(obj['guard'])
    effect,reason = obj['guard_effect'],obj['guard_reason'].strip()
    if effect not in _SCHEMA['properties']['guard_effect']['enum']:
        raise ValueError('Invalid guard effect')
    guard_assessment = None
    if decision in ('supported','refuted'):
        if guard is None:
            if guards or obj['guard']!='NONE' or effect!='no_bound_guard':
                return _assessment('INSUFFICIENT','unbound_guard_assessment')
        else:
            if effect=='no_bound_guard' or not reason:
                return _assessment('INSUFFICIENT','missing_guard_assessment')
            guard_assessment = dict(id=obj['guard'],effect=effect,reason=reason,**guard)
        expressions = [operation_code,*(g['code'] for g in guards.values())]
        interpreted = _normalized_excerpt(claim)
        if not interpreted or any(interpreted==_normalized_excerpt(code) for code in expressions):
            return _assessment('INSUFFICIENT','operation_or_predicate_repeated_without_mechanism')
        if guard:
            if decision=='supported' and effect in ('effective','unknown'):
                return _assessment('INSUFFICIENT','guard_prevents_or_leaves_claim_unresolved')
            if decision=='refuted' and m==guard['line'] and effect!='effective':
                return _assessment('INSUFFICIENT','cited_guard_does_not_supply_affirmative_counterevidence')
            reason_terms = _source_terms(reason)
            if not (_source_terms(guard['code']) & reason_terms and _source_terms(operation_code) & reason_terms):
                return _assessment('INSUFFICIENT','guard_explanation_does_not_identify_predicate_and_operation')
    def cite(line, explanation):
        link = relations[line]
        quote = lines[line][1]
        if link['kind']=='selected_ast_operation':
            # Multiple Solidity operations can share a source line. An intrinsic
            # witness denotes the selected compiler operation only.
            quote = operation_code
        elif link['kind']=='compiler_guard':
            quote = link['quote']
        return dict(file=lines[line][0],line=line,quote=quote,assessment=explanation,link=link)

    witness = dict(operation=dict(anchor=a['id'],ast_id=a['ast_id'],file=a['file'],line=a['line'],end_line=a['end_line'],quote=operation_code,
                                  start=a['start'],end=a['end']),
                   mechanism=cite(m,claim),consequence=cite(c,outcome),
                   source_notes=matched,guard=guard_assessment)
    status = {'supported':'SUPPORTED','refuted':'REFUTED','citation_invalid':'CITATION_INVALID'}[decision]
    return _assessment(status,'bound_model_assessment',witness=witness)


def fallback_tasks(record, assessments_by_task_id):
    """Retry on unused legal tool sinks after the first audit fails to establish the family."""
    first = record['initial']
    if any(t['id'] not in assessments_by_task_id for t in first):
        raise ValueError('Missing initial audit receipts')
    if any(assessments_by_task_id[t['id']]['status']=='SUPPORTED' for t in first):
        return []
    inspected = set()
    for t in first:
        result = assessments_by_task_id[t['id']]
        witness = result.get('witness')
        if witness:
            operation = witness['operation']
            cited_operation_examined = any(
                note['id'] in witness['source_notes'] and operation['line'] <= note['operation'] <= operation['end_line']
                for note in t['notes'])
            if result['status']=='REFUTED' or (result['status']=='CITATION_INVALID' and cited_operation_examined):
                inspected.add((t['group_id'],operation['anchor']))
        # With no source observation, the single-sink first question already was a targeted audit.
        if not t['notes'] and len(t['anchor_ids'])==1:
            inspected.add((t['group_id'],t['anchor_ids'][0]))
    return [t for t in record['alternatives'] if (t['group_id'],t['anchor_ids'][0]) not in inspected]


def finalize(plan, assessments_by_task_id):
    result = dict(before=[],retained=[],pending=[],rejected=[],findings={},candidate_ledger={})
    for family,record in plan.items():
        if record['was_reported']:
            result['before'].append(family)
        followup = fallback_tasks(record,assessments_by_task_id)
        tasks = record['initial']+followup
        attempts = []
        for task in tasks:
            answer = assessments_by_task_id[task['id']]
            attempts.append(dict(task_id=task['id'],phase=task['phase'],group_id=task['group_id'],
                                 anchor_ids=task['anchor_ids'],**answer))
        positive = [r for r in attempts if r['status']=='SUPPORTED']
        if positive:
            status,reason,bucket = 'SUPPORTED','operation_consequence_witness','retained'
            result['findings'][family] = positive
        elif any(r['status']=='INSUFFICIENT' for r in attempts) or record['incomplete_binding']:
            status,reason,bucket = 'PENDING','incomplete_evidence_or_execution','pending'
        elif attempts or any(e['status']=='OUT_OF_SCOPE_GROUNDING' for e in record['scope_events']):
            status,reason,bucket = 'REJECTED','no_admissible_witness_after_available_tool_anchors','rejected'
        else:
            status,reason,bucket = 'PENDING','no_eligible_cluster_sink','pending'
        result[bucket].append(family)
        result['candidate_ledger'][family] = dict(was_reported=record['was_reported'],scope_events=record['scope_events'],
                                                 initial_tasks=[t['id'] for t in record['initial']],
                                                 fallback_tasks=[t['id'] for t in followup],attempts=attempts,
                                                 status=status,reason=reason)
    for key in ('before','retained','pending','rejected'):
        result[key].sort()
    return result
