"""Lossless evidence indexes and complete-candidate request planning.

IDs remain global. Dependency closure adds packet facts, never a candidate's
citation permission. Capacity failures do not turn missing checks into safety.
"""
import copy
import json
import re
from collections import defaultdict

from contract_evidence.baselines.direct_baseline import PRINCIPAL_LABEL_POLICY
from contract_evidence.common.schema import dumps, digest

_FACT_FIELDS = {'function_id', 'target_function_id', 'target_function_ids', 'continuation_function_id',
                'guard_id', 'continuation_guard_id', 'check_ids', 'operation_id', 'operation_ids',
                'intervening_write_ids', 'summary_id', 'parent_report_ids', 'related_ids','condition_dependency_ids','return_ids',
                'helper_operation_ids', 'event_operation_ids', 'helper_guard_id', 'return_id',
                'call_relation_id', 'success_effect_ids', 'precondition_ids', 'prefix_effect_ids',
                'argument_operation_ids', 'applied_function_id', 'entry_function_id', 'query_operation_id',
                'helper_function_id', 'predicate_guard_id', 'predicate_operation_id', 'helper_return_ids',
                'entry_operation_ids', 'native_call_relation_id'}


def _order(key):
    match = re.fullmatch(r'([A-Z]+)(\d+)', key)
    return (match[1], int(match[2])) if match else (key, 0)


def references(value, *, fields=None):
    result = set()
    def walk(item, field=None):
        if isinstance(item, dict):
            for key, child in item.items():walk(child, key)
        elif isinstance(item, list):
            for child in item:walk(child, field)
        elif isinstance(item, str) and (fields is None or field in fields):
            if re.fullmatch(r'[A-Z]\d+', item):result.add(item)
    walk(value)
    return result


def expand_packet(packet):
    result = copy.deepcopy(packet)
    if 'evidence_sets' not in result:
        if any(c.get('evidence_set_ids') for c in result.get('candidates', [])):
            raise ValueError('Missing evidence reference sets')
        return result
    sets = {}
    if result.get('schema_version') != 2 or not isinstance(result['evidence_sets'],list):
        raise ValueError('Invalid evidence reference schema')
    fact_ids={f['id'] for f in result['evidence']}
    for item in result.pop('evidence_sets'):
        if (not isinstance(item, dict) or set(item) != {'id','evidence_ids'}
                or not isinstance(item.get('id'),str)
                or not re.fullmatch(r'E\d+', item['id']) or item['id'] in sets
                or not isinstance(item['evidence_ids'], list)
                or any(not isinstance(key,str) or key not in fact_ids for key in item['evidence_ids'])
                or len(set(item['evidence_ids'])) != len(item['evidence_ids'])):
            raise ValueError('Invalid or duplicate evidence reference set')
        sets[item['id']] = item['evidence_ids']
    for candidate in result['candidates']:
        ids = candidate.pop('evidence_set_ids', [])
        if (not isinstance(ids,list) or any(not isinstance(key,str) or key not in sets for key in ids)
                or len(ids) != len(set(ids))):
            raise ValueError('Unknown or repeated evidence reference set')
        candidate['evidence_ids'] = sorted(set(candidate['evidence_ids']).union(*(sets[key] for key in ids)))
    result['schema_version'] = 1
    return result


def compact_packet(packet):
    """Share repeated non-report citation sets; preserve every semantic fact."""
    result = copy.deepcopy(packet)
    if 'evidence_sets' in result:return result
    facts = {f['id']:f for f in result['evidence']}
    groups = defaultdict(list)
    for c in result['candidates']:
        base = tuple(sorted(key for key in c['evidence_ids'] if facts[key]['kind'] != 'report'))
        if base:groups[base].append(c)
    sets = []
    for base, candidates in sorted(groups.items()):
        if len(candidates) < 2:continue
        key = 'E' + str(len(sets)+1)
        proposed = dict(id=key,evidence_ids=list(base))
        old_size = sum(len(dumps(c)) for c in candidates)
        replacements = [dict(c,evidence_ids=[e for e in c['evidence_ids'] if e not in base],evidence_set_ids=[key]) for c in candidates]
        if sum(len(dumps(c)) for c in replacements)+len(dumps(proposed)) >= old_size:continue
        sets.append(proposed)
        for c,new in zip(candidates,replacements):c.update(new)
    if sets:result.update(schema_version=2,evidence_sets=sets)
    return result


def select_packet(packet, candidate_ids):
    from contract_evidence.evidence.model.evidence_packet import validate_packet
    packet = expand_packet(packet)
    by_id = {c['id']:c for c in packet['candidates']}
    requested = set(candidate_ids)
    if requested - set(by_id):raise ValueError('Unknown candidate in evidence group')
    candidates = [copy.deepcopy(by_id[key]) for key in sorted(requested,key=_order)]
    facts = {f['id']:f for f in packet['evidence']}
    wanted = {key for c in candidates for key in c['evidence_ids']}
    pending = list(wanted)
    while pending:
        key = pending.pop()
        if key not in facts:raise ValueError('Broken evidence dependency: '+key)
        refs = references(facts[key],fields=_FACT_FIELDS)
        if refs - set(facts):raise ValueError('Broken evidence dependency')
        for ref in refs-wanted:wanted.add(ref);pending.append(ref)
    chosen = [copy.deepcopy(facts[key]) for key in sorted(wanted,key=_order)]
    for fact in chosen:
        if 'candidate_ids' in fact:
            fact['candidate_ids'] = sorted(set(fact['candidate_ids']) & requested,key=_order)
    result = copy.deepcopy(packet)
    result.update(candidates=candidates,evidence=chosen)
    from .semantic_alignment_projection import restrict
    restrict(result)
    symbols = references(chosen) | references(candidates)
    if 'symbol_types' in result:
        result['symbol_types'] = sorted((s for s in result['symbol_types'] if s['id'] in symbols),key=lambda s:_order(s['id']))
    if 'coverage' in result:
        result['coverage'].update(target_candidate_count=len(candidates),
            target_report_count=sum(f['kind']=='report' for f in chosen),
            selected_function_count=sum(f['kind']=='function' for f in chosen))
    validate_packet(result)
    return result


def encode_envelope(data, *, readable=False, input_encoding=None):
    if input_encoding is not None:
        from contract_evidence.evidence.model.evidence_encoding import POLICY, encode_shared
        if input_encoding != POLICY:
            raise ValueError('Unknown evidence input encoding')
        return dumps(encode_shared(data))
    # Expose nested branch scopes without changing facts, permissions or order.
    # The decision depends only on supplied structure, never a label or verdict.
    def branches(value):
        if isinstance(value,dict):
            return bool(value.get('control_path')) or any(branches(v) for v in value.values())
        return isinstance(value,list) and any(branches(v) for v in value)
    if readable and branches(data):
        expanded=json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True,allow_nan=False)
        # Whitespace must not push an otherwise valid candidate past context.
        # This deterministic byte cap is conservative; planning still counts
        # the exact tokenizer output for every group/repair/selection envelope.
        if len(expanded.encode('utf-8')) <= 65536:return expanded
    return dumps(data)


def render(packet, labels, instruction, feedback=None, *, execution_order=False):
    wire=compact_packet(packet)
    if execution_order:
        # Presentation only: retain every fact, global ID and candidate permission.
        kinds={'function':0,'operation':1,'guard':2,'control_transfer':2,'call_relation':3,'state_relation':4,
               'library_summary':5,'missing_fact':6,'report':7}
        wire['evidence']=sorted(wire['evidence'],key=lambda f:(kinds[f['kind']],
            int(f.get('function_id','F0')[1:]),f.get('order',-1),int(f['id'][1:])))
    data = dict(labels=labels,label_policy=PRINCIPAL_LABEL_POLICY,evidence=wire)
    if feedback is not None:data['protocol_feedback']=feedback
    return [dict(role='system',content=instruction),dict(role='user',content=encode_envelope(data,readable=execution_order))]


def count_messages(tokenizer, messages):
    count=tokenizer.count(messages)
    if type(count) is not int or count<0:raise ValueError('Invalid local tokenizer count')
    return count


def message_costs(packet, tokenizer, labels, instruction):
    wire=compact_packet(packet)
    base=copy.deepcopy(wire);base.update(evidence=[],candidates=[])
    if 'symbol_types' in base:base['symbol_types']=[]
    if 'evidence_sets' in base:base['evidence_sets']=[]
    middle=copy.deepcopy(base);middle['evidence']=wire['evidence']
    if 'symbol_types' in wire:middle['symbol_types']=wire['symbol_types']
    def count(p):
        return count_messages(tokenizer,[dict(role='system',content=instruction),dict(role='user',content=dumps(
            dict(labels=labels,label_policy=PRINCIPAL_LABEL_POLICY,evidence=p)))])
    a,b,c=count(base),count(middle),count(wire)
    return dict(total=c,instructions_and_envelope=a,facts_and_types=b-a,candidate_indexes=c-b)


def plan_requests(packet, tokenizer, labels, instruction, *, context_window, total_budget, max_output_tokens, candidate_output_tokens=112,reserve_selection=False,execution_order=False,renderer=None,select_principal=True,thinking_token_budget=None,packing_policy=None):
    if packing_policy not in (None,'dependency_overlap_v1'):
        raise ValueError('Invalid evidence packing policy')
    if type(select_principal) is not bool:raise ValueError('Invalid principal selection policy')
    if type(candidate_output_tokens) is not int or candidate_output_tokens<=0:raise ValueError('Invalid candidate output reserve')
    if any(type(n) is not int or n<=0 for n in (context_window,total_budget,max_output_tokens)):
        raise ValueError('Request limits must be positive integers')
    if thinking_token_budget is not None and (type(thinking_token_budget) is not int
            or not 0<=thinking_token_budget<max_output_tokens):
        raise ValueError('Invalid thinking token budget')
    answer_capacity=max_output_tokens-(thinking_token_budget or 0)
    render_request=renderer or render
    ids=sorted((c['id'] for c in packet['candidates']),key=_order)
    full=select_packet(packet,ids)
    full_count=count_messages(tokenizer,render_request(full,labels,instruction,execution_order=execution_order))
    plan=dict(version=2,candidate_output_tokens=candidate_output_tokens,candidate_ids=ids,groups=[],blocked_reason=None,blocked_candidate_ids=[],
              full_input_tokens=full_count,initial_input_tokens=0,selection_reserve_tokens=0,required_tokens=0,planned_calls=0)
    if reserve_selection:plan.update(version=3,reserve_selection=True)
    if not select_principal:plan.update(version=4,select_principal=False,reserve_selection=False)
    if thinking_token_budget is not None:
        plan.update(thinking_token_budget=thinking_token_budget,answer_output_tokens=answer_capacity)
    if packing_policy is not None:
        plan.update(packing_policy=packing_policy,selection_capacity_policy='context_bound_v1')
    if not ids:return plan
    limit=(answer_capacity-256)//candidate_output_tokens
    if limit<1:
        plan.update(blocked_reason='joint_output_capacity_exceeded',blocked_candidate_ids=ids);return plan
    def proposal(keys,subset=None):
        if subset is None:subset=select_packet(full,keys)
        messages=render_request(subset,labels,instruction,execution_order=execution_order)
        return dict(candidate_ids=list(keys),input_tokens=count_messages(tokenizer,messages),
                    packet_sha256=digest(subset),messages_sha256=digest(messages))
    if packing_policy is None:
        current=[]
        for cid in ids:
            proposed=proposal(current+[cid])
            if current and (len(current)>=limit or proposed['input_tokens']+max_output_tokens>context_window):
                plan['groups'].append(proposal(current));current=[];proposed=proposal([cid])
            if proposed['input_tokens']+max_output_tokens>context_window:
                plan.update(blocked_reason='evidence_request_exceeds_context',blocked_candidate_ids=[cid],
                            blocked_input_tokens=proposed['input_tokens']);return plan
            current.append(cid)
        if current:plan['groups'].append(proposal(current))
    else:
        from fractions import Fraction
        # Weights guide only the search order. Every proposal is still rendered
        # with full dependency closure and counted by the actual tokenizer.
        weights={fact['id']:len(dumps(fact).encode('utf-8')) for fact in full['evidence']}
        closures={};closure_weights={};singletons={}
        for cid in ids:
            subset=select_packet(full,[cid])
            closures[cid]={fact['id'] for fact in subset['evidence']}
            closure_weights[cid]=sum(weights[key] for key in closures[cid])
            singletons[cid]=proposal([cid],subset)
            if singletons[cid]['input_tokens']+max_output_tokens>context_window:
                plan.update(blocked_reason='evidence_request_exceeds_context',blocked_candidate_ids=[cid],
                            blocked_input_tokens=singletons[cid]['input_tokens']);return plan
        remaining=set(ids)
        while remaining:
            seed=min(remaining,key=lambda cid:(-closure_weights[cid],_order(cid)))
            remaining.remove(seed)
            current=[seed];current_closure=set(closures[seed]);group=singletons[seed]
            while remaining and len(current)<limit:
                current_weight=sum(weights[key] for key in current_closure)
                def rank(cid):
                    overlap=sum(weights[key] for key in closures[cid] & current_closure)
                    marginal=closure_weights[cid]-overlap
                    union=current_weight+marginal
                    return (-Fraction(overlap,union) if union else Fraction(0),marginal,_order(cid))
                for cid in sorted(remaining,key=rank):
                    proposed=proposal(sorted(current+[cid],key=_order))
                    if proposed['input_tokens']+max_output_tokens<=context_window:
                        current=proposed['candidate_ids'];group=proposed
                        current_closure.update(closures[cid]);remaining.remove(cid)
                        break
                else:
                    break
            plan['groups'].append(group)
    count=len(plan['groups'])
    plan['initial_input_tokens']=sum(g['input_tokens'] for g in plan['groups'])
    # Conservative planning allowance; runtime also checks exact selection and
    # correction envelopes. This is reserved capacity, never observed usage.
    needs_selection=select_principal and (count>1 or reserve_selection and len(ids)>1)
    plan['selection_reserve_tokens']=full_count+(count+1)*max_output_tokens if needs_selection else 0
    if packing_policy is not None and needs_selection:
        # One callable selection, including its output, cannot exceed context.
        # Runtime still gates the actual selection and every correction.
        plan['selection_reserve_tokens']=min(context_window,plan['selection_reserve_tokens'])
    plan['required_tokens']=plan['initial_input_tokens']+count*max_output_tokens+plan['selection_reserve_tokens']
    plan['planned_calls']=count+int(needs_selection)
    if plan['required_tokens']>total_budget:plan['blocked_reason']='evidence_request_exceeds_budget'
    return plan
