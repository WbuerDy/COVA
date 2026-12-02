"""Candidate-scoped gap requests and local, source-free evidence additions."""
import copy
from collections import OrderedDict


class EvidenceCache:
    """Bounded, caller-owned reuse of successful content-bound computations.

    Keys hash actual inputs; values are detached on insertion and retrieval.
    An instance belongs to one contract execution, never a global model cache.
    """
    def __init__(self, capacity=128):
        if type(capacity) is not int or capacity < 1:
            raise ValueError('Evidence cache capacity must be positive')
        self.capacity = capacity
        self._values = OrderedDict()

    def run(self, namespace, inputs, compute):
        from contract_evidence.common.schema import digest
        key = (namespace, digest(inputs))
        if key not in self._values:
            value = compute()  # Exceptions must never populate the cache.
            self._values[key] = copy.deepcopy(value)
            if len(self._values) > self.capacity:
                self._values.popitem(last=False)
        self._values.move_to_end(key)
        return copy.deepcopy(self._values[key])


def _memo(cache, namespace, inputs, compute):
    return compute() if cache is None else cache.run(namespace, inputs, compute)


def _alignment_options(packet):
    """Effective extraction policy, including defaults for older packets."""
    alignment = packet.get('semantic_alignment', {})
    return dict(alignment_k_hop=alignment.get('k_hop', 3),
                max_ambiguity_sinks=alignment.get('max_ambiguity_sinks', 3))


def _history_alignment_options(row):
    versions = row['evidence_versions']
    options = _alignment_options(versions[0]['packet'])
    cap = row.get('max_ambiguity_sinks', options['max_ambiguity_sinks'])
    if (type(cap) is not int or cap <= 0 or cap != options['max_ambiguity_sinks']
            or any(_alignment_options(version['packet']) != options for version in versions)):
        raise ValueError('Semantic alignment policy differs from evidence history')
    if 'semantic_alignment' in versions[0]['packet']:
        from contract_evidence.common.schema import strict_json
        from contract_evidence.evidence.model.evidence_encoding import expand_shared
        requests = [row.get('messages')] + [entry.get('messages') for entry in row.get('ledger', [])
                    if entry.get('group_index') is not None]
        for messages in requests:
            if messages is None:
                continue
            data = expand_shared(strict_json(messages[1]['content']))
            if 'evidence' in data and _alignment_options(data['evidence']) != options:
                raise ValueError('Semantic alignment policy differs from recorded request')
    return options

# Requests identify the missing relationship, never a path, name or free text.
_GAP_KINDS={
 'library_body':{'library_summary'},
 'control_flow':{'operation','guard','call_relation'},
 'call_target':{'call_relation'},
 'modifier_binding':{'guard'},
 'expression_structure':{'operation','guard','library_summary'},
 'source_location':{'report'},
 'state_binding':{'state_relation'},
 'dependency_source':{'missing_fact'},
}


def gap_options(packet,candidate):
    facts={f['id']:f for f in packet['evidence']}
    return [dict(kind=kind,evidence_id=key) for key in candidate['evidence_ids']
            for kind,kinds in sorted(_GAP_KINDS.items()) if facts[key]['kind'] in kinds
            and (kind!='modifier_binding' or facts[key].get('guard_kind')=='modifier_application')]


def validate_requests(requests,packet,candidate,verdict,*,option_provider=None):
    if not isinstance(requests,list) or len(requests)>2:
        raise ValueError('invalid_missing_requests')
    allowed=(option_provider or gap_options)(packet,candidate)
    if any(not isinstance(r,dict) or set(r)!={'kind','evidence_id'} or r not in allowed for r in requests):
        raise ValueError('invalid_missing_requests')
    if len({(r['kind'],r['evidence_id']) for r in requests})!=len(requests):
        raise ValueError('duplicate_missing_requests')
    if bool(requests)!=(verdict=='insufficient'):
        raise ValueError('missing_requests_contradict_verdict')
    return copy.deepcopy(requests)


def _local_functions(fact,kind,facts):
    """Locate existing local bodies relevant to a typed gap, not an arbitrary path.

    Expanding a body adds syntax/value-flow context. It does not upgrade alias,
    call applicability or runtime reachability from possible to proven.
    """
    if kind=='source_location':return set()  # Alignment already attempted locally.
    if kind in ('reentry_mechanism','loss_mechanism','risk_relation'):return set()  # No provider may invent the loss mechanism.
    if kind in ('compiler_semantics','type_semantics'):return set()  # No provider for these missing semantics.
    if kind=='state_binding':
        return {use['function_id'] for group in ('readers','writers') for use in fact.get(group,[])}
    if kind in ('call_target','modifier_binding'):
        return set(fact.get('target_function_ids',[])) | {
            alternative['target_function_id'] for alternative in fact.get('alternatives',[])}
    if kind=='dependency_source':
        functions=set()
        for key in fact.get('related_ids',[]):
            related=facts.get(key,{})
            if related.get('kind')=='function':functions.add(key)
            elif related.get('kind')=='call_relation':functions.update(_local_functions(related,'call_target',facts))
            elif related.get('guard_kind')=='modifier_application':functions.update(_local_functions(related,'modifier_binding',facts))
            elif related.get('function_id'):functions.add(related['function_id'])
        return functions
    functions={fact['function_id']} if fact.get('function_id') else set()
    if fact.get('guard_kind')=='modifier_application':functions.update(_local_functions(fact,'modifier_binding',facts))
    if kind=='control_flow':
        # The explicit modifier continuation may enter another modifier before
        # reaching the body. Use the same scope for gap warrants and expansion.
        current, seen = fact, set()
        while current.get('id') not in seen:
            seen.add(current.get('id'))
            if current.get('continuation_function_id'):
                functions.add(current['continuation_function_id'])
            continuation=facts.get(current.get('continuation_guard_id'))
            if not continuation:break
            if continuation.get('function_id'):functions.add(continuation['function_id'])
            functions.update(_local_functions(continuation,'modifier_binding',facts))
            current=continuation
    return functions


def supplement_evidence(record,labels,packet,identity,requests,*,validate_gap_requests=None,cache=None):
    """Append source-derived operations from bounded local target functions.

    Old facts and permissions stay immutable. Missing or already supplied bodies
    remain unavailable/no_new_facts; a request is never itself evidence.
    """
    from contract_evidence.evidence.model.evidence_packet import prepare_evidence,validate_packet,extend_operation_inventory
    from contract_evidence.evidence.model.evidence_groups import select_packet,references,_FACT_FIELDS
    validate_packet(packet)
    result=copy.deepcopy(packet);ident=copy.deepcopy(identity)
    candidates={c['id']:c for c in result['candidates']}
    facts={f['id']:f for f in result['evidence']};outcomes=[]
    targets=[]
    for request in requests:
        if (not isinstance(request,dict) or set(request)!={'candidate_id','kind','evidence_id'}
                or request['candidate_id'] not in candidates):
            raise ValueError('Invalid supplement request candidate')
        c=candidates[request['candidate_id']]
        (validate_gap_requests or validate_requests)([{k:request[k] for k in ('kind','evidence_id')}],result,c,'insufficient')
        targets.append(_local_functions(facts[request['evidence_id']],request['kind'],facts))
    if not requests:return dict(packet=result,identity=ident,outcomes=[])
    options=_alignment_options(packet)
    baseline=_memo(cache, 'raw_evidence', [record,labels,options], lambda: prepare_evidence(record,labels,**options))
    if _alignment_options(baseline['packet']) != options:
        raise ValueError('Supplement changed semantic alignment policy')
    base=select_packet(baseline['packet'],[c['id'] for c in baseline['packet']['candidates']])
    canonical=select_packet(packet,list(candidates));canonical_facts={f['id']:f for f in canonical['evidence']}
    if ({c['id']:c['category'] for c in base['candidates']} != {c['id']:c['category'] for c in result['candidates']}
            or any(canonical_facts.get(f['id'])!=f for f in base['evidence'])):
        raise ValueError('Supplement source does not match the initial evidence')
    for namespace,mapping in baseline['audit']['id_maps'].items():
        if any(ident.get(namespace,{}).get(key)!=value for key,value in mapping.items()):
            raise ValueError('Supplement identity differs from original source')
    all_functions=set().union(*targets)
    code_ids={ident['F'][key] for key in all_functions if key in ident.get('F',{})}
    rebuilt_facts={}
    if code_ids:
        expanded=_memo(cache, 'expanded_evidence', [record,labels,sorted(code_ids),ident,options],
            lambda: prepare_evidence(record,labels,expanded_code_ids=sorted(code_ids),identity_maps=ident,**options))
        rebuilt=expanded['packet'];ident=expanded['audit']['id_maps']
        rebuilt_facts={f['id']:f for f in rebuilt['evidence']}
    for request,functions in zip(requests,targets):
        c=candidates[request['candidate_id']]
        outcome=dict(request,status='unavailable',added_evidence_ids=[])
        if functions and all(key in ident.get('F',{}) for key in functions):
            wanted={f['id'] for f in rebuilt_facts.values() if f['kind']=='operation' and f['function_id'] in functions}
            # Gaps point TO expanded functions/operations, so outward dependency
            # closure cannot find them. Preserve newly discovered uncertainty.
            wanted.update(f['id'] for f in rebuilt_facts.values() if f['kind']=='missing_fact'
                and set(f.get('related_ids',[])) & (functions | wanted)
                and request['candidate_id'] in f.get('candidate_ids',[]))
            pending=list(wanted)
            while pending:
                key=pending.pop()
                # Existing facts are immutable: do not silently follow a
                # reprojected variant with stronger/different relationships.
                for ref in references(facts.get(key,rebuilt_facts.get(key)),fields=_FACT_FIELDS)-wanted:
                    wanted.add(ref);pending.append(ref)
            added=sorted(wanted-set(c['evidence_ids']))
            for key in sorted(wanted-set(facts)):
                if key not in rebuilt_facts:raise ValueError('Unresolved local supplement dependency')
                fact=copy.deepcopy(rebuilt_facts[key]);result['evidence'].append(fact);facts[key]=fact
            if added:
                c['evidence_ids']=sorted(set(c['evidence_ids'])|wanted)
                extend_operation_inventory(c, rebuilt)
                known={s['id'] for s in result.get('symbol_types',[])}
                symbols=references([facts[key] for key in wanted])
                result.setdefault('symbol_types',[]).extend(copy.deepcopy(s) for s in rebuilt.get('symbol_types',[])
                    if s['id'] in symbols-known)
            outcome.update(status='added' if added else 'no_new_facts',added_evidence_ids=added)
        outcomes.append(outcome)
    validate_packet(result)
    return dict(packet=result,identity=ident,outcomes=outcomes)


def validate_versions(row, labels, record=None, cache=None, *, tokenizer=None):
    """Validate actual content every time; reuse verified immutable transitions."""
    from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
    from contract_evidence.common.schema import digest
    protocol = row.get('protocol_version', 3)
    versions = row.get('evidence_versions')
    if not isinstance(versions, list) or not versions or versions[0].get('packet') != row['evidence_packet']:
        raise ValueError('Missing initial evidence version')
    options = _history_alignment_options(row)

    def derive_source():
        source = record
        if row.get('candidate_discovery') is not None and source is not None:
            from contract_evidence.collection.candidate_discovery import discover_candidates
            source, audit = discover_candidates(source, labels, policy=row['candidate_discovery'],**options)
            if row.get('candidate_discovery_audit') != audit:
                raise ValueError('Candidate discovery differs from local source derivation')
        prepare = prepare_evidence
        if protocol == 7:
            from contract_evidence.evidence.protocol.evidence_grounded import prepare_evidence as prepare
        identity = None
        if source is not None and (protocol == 7 or len(versions) > 1 or bool(row.get('supplements'))):
            prepared = prepare(source, labels, **options)
            identity = prepared['audit']['id_maps']
            if protocol == 7:
                from contract_evidence.evidence.model.evidence_groups import select_packet
                initial = prepared['packet']
                if select_packet(initial, [c['id'] for c in initial['candidates']]) != versions[0]['packet']:
                    raise ValueError('Initial grounded evidence differs from source derivation')
        return source, identity

    source_key = [record, labels, protocol, row.get('candidate_discovery'),
                  row.get('candidate_discovery_audit'), versions[0]['packet'], protocol == 7 or len(versions) > 1 or bool(row.get('supplements'))]
    record, identity = _memo(cache, 'version_source', source_key, derive_source)
    source_hash = digest(record)
    previous = None
    version_identities=[]
    for version in versions:
        packet = version.get('packet')
        _memo(cache, 'valid_packet', packet, lambda: validate_packet(packet))
        if digest(packet) != version.get('packet_sha256'):
            raise ValueError('Evidence version hash differs')
        if previous is not None:
            identity = _memo(cache, 'version_transition',
                [protocol, labels, source_hash, previous, version, identity],
                lambda: _validate_version_transition(previous, version, labels, record, identity, protocol, cache))
        version_identities.append(copy.deepcopy(identity))
        previous = packet
    # Terminal provider calls do not create an evidence version. Recompute them
    # from source too: a projection of unauthenticated outcomes is not provenance.
    for event in row.get('supplements', []):
        if 'to_version' in event:
            continue
        _terminal_shape(row,event)
        if event['status']=='supplement_round_limit':
            continue
        number=event.get('from_version')
        if type(number) is not int or not 0<=number<len(versions):
            raise ValueError('Invalid terminal supplement source version')
        if record is not None:
            provider=supplement_evidence
            if protocol<5:
                from contract_evidence.evidence.protocol.evidence_supplement_legacy import supplement_evidence as provider
            elif protocol==6:
                from contract_evidence.evidence.protocol.evidence_reasoning import supplement_evidence as provider
            elif protocol==7:
                from contract_evidence.evidence.protocol.evidence_grounded import supplement_evidence as provider
            terminal=provider(record,labels,versions[number]['packet'],version_identities[number],event['requests'],
                              **({'cache':cache} if protocol==7 else {}))
            if terminal['outcomes']!=event.get('outcomes'):
                raise ValueError('Terminal supplement differs from local source derivation')
            if event['status']=='supplement_budget_or_context_exhausted':
                _validate_capacity(row,labels,event,versions,terminal['packet'],tokenizer)
            elif terminal['packet']!=versions[number]['packet']:
                raise ValueError('No-addition supplement changed the packet')
        elif event.get('capacity') is not None:
            _capacity_arithmetic(row,event)
    if row.get('final_evidence_packet') != previous:
        raise ValueError('Final evidence version differs')
    return [version['packet'] for version in versions]


def _validate_version_transition(previous, version, labels, record, identity, protocol, cache=None):
    from contract_evidence.evidence.model.evidence_packet import extend_operation_inventory
    from contract_evidence.evidence.protocol.evidence_grounded import validate_requests as grounded_requests
    from contract_evidence.evidence.protocol.evidence_reasoning import validate_requests as reasoning_requests
    validate_gap_requests = grounded_requests if protocol == 7 else reasoning_requests if protocol == 6 else validate_requests
    packet = version['packet']
    requests=version.get('requests');outcomes=version.get('outcomes')
    if not isinstance(requests,list) or not requests or not isinstance(outcomes,list) or len(outcomes)!=len(requests):
        raise ValueError('Invalid supplement version provenance')
    before={f['id']:f for f in previous['evidence']};after={f['id']:f for f in packet['evidence']}
    if any(after.get(key)!=value for key,value in before.items()):
        raise ValueError('Supplement changed an existing fact')
    old={c['id']:c for c in previous['candidates']};new={c['id']:c for c in packet['candidates']}
    if set(old)!=set(new):raise ValueError('Supplement changed candidate identity')
    extra={key:set() for key in old}
    for request,outcome in zip(requests,outcomes):
        if (set(request)!={'candidate_id','kind','evidence_id'} or request['candidate_id'] not in old
                or set(outcome)!={'candidate_id','kind','evidence_id','status','added_evidence_ids'}
                or any(outcome[k]!=v for k,v in request.items())
                or outcome['status'] not in ('added','unavailable','no_new_facts')):
            raise ValueError('Invalid typed supplement outcome')
        validate_gap_requests([{k:request[k] for k in ('kind','evidence_id')}],previous,old[request['candidate_id']],'insufficient')
        ids=outcome['added_evidence_ids']
        if (not isinstance(ids,list) or any(not isinstance(key,str) or key not in after for key in ids)
                or len(ids)!=len(set(ids)) or bool(ids)!=(outcome['status']=='added')):
            raise ValueError('Invalid added supplement references')
        extra[request['candidate_id']].update(ids)
    for key,c in old.items():
        expected=copy.deepcopy(c);expected['evidence_ids']=sorted(set(c['evidence_ids'])|extra[key])
        if protocol==7:
            expected['deferred_evidence_ids']=[k for k in c.get('deferred_evidence_ids',[]) if k not in extra[key]]
        # Only newly granted functions can add source inventory rows.
        # Existing counts must agree across all candidates/versions;
        # with a record, the provider below re-derives new counts too.
        extend_operation_inventory(expected, previous, packet)
        actual=copy.deepcopy(new[key])
        # Multiple requests append newly discovered functions in request
        # order. Inventory meaning is keyed by function, not that order;
        # validate_packet already rejects duplicates/inconsistent counts.
        for view in (expected,actual):
            if 'operation_inventory' in view:
                view['operation_inventory']=sorted(view['operation_inventory'],key=lambda r:r['function_id'])
        if actual!=expected:raise ValueError('Supplement widened an unrelated candidate')
    allowed=set().union(*extra.values())
    if protocol==7:
        from contract_evidence.evidence.model.evidence_focus import closure
        allowed=closure(after,allowed)
    if not set(after)-set(before)<=allowed:
        raise ValueError('Unrequested fact in supplement version')
    if any(packet.get(k)!=v for k,v in previous.items() if k not in ('candidates','evidence','symbol_types')):
        raise ValueError('Supplement changed fixed evidence metadata')
    old_types={s['id']:s for s in previous.get('symbol_types',[])}
    new_types={s['id']:s for s in packet.get('symbol_types',[])}
    if any(new_types.get(k)!=v for k,v in old_types.items()):raise ValueError('Supplement changed symbol types')
    if record is not None:
        provider=supplement_evidence
        if protocol<5:
            from contract_evidence.evidence.protocol.evidence_supplement_legacy import supplement_evidence as provider
        elif protocol==6:
            from contract_evidence.evidence.protocol.evidence_reasoning import supplement_evidence as provider
        elif protocol==7:
            from contract_evidence.evidence.protocol.evidence_grounded import supplement_evidence as provider
        derived=provider(record,labels,previous,identity,requests,**({'cache':cache} if protocol==7 else {}))
        identity=derived['identity']
        if derived['packet']!=packet or derived['outcomes']!=outcomes:
            raise ValueError('Supplement differs from local source derivation')
    return identity


def validate_history(row,labels,cache=None):
    """Tie supplements and published conclusions to accepted model responses.

    Without source, terminal provider observations can only be checked for
    internal consistency. validate_versions(record=...) rederives provenance.
    """
    _history_alignment_options(row)
    _selective_rechecks(row)
    if row.get('supplement_capacity_policy') not in (None,'request_capacity_v1'):
        raise ValueError('Unknown supplement capacity policy')
    from contract_evidence.verification.effects.evidence_random_outcome import check_policy
    assessment_policy=row.get('assessment_policy')
    check_policy(assessment_policy)
    if row.get('request_plan',{}).get('assessment_policy') != assessment_policy:
        raise ValueError('Assessment policy differs from request plan')
    if assessment_policy is not None and row.get('protocol_version') != 7:
        raise ValueError('Assessment policy requires the grounded evidence protocol')
    if row.get('protocol_version') == 7:
        from contract_evidence.common.schema import strict_json
        requests = [row.get('messages')] + [entry.get('messages') for entry in row.get('ledger', [])
                    if entry.get('group_index') is not None]
        for messages in requests:
            # The request itself binds the policy even for a group with no120
            # candidates, whose accepted assessments have no randomness field.
            if messages is None and assessment_policy is None:
                continue
            if not isinstance(messages, list) or len(messages) != 2:
                raise ValueError('Missing assessment policy request binding')
            data = strict_json(messages[1]['content'])
            if data.get('assessment_policy') != assessment_policy:
                raise ValueError('Assessment policy differs from recorded request')
    from contract_evidence.evidence.model.evidence_groups import select_packet
    from contract_evidence.evidence.runtime.evidence_inference import parse_joint
    import contract_evidence.evidence.runtime.evidence_selection as evidence_selection
    validate_gap_requests=validate_requests
    if row.get('protocol_version')==4:
        from contract_evidence.evidence.protocol.evidence_steps_v4 import parse_checks
    elif row.get('protocol_version')==6:
        from contract_evidence.evidence.protocol.evidence_reasoning import parse_checks,validate_requests as validate_gap_requests
    elif row.get('protocol_version')==7:
        from contract_evidence.evidence.protocol.evidence_grounded import parse_checks,validate_requests as validate_gap_requests
    else:
        from contract_evidence.evidence.protocol.evidence_steps import parse_checks
    if row.get('protocol_version') == 7:
        from functools import partial
        parse_checks=partial(parse_checks,assessment_policy=assessment_policy)
    from contract_evidence.common.schema import strict_json,dumps
    versions=row['evidence_versions'];plan=row['request_plan']
    latest={};snapshots={};selected=None
    for entry in row.get('ledger',[]):
        index=entry.get('group_index');round_number=entry.get('supplement_round',0)
        if index is None:
            if row.get('full_report') is True:
                raise ValueError('Full reports cannot contain principal selection calls')
            if len(latest)!=len(plan['groups']):raise ValueError('Selection before complete initial groups')
            if entry.get('status')=='ok':
                value=strict_json(entry['response']['choices'][0]['message']['content'])
                full_checks=[c for group in latest.values() for c in group['checks']]
                checks={c['candidate_id']:{k:c[k] for k in ('evidence','reason','verdict')}
                        for group in latest.values() for c in group['checks']}
                if row.get('protocol_version') in (5,6,7):
                    selection_checks=(full_checks if row.get('selection_policy') is not None else
                                      [dict(candidate_id=cid,**check) for cid,check in checks.items()])
                    selection_packet=versions[entry['evidence_version']]['packet']
                    selected=_memo(cache,'accepted_selection',
                        [row.get('protocol_version'),assessment_policy,row.get('selection_policy'),value,selection_packet,selection_checks,labels],
                        lambda: evidence_selection.parse_selection(dumps(value),selection_packet,selection_checks,labels,
                            selection_policy=row.get('selection_policy'),assessment_policy=assessment_policy))
                else:
                    if not isinstance(value,dict) or set(value)!={'prediction'}:raise ValueError('Invalid selection response history')
                    _,selected=parse_joint(dumps(dict(checks=checks,prediction=value['prediction'])),
                        versions[entry['evidence_version']]['packet'],labels)
            continue
        if round_number and (index,round_number-1) not in snapshots:
            raise ValueError('Supplement without preceding accepted group check')
        if entry.get('status')!='ok':continue
        if (index,round_number) in snapshots:raise ValueError('Repeated accepted verification round')
        candidate_ids=review_candidate_ids(row,index,entry['evidence_version'],round_number)
        packet=select_packet(versions[entry['evidence_version']]['packet'],candidate_ids)
        content=entry['response']['choices'][0]['message']['content']
        checks,prediction=_memo(cache, 'accepted_response', [row.get('protocol_version'), assessment_policy, content, packet, labels],
            lambda: parse_checks(content,packet,labels) if row.get('protocol_version') in (4,5,6,7) else
                    parse_joint(content,packet,labels,request_gaps=True))
        if round_number and row.get('supplement_policy') == 'changed_candidate_view_v1':
            group=merge_group(latest[index],checks,versions[entry['evidence_version']]['packet'],labels)
        else:
            group=dict(candidate_ids=plan['groups'][index]['candidate_ids'],checks=checks,prediction=prediction,status='ok')
        snapshots[index,round_number]=group['checks'];latest[index]=group
    linked=set()
    for event in row.get('supplements',[]):
        index=event.get('group_index');number=event.get('round')
        previous=number if event.get('status')=='supplement_round_limit' else number-1
        checks=snapshots.get((index,previous))
        if checks is None:raise ValueError('Supplement event lacks an accepted check')
        expected=[dict(candidate_id=c['candidate_id'],**request) for c in checks
                  if c['verdict']=='insufficient' for request in c['missing']]
        if not expected or event.get('requests')!=expected:
            raise ValueError('Supplement not requested by the accepted model checks')
        if 'to_version' in event:
            version=event['to_version']
            if type(version) is not int or not 0<version<len(versions) or version in linked:
                raise ValueError('Invalid supplement history version')
            if versions[version]['requests']!=expected or versions[version]['outcomes']!=event.get('outcomes'):
                raise ValueError('Supplement version differs from requested history')
            review_candidate_ids(row,index,version,number)
            accepted=any(e.get('group_index')==index and e.get('supplement_round',0)==number
                         and e.get('evidence_version')==version and e.get('status')=='ok'
                         for e in row.get('ledger',[]))
            if (event.get('status')=='rechecked') != accepted:
                raise ValueError('Supplement review status differs from accepted response')
            linked.add(version)
        else:
            _terminal_shape(row,event)
    if linked!=set(range(1,len(versions))):raise ValueError('Unlogged supplement evidence version')
    expected_groups=[latest[key] for key in sorted(latest)]
    expected_checks=[check for group in expected_groups for check in group['checks']]
    if row.get('groups')!=expected_groups or row.get('checks')!=expected_checks:
        raise ValueError('Published checks differ from accepted response history')
    from contract_evidence.evidence.runtime.evidence_diagnostics import validate_diagnostics
    validate_diagnostics(row)
    coverage = versions[-1]['packet'].get('coverage', {})
    if (row.get('status') == 'ok' and (coverage.get('unresolved_gap_count', 0) or coverage.get('unassessed_opaque_region_count', 0))
            and not any(c['verdict'] == 'supported' for c in expected_checks)):
        raise ValueError('Completed no_target cannot erase an opaque evidence gap')
    if row.get('full_report') is True:
        if row.get('prediction') is not None or row.get('decision_policy')!='all_supported_findings':
            raise ValueError('Full reports cannot publish a principal prediction')
        if row.get('status')=='ok' and (len(latest)!=len(plan['groups']) or
                not expected_checks or not (any(c['verdict']=='supported' for c in expected_checks) or
                                           all(c['verdict']=='refuted' for c in expected_checks))):
            raise ValueError('Full report marked complete without resolved candidate checks')
        return
    if row.get('status')=='ok':
        if row.get('protocol_version') in (5,6,7) and selected is None:
            deterministic=evidence_selection.same_category_prediction(versions[-1]['packet'],expected_checks,labels)
            if any(c['verdict']=='supported' for c in expected_checks) and deterministic!=row.get('prediction'):
                raise ValueError('Missing accepted principal selection response or changed same-category witness')
        if (row.get('protocol_version')==4 and selected is None and
                sum(c['verdict']=='supported' for c in expected_checks)>1):
            raise ValueError('Missing accepted principal selection response')
        checks={c['candidate_id']:{k:c[k] for k in ('evidence','reason','verdict','missing')} for c in expected_checks}
        parse_joint(dumps(dict(checks=checks,prediction=row.get('prediction'))),versions[-1]['packet'],labels,
            request_gaps=True,validate_gap_requests=validate_gap_requests)
        if selected is not None and row.get('prediction')!=selected:
            raise ValueError('Final prediction differs from accepted selection')
    elif row.get('prediction') is not None:
        raise ValueError('Incomplete verification cannot publish a prediction')


def recheck_candidate_ids(before, after, candidate_ids):
    """Compare complete isolated views, including dependencies, types and gaps.

    Outcome attribution alone is insufficient: a shared type/fact can affect a
    candidate that did not request it. No model verdict participates here.
    """
    from contract_evidence.evidence.model.evidence_groups import select_packet
    return [cid for cid in candidate_ids
            if select_packet(before,[cid]) != select_packet(after,[cid])]


def _selective_rechecks(row):
    policy=row.get('supplement_policy')
    if policy not in (None,'changed_candidate_view_v1') or policy and row.get('protocol_version') != 7:
        raise ValueError('Unknown supplement recheck policy')
    return policy is not None


def review_candidate_ids(row, index, version, round_number):
    """Re-derive the request scope; never trust the published subset registry."""
    selective=_selective_rechecks(row)
    ids=row['request_plan']['groups'][index]['candidate_ids']
    if not round_number or not selective:return ids
    events=[e for e in row['supplements'] if e.get('group_index')==index
            and e.get('round')==round_number and e.get('to_version')==version]
    previous=[e for e in row['ledger'] if e.get('group_index')==index
              and e.get('supplement_round',0)==round_number-1 and e.get('status')=='ok']
    if len(events)!=1 or len(previous)!=1:
        raise ValueError('Partial recheck lacks unique preceding accepted response or event')
    event=events[0];old_version=previous[0]['evidence_version']
    if not 0<=old_version<version or event.get('from_version') != version-1:
        raise ValueError('Partial recheck evidence version mismatch')
    ids=recheck_candidate_ids(row['evidence_versions'][old_version]['packet'],
                             row['evidence_versions'][version]['packet'],ids)
    if not ids or event.get('rechecked_candidate_ids') != ids or event.get('review_from_version') != old_version:
        raise ValueError('Partial recheck differs from changed candidate views')
    return ids


def merge_group(group, checks, packet, labels):
    """Preserve every unchanged accepted assessment and recompute group preview."""
    from contract_evidence.evidence.runtime.evidence_selection import prediction_for
    from contract_evidence.evidence.model.evidence_groups import select_packet
    by_id={c['candidate_id']:c for c in checks}
    merged=[copy.deepcopy(by_id.get(c['candidate_id'],c)) for c in group['checks']]
    supported=[c for c in merged if c['verdict']=='supported']
    prediction=None
    if supported:
        prediction=prediction_for(select_packet(packet,group['candidate_ids']),merged,labels,supported[0]['candidate_id'])
    elif merged and all(c['verdict']=='refuted' for c in merged):
        prediction=dict(label='no_target',evidence=merged[0]['evidence'],location=[])
    return dict(group,checks=merged,prediction=prediction)


def _terminal_shape(row,event):
    """A round limit never ran the provider; other terminal events did."""
    status=event.get('status');outcomes=event.get('outcomes');requests=event.get('requests')
    if status=='supplement_round_limit':
        if (outcomes!=[] or 'from_version' in event or 'capacity' in event or
                event.get('round')!=row.get('max_supplement_rounds')):
            raise ValueError('Invalid round-limit supplement event')
        return
    if status not in ('supplement_budget_or_context_exhausted','supplement_no_new_facts','supplement_unavailable'):
        raise ValueError('Unlinked supplement event status')
    if not isinstance(requests,list) or not requests or not isinstance(outcomes,list) or len(outcomes)!=len(requests):
        raise ValueError('Invalid terminal supplement outcomes')
    for request,outcome in zip(requests,outcomes):
        if (not isinstance(request,dict) or set(request)!={'candidate_id','kind','evidence_id'} or
                not isinstance(outcome,dict) or set(outcome)!={'candidate_id','kind','evidence_id','status','added_evidence_ids'} or
                any(outcome.get(k)!=v for k,v in request.items()) or
                outcome.get('status') not in ('added','unavailable','no_new_facts')):
            raise ValueError('Invalid terminal supplement outcome')
        ids=outcome['added_evidence_ids']
        if (not isinstance(ids,list) or any(not isinstance(k,str) or not k for k in ids) or
                len(ids)!=len(set(ids)) or bool(ids)!=(outcome['status']=='added')):
            raise ValueError('Invalid terminal supplement added references')
    added=any(o['status']=='added' for o in outcomes)
    if status=='supplement_budget_or_context_exhausted':
        if not added:
            raise ValueError('Capacity-stopped supplement must have added provider facts')
        if row.get('supplement_capacity_policy')=='request_capacity_v1' and 'capacity' not in event:
            raise ValueError('Missing actual supplement request capacity evidence')
        if 'capacity' in event:
            _capacity_arithmetic(row,event)
    else:
        aggregate=('supplement_no_new_facts' if any(o['status']=='no_new_facts' for o in outcomes) else 'supplement_unavailable')
        if added or status!=aggregate or 'capacity' in event:
            raise ValueError('Terminal supplement aggregate status differs')


def _capacity_arithmetic(row,event):
    """Bind the actual capacity decision to the known ledger prefix and limits."""
    capacity=event.get('capacity')
    fields={'input_tokens','output_limit','charged_tokens','ledger_length','messages_sha256','tokenizer_sha256'}
    if not isinstance(capacity,dict) or set(capacity)!=fields:
        raise ValueError('Invalid supplement capacity evidence')
    for key in ('input_tokens','output_limit','charged_tokens','ledger_length'):
        if type(capacity[key]) is not int or capacity[key]<0:
            raise ValueError('Invalid supplement capacity count')
    size=capacity['ledger_length'];ledger=row.get('ledger',[])
    if not 0<size<=len(ledger) or any(e.get('usage') is None for e in ledger[:size]):
        raise ValueError('Supplement capacity lacks known preceding usage')
    # All initial groups run first; supplementation then visits group/round
    # order, followed by optional selection. Future calls cannot finance a
    # historical capacity-stop explanation.
    expected_size=len(ledger)
    for position,entry in enumerate(ledger):
        index=entry.get('group_index');round_number=entry.get('supplement_round',0)
        if index is None or (round_number and (index>event['group_index'] or
                index==event['group_index'] and round_number>=event['round'])):
            expected_size=position
            break
    if size!=expected_size:
        raise ValueError('Supplement capacity uses usage from another decision point')
    prefix=ledger[:size]
    requested=[e for e in prefix if e.get('status')=='ok' and e.get('group_index')==event['group_index']
               and e.get('supplement_round',0)==event['round']-1]
    if not requested:
        raise ValueError('Supplement capacity precedes its accepted request')
    charged=sum(sum(e['usage'][k] for k in ('input_tokens','output_tokens')) for e in prefix)
    if (capacity['charged_tokens']!=charged or capacity['output_limit']!=row['output_limit'] or
            capacity['tokenizer_sha256']!=row['tokenizer_sha256']):
        raise ValueError('Supplement capacity differs from actual ledger or settings')
    budget=row['budget'];bound=capacity['input_tokens']+capacity['output_limit']
    if bound<=budget['context_window'] and charged+bound<=budget['limit']:
        raise ValueError('Supplement request had available budget and context')
    return capacity


def _validate_capacity(row,labels,event,versions,proposal,tokenizer):
    """Rebuild the proposed request; exact token counts need its local tokenizer.

    Legacy events without a capacity record retain source/outcome validation,
    but cannot establish the historical request's token-capacity provenance.
    """
    if 'capacity' not in event:
        return
    capacity=_capacity_arithmetic(row,event)
    from contract_evidence.common.schema import digest
    from contract_evidence.evidence.model.evidence_groups import select_packet,render,count_messages
    from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION
    protocol=row.get('protocol_version',3)
    candidate_ids=row['request_plan']['groups'][event['group_index']]['candidate_ids']
    if row.get('supplement_policy')=='changed_candidate_view_v1':
        accepted=[e for e in row['ledger'][:capacity['ledger_length']] if e.get('status')=='ok'
                  and e.get('group_index')==event['group_index'] and e.get('supplement_round',0)==event['round']-1]
        before=versions[accepted[-1]['evidence_version']]['packet']
        candidate_ids=recheck_candidate_ids(before,proposal,candidate_ids)
    subset=select_packet(proposal,candidate_ids)
    instruction=INSTRUCTION;renderer=render;kwargs={}
    if protocol in (4,5,6,7):
        if protocol==4:
            import contract_evidence.evidence.protocol.evidence_steps_v4 as steps
        elif protocol==5:
            import contract_evidence.evidence.protocol.evidence_steps as steps
        elif protocol==6:
            import contract_evidence.evidence.protocol.evidence_reasoning as steps
            renderer=steps.render
        else:
            import contract_evidence.evidence.protocol.evidence_grounded as steps
            renderer=steps.render
            kwargs=dict(input_encoding=row.get('input_encoding'),assessment_policy=row.get('assessment_policy'))
        instruction=steps.instruction(versions[0]['packet'],**({'assessment_policy':row.get('assessment_policy')} if protocol==7 else {}))
    messages=renderer(subset,labels,instruction,execution_order=protocol in (4,5,6,7),**kwargs)
    if digest(messages)!=capacity['messages_sha256']:
        raise ValueError('Supplement proposed request differs from capacity evidence')
    if tokenizer is not None and (tokenizer.fingerprint!=capacity['tokenizer_sha256'] or
            count_messages(tokenizer,messages)!=capacity['input_tokens']):
        raise ValueError('Supplement capacity differs from exact local tokenizer')
