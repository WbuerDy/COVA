"""Mechanism-specific consistency; a generic SWC107 category is not a proof."""


def policy(packet,candidate):
    from contract_evidence.verification.core.evidence_semantics import reentry_checks
    from contract_evidence.verification.core.evidence_grounding import bindings
    from contract_evidence.verification.execution.evidence_callback_guards import callback_guard_constraints
    native=reentry_checks(packet,candidate)
    if not native:return None
    facts={f['id']:f for f in packet['evidence']}
    reports=[facts[k] for k in candidate['evidence_ids'] if facts[k]['kind']=='report']
    bound=bindings(packet,candidate)
    result=dict(operation_ids=bound['reported_operations'],entry_ids=bound['root_functions'],
        report_ids=[r['id'] for r in reports],
        repeat_withdrawal_available=all(r.get('reentry_scope_hint','unspecified')=='unspecified' for r in reports),
        context_pending=bool(candidate.get('deferred_evidence_ids')))
    if callback_guard_constraints(packet,candidate)['required_context']:
        result['callback_context_required']=True
    return result


def variants(p):
    """One source of truth for generation and direct semantic validation."""
    result=[]
    if p['repeat_withdrawal_available']:
        state=('met','unknown','insufficient','protection') if p['context_pending'] else ('met','blocks','refuted',None)
        result.append(dict(mechanism='ether_repeat_withdrawal',state=state,
                           gap='candidate_context' if p['context_pending'] else None))
    # Expanding the actually observed mutex context must remain possible even
    # when report semantics forbid narrowing to the native repeat-withdrawal proof.
    result.append(dict(mechanism='unresolved_reentry',state=('met','unknown','insufficient','protection'),
                       gap='candidate_context' if p.get('callback_context_required') else 'reentry_mechanism'))
    return result


def claim_value(p,mechanism):
    repeat=mechanism=='ether_repeat_withdrawal'
    return dict(mechanism=mechanism,loss_condition='payout_exceeds_committed_credit' if repeat else 'unestablished',
                operation_ids=p['operation_ids'],entry_ids=p['entry_ids'],
                protection_relation='blocks_same_mechanism' if repeat else 'not_established')


def request_options(p,kind):
    reports=p['report_ids'][:1] if kind=='candidate_context' else p['report_ids']
    return [dict(kind=kind,evidence_id=i) for i in reports]


def claim_schema(p,mechanism):
    from contract_evidence.evidence.runtime.evidence_inference import _object
    value=claim_value(p,mechanism)
    fields={}
    for key,item in value.items():
        fields[key]=(dict(type='array',minItems=len(item),maxItems=len(item),items=False,
                          prefixItems=[dict(type='string',enum=[i]) for i in item])
                     if isinstance(item,list) else dict(type='string',enum=[item]))
    return _object(fields)


def validate(packet,candidate,review):
    p=policy(packet,candidate);claim=review.get('reentry_claim')
    if p is None:
        if claim is not None:raise ValueError('reentry_claim_without_binding')
        return
    if not isinstance(claim,dict):raise ValueError('reentry_claim_required')
    selected=next((v for v in variants(p) if v['mechanism']==claim.get('mechanism')),None)
    if selected is None or claim!=claim_value(p,selected['mechanism']):raise ValueError('reentry_claim_binding')
    risk,protection,verdict,affects=selected['state']
    if (review.get('risk_status'),review.get('protection_status'),review.get('verdict'))!=(risk,protection,verdict):
        raise ValueError('reentry_claim_contradiction')
    missing=review.get('missing')
    if selected['gap'] is None:
        if missing or not set(review.get('protection_evidence',[])) & set(p['operation_ids']):
            raise ValueError('reentry_claim_citation')
    elif (not isinstance(missing,list) or not 1<=len(missing)<=2 or any(
            r not in [dict(o,affects=affects) for o in request_options(p,selected['gap'])] for r in missing)):
        raise ValueError('reentry_claim_gap')
