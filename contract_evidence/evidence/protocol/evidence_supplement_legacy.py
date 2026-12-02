"""Frozen v3/v4 local expansion order for causal history replay."""
import copy
from contract_evidence.evidence.runtime.evidence_supplement import validate_requests


def supplement_evidence(record,labels,packet,identity,requests):
    """Append operations from advertised local libraries; never read a model path.

    Reprojection uses original identity maps. Existing facts and permissions are
    immutable; only the requesting candidate receives the new fact references.
    """
    from contract_evidence.evidence.model.evidence_packet import prepare_evidence,validate_packet
    from contract_evidence.evidence.model.evidence_groups import select_packet,references,_FACT_FIELDS
    validate_packet(packet)
    policy=packet.get('semantic_alignment', {})
    alignment_options=dict(alignment_k_hop=policy.get('k_hop', 3),
                           max_ambiguity_sinks=policy.get('max_ambiguity_sinks', 3))
    result=copy.deepcopy(packet);ident=copy.deepcopy(identity)
    candidates={c['id']:c for c in result['candidates']}
    facts={f['id']:f for f in result['evidence']};outcomes=[]
    summaries={}
    if any(r.get('kind')=='library_body' for r in requests if isinstance(r,dict)):
        baseline=prepare_evidence(record,labels,**alignment_options)
        base=select_packet(baseline['packet'],[c['id'] for c in baseline['packet']['candidates']])
        canonical=select_packet(packet,list(candidates))
        canonical_facts={f['id']:f for f in canonical['evidence']}
        if ({c['id']:c['category'] for c in base['candidates']} != {c['id']:c['category'] for c in result['candidates']}
                or any(canonical_facts.get(f['id'])!=f for f in base['evidence'])):
            raise ValueError('Supplement source does not match the initial evidence')
        summaries={s['id']:s for s in baseline['audit']['context']['summaries']}
    for request in requests:
        if (not isinstance(request,dict) or set(request)!={'candidate_id','kind','evidence_id'}
                or request['candidate_id'] not in candidates):
            raise ValueError('Invalid supplement request candidate')
        c=candidates[request['candidate_id']]
        target={k:request[k] for k in ('kind','evidence_id')}
        validate_requests([target],result,c,'insufficient')
        outcome=dict(request,status='unavailable',added_evidence_ids=[])
        if request['kind']=='library_body':
            original=ident.get('S',{}).get(request['evidence_id'])
            summary=summaries.get(original)
            if summary is not None:
                expanded=prepare_evidence(record,labels,expanded_code_ids=[summary['code_id']],identity_maps=ident,**alignment_options)
                rebuilt=expanded['packet'];ident=expanded['audit']['id_maps']
                rebuilt_facts={f['id']:f for f in rebuilt['evidence']}
                function=facts[request['evidence_id']]['function_id']
                wanted={f['id'] for f in rebuilt['evidence'] if f['kind']=='operation' and f['function_id']==function}
                pending=list(wanted)
                while pending:
                    key=pending.pop()
                    for ref in references(rebuilt_facts.get(key,facts.get(key)),fields=_FACT_FIELDS)-wanted:
                        wanted.add(ref);pending.append(ref)
                added=sorted(wanted-set(c['evidence_ids']))
                for key in sorted(wanted-set(facts)):
                    if key not in rebuilt_facts:raise ValueError('Unresolved local supplement dependency')
                    fact=copy.deepcopy(rebuilt_facts[key]);result['evidence'].append(fact);facts[key]=fact
                if added:
                    c['evidence_ids']=sorted(set(c['evidence_ids'])|wanted)
                    known={s['id'] for s in result.get('symbol_types',[])}
                    symbols=references([facts[key] for key in wanted])
                    result.setdefault('symbol_types',[]).extend(copy.deepcopy(s) for s in rebuilt.get('symbol_types',[])
                        if s['id'] in symbols-known)
                outcome.update(status='added' if added else 'no_new_facts',added_evidence_ids=added)
        outcomes.append(outcome)
    validate_packet(result)
    return dict(packet=result,identity=ident,outcomes=outcomes)

