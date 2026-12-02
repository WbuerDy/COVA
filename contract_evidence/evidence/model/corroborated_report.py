"""Project a multi-view report into sourced findings and unresolved differences."""
from contract_evidence.evidence.model.differential_review import _lines


def resolve_report(material, votes, differential, *, include_independent=False, attestations=None):
    inventory=set(material['cards'])
    # Confirm that the two reports address the same complete shortlist.
    if set(votes['tool_counts'])!=inventory or set(differential['reviews'])!=inventory:
        raise ValueError('Different family inventories in source reports')
    consensus=set(votes['agreement'])
    disputed=set(votes['disputed'])
    if consensus and disputed or consensus|disputed != set(votes['retained']):
        raise ValueError('Inconsistent agreement and fallback sets')
    if attestations is not None and set(attestations)!=consensus|disputed:
        raise ValueError('Missing or unexpected family attestations')
    lines=_lines(material)
    snapshots={unit['file']:unit['snapshot'] for unit in material['sources']}

    def bound(citation):
        found=lines.get(citation['line'])
        return (found and citation['file']==found['file'] and citation['quote']==found['quote']
                and citation.get('snapshot',snapshots[found['file']])==snapshots[found['file']])

    accepted, unresolved = {}, {}
    for family in sorted(consensus | disputed):
        record=votes['findings'][family]
        citations=record['citations']
        if any(not bound(c) for c in citations):
            raise ValueError('Foreign source citation')
        finding=differential['findings'].get(family)
        if finding and not (bound(finding['operation']) and bound(finding['consequence'])):
            raise ValueError('Unbound operation or consequence in differential review')
        provenance=dict(views=record['votes'],citations=citations,independent_witness=finding,
                        native_cluster_status=record['cluster_status'])
        if attestations is not None:
            assessment=attestations[family]
            witnesses=list(votes['cluster_findings'].get(family,[]))
            proofs=[dict(origin='native_cluster',witness=r['witness']) for r in witnesses if r['status']=='SUPPORTED']
            if finding:
                proofs.append(dict(origin='differential',witness=finding))
            if assessment['status']=='SUPPORTED':
                proofs.append(dict(origin=assessment['origin'],witness=assessment['witness']))
            elif assessment['status']=='REFUTED':
                contrary=assessment['witness']['operation']
                proofs=[p for p in proofs if not _same_location(p['witness']['operation'],contrary)]
            if family in disputed:
                proofs=[p for p in proofs if p['origin']!='native_cluster']
            if proofs:
                accepted[family]=dict(basis='corroborated_causal_witness',admissible_witnesses=proofs,
                                      targeted_assessment=assessment,**provenance)
            else:
                unresolved[family]=dict(basis='no_surviving_causal_witness',targeted_assessment=assessment,
                                        **provenance)
        elif family in consensus and citations:
            accepted[family]=dict(basis='agreement_with_source_citation',**provenance)
        elif family in disputed and finding:
            accepted[family]=dict(basis='disagreement_resolved_by_source_witness',**provenance)
        else:
            unresolved[family]=dict(basis='insufficient_support_for_publication',**provenance)
    if include_independent:
        for family,finding in differential['findings'].items():
            if family in accepted or finding['relation'] not in ('independent','source_finding'):
                continue
            location=finding['operation']
            if attestations is not None:
                claim=attestations.get(family)
                if claim and claim['status']=='REFUTED' and _same_location(claim['witness']['operation'],location):
                    continue
            if not (bound(location) and bound(finding['consequence'])):
                raise ValueError('Unbound independent finding')
            matches=[]
            for item in votes['cluster_findings'].get(family,[]):
                anchor=item['witness']['operation']
                if (item['status']=='SUPPORTED' and anchor['file']==location['file'] and
                        anchor['line'] <= location['line'] <= anchor['end_line']):
                    matches.append(item)
            if matches:
                accepted[family]=dict(basis='independent_finding_with_native_witness',
                                      independent_witness=finding,native_corroboration=matches)
                unresolved.pop(family,None)
    return dict(retained=sorted(accepted),unconfirmed=sorted(inventory-accepted.keys()),
                findings=accepted,pending=unresolved)


def _same_location(left, right):
    if (left['file']!=right['file'] or left['line']>right.get('end_line',right['line'])
            or right['line']>left.get('end_line',left['line'])):
        return False
    if 'ast_id' in left and 'ast_id' in right:
        return left['ast_id']==right['ast_id']
    # A whole-line observation and one of several expressions on that line
    # cannot be treated as the same operation without a more precise binding.
    def expression(item):
        return ''.join(item['quote'].split()).rstrip(';')
    return expression(left)==expression(right)
