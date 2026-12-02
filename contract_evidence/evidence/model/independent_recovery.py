"""Revisit omitted candidates when independent source observations corroborate a causal witness."""
from collections import defaultdict

from contract_evidence.evidence.model.cluster_audit import _relations
from contract_evidence.evidence.model.differential_review import _lines
from contract_evidence.evidence.model.proposal_corroboration import line_has_one_operation
from contract_evidence.source.source_index import _mask


def _bound(citation, lines):
    line = lines.get(citation.get('line'))
    return bool(line and line['file'] == citation.get('file') and line['quote'] == citation.get('quote'))


def _local_source_witness(finding, lines):
    op, effect = finding['operation'], finding['consequence']
    if (op['file'] != effect['file'] or
            any(not _bound(site, lines) or not line_has_one_operation(site['quote']) for site in (op, effect))):
        return False
    if op['line'] == effect['line']:
        return True
    # Pure source testimony cannot cross an unresolved block or function boundary.
    start, end = sorted((op['line'], effect['line']))
    fragment = '\n'.join(lines[n]['quote'] for n in range(start, end + 1) if n in lines)
    return not any(ch in _mask(fragment) for ch in '{}')


def _native_support(receipt, groups, lines, material, family):
    if receipt.get('status') != 'SUPPORTED':
        return None
    witness = receipt['witness']
    operation = witness['operation']
    group = groups.get(receipt['group_id'])
    if not group or operation['anchor'] not in receipt['anchor_ids']:
        return None
    for anchor in group['anchors']:
        if not anchor['eligible'] or not anchor['is_sink'] or anchor['id'] != operation['anchor']:
            continue
        if (any(operation[k] != anchor[k] for k in ('file','ast_id','start','end','line','end_line'))
                or operation['quote'] != anchor['code']):
            continue
        first = lines.get(operation['line'])
        if not first or first['file'] != operation['file'] or not line_has_one_operation(first['quote']):
            continue
        relations = _relations(material, group, family, anchor,
                               {witness['mechanism']['line'], witness['consequence']['line']})
        for role in ('mechanism','consequence'):
            citation = witness[role]
            link = relations.get(citation['line'])
            if (not link or link != citation.get('link') or citation['file'] != operation['file']
                    or not citation.get('assessment','').strip() or citation['line'] not in group['scope_lines']):
                break
            expected = (anchor['code'] if link['kind'] == 'selected_ast_operation' else
                        link.get('quote', lines[citation['line']]['quote']))
            if citation['quote'] != expected:
                break
        else:
            return witness
    return None


def recover_omitted(material, views, differential, working, factual, cluster, ledger, source_diagnosis):
    """Return additional supported families; all inputs are verified records from the same contract."""
    if len({row.get('id') for row in (views, differential, working, factual, cluster)}) != 1:
        raise ValueError('Different contract identities in independent recovery')
    snapshots = [unit['snapshot'] for unit in material['sources']]
    if any(row['snapshots'] != snapshots for row in (views,differential,working)) or ledger['sources'] != [
            {k:unit[k] for k in ('file','snapshot')} for unit in material['sources']]:
        raise ValueError('Different source snapshots in independent recovery')
    inventory = set(material['cards'])
    if set(ledger['families']) != inventory or set(cluster['candidate_ledger']) != inventory:
        raise ValueError('Candidate inventories do not match')
    lines = _lines(material)
    source_diagnosis = source_diagnosis or {}
    lead = working.get('primary') or {}
    observed = defaultdict(set)
    for index, fact in enumerate(factual['facts'], 1):
        family = factual['mapping'].get('N'+str(index))
        if fact.get('observation','').strip() and fact['operation'] in lines:
            observed[family].add(fact['operation'])

    additions = {}
    for family in sorted(inventory - set(views['retained'])):
        source_lead = (source_diagnosis.get('lead') == family and views['views']['source'] == [family]
                       and bool(source_diagnosis.get('observation','').strip()))
        working_lead = lead.get('family') == family and bool(lead.get('observation','').strip())
        if not (source_lead or working_lead):
            continue
        local = defaultdict(set)
        if source_lead and source_diagnosis['line'] in lines:
            local[source_diagnosis['line']].add('source_diagnosis')
        if working_lead and lead['operation'] in lines:
            local[lead['operation']].add('working_diagnosis')
        for line in observed[family]:
            local[line].add('source_observation')
        refuted = [r['witness']['operation'] for r in cluster['candidate_ledger'][family]['attempts']
                   if r['status']=='REFUTED' and (r.get('witness') or {}).get('operation')]
        review = differential.get('reviews',{}).get(family,{})
        alternative = review.get('witness') or {}
        conflict = alternative.get('operation', {})
        # A duplicate classification can leave a positive witness in the review. An explicit
        # failure to establish both causal roles at this operation leaves a genuine conflict.
        has_conflict = (review.get('status') == 'not_established'
                        and all(alternative.get(k) == 'not_established' for k in ('cause', 'effect'))
                        and _bound(conflict, lines))
        groups = {g['id']:g for g in ledger['families'][family]['groups']}
        for receipt in cluster['findings'].get(family,[]):
            witness = _native_support(receipt,groups,lines,material,family)
            if not witness:
                continue
            op = witness['operation']
            if has_conflict and conflict['file'] == op['file'] and op['line'] <= conflict['line'] <= op['end_line']:
                continue
            probes = local.get(op['line'],set()) & {'working_diagnosis','source_diagnosis'}
            if probes and not any((r.get('file'),r.get('ast_id'))==(op['file'],op['ast_id']) for r in refuted):
                additions[family] = dict(basis='omitted_native_witness_with_source_diagnosis',witness=witness,
                                         corroboration=sorted(probes),group=receipt['group_id'],task=receipt.get('task_id'),
                                         source_snapshot=snapshots)
                break
        if family in additions:
            continue
        finding = differential.get('findings',{}).get(family)
        if not finding or review.get('status') != 'supported' or review.get('witness') != finding:
            continue
        op = finding['operation']
        if (not _local_source_witness(finding, lines)
                or not all(finding.get(k,'').strip() for k in ('cause','effect','comparison'))
                or any(r['file']==op['file'] and r['line']<=op['line']<=r.get('end_line',r['line']) for r in refuted)):
            continue
        # The differential prompt sees the working diagnosis. Its lead alone cannot corroborate the response.
        probes = local.get(op['line'],set()) & {'source_diagnosis','source_observation'}
        if probes:
            additions[family] = dict(basis='omitted_differential_witness_with_source_observation',witness=finding,
                                     corroboration=sorted(probes),source_snapshot=snapshots)
    return additions
