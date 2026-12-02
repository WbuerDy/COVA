"""Combine independent model opinions and distinct static analyzers; keep the evidence types explicit."""
from collections import Counter

from contract_evidence.common.schema import strict_json
from contract_evidence.evidence.model import factual_review


def source_diagnosis(raw, material):
    lines={int(n) for unit in material['sources'] for n in unit['lines']}
    family=factual_review.parse_lead(raw,material['cards'],lines)
    return strict_json(raw) if family else None


def fuse_report(material, ranking, diagnosis, cluster=None):
    """Keep every two-view agreement. Record competing opinions if all three views disagree."""
    cards=material['cards']
    if not set(ranking)<=cards.keys() or len(ranking)!=len(set(ranking)):
        raise ValueError('Invalid direct ranking for the candidate inventory')
    lead=diagnosis['lead'] if diagnosis else None
    if lead is not None and lead not in cards:
        raise ValueError('Source diagnosis outside the inventory')
    units={unit['file']:unit for unit in material['sources']}
    line_owner={int(n):unit for unit in units.values() for n in unit['lines']}
    if sum(len(unit['lines']) for unit in units.values())!=len(line_owner):
        raise ValueError('Source coordinates are not unique')
    tool_records={}
    for family,card in cards.items():
        # family_judgment exposes normalized analyzer records and these two separately tagged proposal origins.
        tool_records[family]=[o for o in card['observations']
                              if o.get('source') and o['source'] not in ('source_rule','model_proposal')]
    counts={f:len({o['source'] for o in obs}) for f,obs in tool_records.items()}
    maximum=max(counts.values(),default=0)
    tool_leaders=sorted(f for f,count in counts.items() if maximum and count==maximum)
    votes=dict(direct=ranking[:1],source=[lead] if lead else [],static=tool_leaders)
    voted=Counter(f for ballot in votes.values() for f in ballot)
    agreement=sorted(f for f,n in voted.items() if n>=2)
    disputed=[] if agreement else sorted(set(votes['direct']) | set(votes['source']))
    retained=agreement or disputed
    strict=[] if cluster is None else sorted(cluster['retained'])
    strict_findings={} if cluster is None else cluster['findings']
    if cluster is not None and (set(cluster['candidate_ledger'])!=cards.keys()
                                or set(strict)!=strict_findings.keys()):
        raise ValueError('Cluster report and candidate inventory disagree')
    findings={}
    for f in retained:
        citations=[]
        if f==lead:
            n=diagnosis['line']
            if n not in line_owner or not diagnosis['observation'].strip():
                raise ValueError('Unbound source diagnosis')
            unit=line_owner[n]
            citations.append(dict(origin='source_diagnosis',file=unit['file'],snapshot=unit['snapshot'],
                                  line=n,local_line=n-unit.get('offset',0),
                                  quote=unit['lines'][str(n)],claim=diagnosis['observation']))
        seen=set()
        for note in tool_records[f]:
            unit=units.get(note.get('file'))
            if not unit:
                continue
            for line in note.get('lines',[]):
                key=note['source'],note.get('rule'),unit['file'],line
                if type(line) is not int or key in seen or str(line) not in unit['lines']:
                    continue
                seen.add(key)
                citations.append(dict(origin='static_report_location',tool=note['source'],rule=note.get('rule'),
                                      file=unit['file'],snapshot=unit['snapshot'],line=line,
                                      local_line=line-unit.get('offset',0),
                                      quote=unit['lines'][str(line)]))
        findings[f]=dict(votes=[k for k,v in votes.items() if f in v],tool_sources=sorted(
            {o['source'] for o in tool_records[f]}),citations=citations,
            citation_status='source_location' if citations else 'insufficient',
            cluster_status=(cluster['candidate_ledger'][f]['status'] if cluster is not None else 'NOT_REVIEWED'))
    return dict(retained=retained,agreement=agreement,disputed=disputed,tool_counts=counts,
                tool_leaders=tool_leaders,views=votes,findings=findings,
                cited=[f for f in retained if findings[f]['citations']],strict_supported=strict,
                cluster_findings=strict_findings)
