"""Reconcile grounded repair observations with preexisting review receipts."""
from contract_evidence.evidence.model.differential_review import _lines
from contract_evidence.evidence.model.proposal_corroboration import linked_endpoints


def corroborate(material, report, differential, attestations, working, diagnosis):
    """Join an independently proposed local correction to prior evidence of the same operation."""
    if report['snapshots'] != [u['snapshot'] for u in material['sources']]:
        raise ValueError('Different repair review source')
    if report['error']:
        return {}
    results = {}
    source = diagnosis or {}
    lead = working.get('primary') or {}
    lines = _lines(material)
    sources = {u['file']:u['snapshot'] for u in material['sources']}
    for family,witness in report['findings'].items():
        if family not in material['cards']:
            raise ValueError('Repair finding is outside the candidate set')
        for field in ('operation','consequence'):
            loc = witness[field]
            line = lines.get(loc['line'])
            if not line or loc != dict(line,snapshot=sources[line['file']]):
                raise ValueError('Unbound repair witness')
        op = witness['operation']
        if not linked_endpoints(material['cards'][family],op,witness['consequence']):
            continue
        prior = attestations.get(family) or {}
        other = ((prior.get('witness') or {}).get('operation') or {})
        same_target = other.get('file') == op['file'] and other.get('line') == op['line']
        if same_target and prior['status'] == 'REFUTED':
            continue
        reasons = []
        diff = differential.get('findings',{}).get(family)
        if diff and all(diff['operation'].get(k) == op[k] for k in ('file','line','quote')):
            reasons.append('differential_operation')
        if same_target and prior['status'] == 'SUPPORTED':
            frag = other.get('quote','').strip()
            if frag and frag in op['quote']:
                reasons.append('targeted_operation')
        if (lead.get('family') == family and lead.get('operation') == op['line'] and
                source.get('lead') == family and source.get('line') == op['line']):
            reasons.append('source_and_working_diagnoses')
        if reasons:
            results[family] = dict(basis='independently_localized_repair',witness=witness, corroboration=reasons)
    return results
