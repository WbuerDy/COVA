"""Check the independent support for inherited differential findings."""

import re

from contract_evidence.source.source_index import _mask
from .differential_review import _lines, has_status_assertion
from .proposal_corroboration import _diagnoses, line_has_one_operation, linked_endpoints


_EXPONENT_LITERAL = re.compile(r'\b\d[\d_]*(?:\.[\d_]+)?[eE][+-]\d[\d_]*\b')
_ARITHMETIC_OPERATOR = re.compile(r'\+\+|--|\*\*|[+*/%\-]')


def _ambiguous_arithmetic(family, location):
    if family not in ('arithmetic', 'SWC-101'):
        return False
    code = _EXPONENT_LITERAL.sub('0', _mask(location['quote']))
    return len(_ARITHMETIC_OPERATOR.findall(code)) > 1


def _bound(location, lines):
    line = location.get('line')
    record = lines.get(line) if type(line) is int else None
    if (not record or location.get('file') != record['file'] or location.get('quote') != record['quote']
            or any(k in location and location[k] != record[k] for k in ('snapshot', 'local_line'))):
        raise ValueError('Unbound source citation in differential review')
    return record


def _endpoints(family, card, operation, consequence):
    if _ambiguous_arithmetic(family, operation):
        return set()
    result = set()
    if line_has_one_operation(operation['quote']):
        result.add(operation['line'])
    if not _ambiguous_arithmetic(family, consequence) and linked_endpoints(card, operation, consequence):
        result.add(consequence['line'])
    return result


def _corroborating_lines(family, card, citations, factual, lines):
    precise = {(o['source'], o.get('rule'), o['file'], o['lines'][0]) for o in card['observations']
               if o.get('source') not in (None, 'source_rule', 'model_proposal')
               and o.get('file') and len(o.get('lines', [])) == 1}
    matches = set()
    for citation in citations:
        location = _bound(citation, lines)
        if (citation.get('origin') == 'static_report_location'
                and (citation['tool'], citation.get('rule'), location['file'], location['line']) in precise
                and line_has_one_operation(location['quote'])):
            matches.add(location['line'])
    for note in _diagnoses(family, citations, {}, factual, lines):
        matches.update(_endpoints(family, card, note['operation'], note['consequence']))
    return matches


def _review_finding(family, finding, material, factual, lines, snapshots):
    basis = finding.get('basis')
    proofs = finding.get('admissible_witnesses', [])
    differential = [p['witness'] for p in proofs if p['origin'] == 'differential']
    independent = finding.get('independent_witness')
    # Older releases stored their one differential witness directly. The recovery
    # publisher already checked a separately produced observation at its operation.
    recovered = basis == 'omitted_differential_witness_with_source_observation'
    if recovered:
        if finding['source_snapshot'] != snapshots:
            raise ValueError('Recovered witness came from another snapshot')
        differential = [finding['witness']]
    elif not proofs and independent:
        differential = [independent]
    if not differential:
        if independent and has_status_assertion(independent):
            return dict(finding, independent_witness=None), None
        return finding, None

    card = material['cards'][family]
    citations = finding.get('citations', [])
    observed = _corroborating_lines(family, card, citations, factual, lines)
    other_support = (any(p['origin'] != 'differential' for p in proofs)
                     or any(p['status'] == 'SUPPORTED' for p in finding.get('native_corroboration', []))
                     or basis == 'agreement_with_source_citation' and bool(citations))
    previously_bound = recovered and bool(set(finding['corroboration']) & {'source_diagnosis', 'source_observation'})
    valid = []
    for witness in differential:
        op = _bound(witness['operation'], lines)
        effect = _bound(witness['consequence'], lines)
        if not has_status_assertion(witness) and (other_support
                or previously_bound and not _ambiguous_arithmetic(family, op)
                or observed & _endpoints(family, card, op, effect)):
            valid.append(witness)

    if not valid and not other_support:
        reason = ('status_in_assertion' if all(has_status_assertion(w) for w in differential)
                  else 'differential_witness_without_location_corroboration')
        return None, reason
    if len(valid) == len(differential) and not has_status_assertion(independent):
        return finding, None
    updated = dict(finding)
    if 'independent_witness' in updated:
        updated['independent_witness'] = independent if independent in valid else next(iter(valid), None)
    if proofs:
        updated['admissible_witnesses'] = [p for p in proofs if p['origin'] != 'differential' or p['witness'] in valid]
    return updated, None


def review(material, report, factual):
    """Review sealed inputs. Callers bind historical snapshot-less factual rows by their protocol hash."""
    snapshots = [s['snapshot'] for s in material['sources']]
    if (report['id'] != factual['id'] or report['snapshots'] != snapshots
            or factual.get('snapshots', snapshots) != snapshots):
        raise ValueError('Different report or source identities in differential review')
    if len(report['retained']) != len(report['findings']) or set(report['retained']) != report['findings'].keys():
        raise ValueError('Retained families differ from published findings')
    sources = {s['file']: s for s in material['sources']}
    if len(sources) != len(snapshots):
        raise ValueError('Duplicate source alias')
    lines = _lines(material)
    for line, row in lines.items():
        unit = sources[row['file']]
        row.update(snapshot=unit['snapshot'], local_line=line - unit.get('offset', 0))
    findings = dict(report['findings'])
    pending = dict(report.get('pending', {}))
    withdrawn = []
    for family in report['retained']:
        previous = findings[family]
        updated, reason = _review_finding(family, previous, material, factual, lines, snapshots)
        if reason:
            findings.pop(family)
            pending[family] = dict(reason=reason, previous_finding=previous)
            withdrawn.append(family)
        else:
            findings[family] = updated
    return dict(report, findings=findings, pending=pending, retained=[f for f in report['retained'] if f in findings],
                unconfirmed=report['unconfirmed'] + [f for f in withdrawn if f not in report['unconfirmed']])
