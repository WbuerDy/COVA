"""Reconcile proposal votes and source-first diagnoses with localized analyzer evidence."""
import re

from contract_evidence.evidence.model.differential_review import _lines
from contract_evidence.source.source_index import _mask


_PARENS = re.compile(r'([A-Za-z_$][\w$]*)\s*\(|([()])')
_MEMBER_CHAIN = re.compile(r'\s*\)*\s*(?:\.\s*[A-Za-z_$][\w$]*\s*)*\.\s*')
_NON_CALLS = {'if', 'while', 'for', 'return', 'switch', 'assembly'}


def line_has_one_operation(code):
    """Conservative eligibility of a line-only reference; never choose between sibling calls."""
    text = _mask(code).strip().rstrip(';{}').strip()
    if not text or any(mark in text for mark in (';', '{', '}', '?', '&&', '||')):
        return False
    opens = []
    last_call_start = last_call_end = None
    for token in _PARENS.finditer(text):
        name, paren = token.groups()
        if paren != ')':
            start = token.start() if name and name not in _NON_CALLS else None
            if name is None:
                prefix = text[:token.start()].rstrip()
                # A call through an indexed or parenthesized function value has
                # no named callee here. Only a verified preceding call can extend
                # its own chain with a postfix invocation such as prepare(x)().
                if prefix.endswith(']'):
                    return False
                if prefix.endswith(')'):
                    if len(prefix) != last_call_end:
                        return False
                    start = last_call_start
            opens.append(start)
            continue
        if not opens:
            return False
        start = opens.pop()
        if start is None:
            continue
        if last_call_end is not None and start >= last_call_end:
            if not _MEMBER_CHAIN.fullmatch(text[last_call_end:start]):
                return False
        last_call_start, last_call_end = start, token.end()
    return not opens


def linked_endpoints(card, op, effect):
    if op['file'] != effect['file']:
        return False
    if not line_has_one_operation(op['quote']) or not line_has_one_operation(effect['quote']):
        return False
    if op['line'] == effect['line']:
        return True
    for site in card['sites']:
        if site['file'] != op['file'] or 'native_exact' not in site['association']:
            continue
        if any(left == op['line'] and right == effect['line'] and kind in ('control','data')
               for left, kind, right in site.get('links', ())):
            return True
        if site['line'] <= effect['line'] <= site['end_line'] and any(
                guard.get('role') in ('enclosing_true_branch','enclosing_false_branch')
                and guard.get('line') == op['line'] for guard in site.get('guards', ())):
            return True
    return False


def _localized_sites(card, location):
    source = location['quote']
    if not line_has_one_operation(source):
        return []
    matches = []
    for site in card['sites']:
        if ('native_exact' not in site['association'] or site['file'] != location['file']
                or not site['line'] <= location['line'] <= site['end_line']):
            continue
        code_lines = site['code'].splitlines()
        offset = location['line'] - site['line']
        segment = code_lines[offset].strip() if offset < len(code_lines) else ''
        # Two equal snippets on one line cannot be distinguished by a line-only note.
        if not segment or source.count(segment) != 1:
            continue
        start = source.index(segment)
        matches.append((start, start + len(segment), site))
    # Nested AST descriptions of the same program point are fine. Two disjoint
    # matching nodes cannot both localize a source diagnosis with no columns.
    if not matches or max(start for start, _, _ in matches) >= min(end for _, end, _ in matches):
        return []
    return [{k: site[k] for k in ('file','line','end_line','code')} for _,_,site in matches]


def _source_span(citation, lines):
    n = citation['line']
    row = lines.get(n)
    if not row or row['file'] != citation['file'] or citation.get('snapshot', row['snapshot']) != row['snapshot']:
        return None
    source, fragment = row['quote'], citation['quote'].strip()
    if citation.get('source_line', source) != source or not fragment or source.count(fragment) != 1:
        return None
    if fragment == source.strip() and not line_has_one_operation(source):
        return None
    start = source.index(fragment)
    return (row['file'], n, start, start + len(fragment))


def _same_source_path(proofs, lines, card):
    # Complementary review prompts must independently cite both endpoints.
    # Two labels or two mentions of the same line are insufficient.
    paths = {}
    for proof in proofs:
        if proof['origin'] not in ('differential','full_source_supplement'):
            continue
        w = proof['witness']
        op, effect = (_source_span(w[k], lines) for k in ('operation','consequence'))
        if (op and effect and op[:2] != effect[:2]
                and linked_endpoints(card, lines[op[1]], lines[effect[1]])):
            paths.setdefault((op,effect),set()).add(proof['origin'])
    return any(len(origins) == 2 for origins in paths.values())


def _diagnoses(family, source, working, factual, lines):
    """Each factual note retains its own classification and source coordinates."""
    diagnoses = []
    primary = working.get('primary') or {}
    if primary.get('family') == family:
        diagnoses.append(('working_diagnosis', primary['operation'], primary['operation'], primary['observation']))
    for item in source:
        if item.get('origin') == 'source_diagnosis':
            diagnoses.append(('source_diagnosis', item['line'], item['line'], item['claim']))
    for i, item in enumerate(factual['facts'], 1):
        if factual['mapping'].get('N'+str(i)) == family:
            diagnoses.append(('classified_source_fact', item['operation'], item['consequence'], item['observation']))
    for origin, operation, consequence, claim in diagnoses:
        if operation not in lines or consequence not in lines:
            raise ValueError('Unbound source-first observation')
        if claim.strip() and claim.strip() not in (lines[operation]['quote'].strip(), lines[consequence]['quote'].strip()):
            yield dict(origin=origin, operation=lines[operation], consequence=lines[consequence], observation=claim)


def refine_proposals(material, votes, working, factual, report):
    """Refine a verified release, retaining all original source identities.

    The caller must bind factual rows through their run protocol's judgment-input
    hash. Older factual records lack an embedded snapshot. Votes, diagnoses and
    classifier replies originate from the same model with different prompts.
    """
    if len({row['id'] for row in (votes, working, factual, report)}) != 1:
        raise ValueError('Mismatched report IDs')
    snapshots = [s['snapshot'] for s in material['sources']]
    if any(row.get('snapshots') != snapshots for row in (votes, working, factual, report)):
        raise ValueError('Mismatched source snapshots')
    lines = _lines(material)
    snapshot_by_file = {s['file']:s['snapshot'] for s in material['sources']}
    lines = {n:dict(row, snapshot=snapshot_by_file[row['file']]) for n,row in lines.items()}
    findings, pending = dict(report['findings']), dict(report['pending'])
    if set(report['retained']) != set(findings):
        raise ValueError('Mismatched released findings')
    for family, proposal in votes['findings'].items():
        if family not in material['cards']:
            raise ValueError('Proposed family outside the candidate ledger')
        card = material['cards'][family]
        # A function-wide detector range is not a localized independent observation.
        local_reports = {(obs['file'], obs['lines'][0], obs['source'], obs.get('rule'))
                         for obs in card['observations'] if obs.get('file') and len(obs.get('lines', [])) == 1
                         and obs.get('source') not in (None, 'source_rule', 'model_proposal')}
        citations = proposal['citations']
        static = {}
        for citation in citations:
            line = lines.get(citation['line'])
            if not line or any(citation[k] != line[k] for k in ('file','quote','snapshot')):
                raise ValueError('Unbound proposal citation')
            if citation['origin'] == 'static_report_location' and (
                    citation['file'], citation['line'], citation['tool'], citation.get('rule')) in local_reports:
                static.setdefault(citation['line'], []).append(citation)
        diagnoses = list(_diagnoses(family, citations, working, factual, lines))
        corroborated = None
        for diagnosis in diagnoses:
            if not linked_endpoints(card, diagnosis['operation'], diagnosis['consequence']):
                continue
            for location in (diagnosis['operation'], diagnosis['consequence']):
                evidence = static.get(location['line'])
                if not evidence:
                    continue
                sites = _localized_sites(card, location)
                if sites:
                    corroborated = dict(**diagnosis, matched_location=location, analyzer_citations=evidence,
                                        native_sites=sites)
                    break
            if corroborated:
                break

        if family in findings:
            # A count-only ballot and a class ranking have no common program point.
            # Statement-level analyzer spans may contain several distinct expressions.
            # The native verifier binds an operation and its effect to the same AST
            # scope; a line match from that same class ballot cannot supply this check.
            if (set(proposal['votes']) != {'direct', 'static'} or corroborated
                    or (working.get('primary') or {}).get('family') == family):
                continue
            proofs = findings[family].get('admissible_witnesses',[])
            localized = any(
                proof['origin'] in ('native_cluster','native_scope') for proof in proofs)
            if proofs and not localized and not _same_source_path(proofs, lines, card):
                pending[family] = dict(findings.pop(family), basis='count_only_vote_without_native_or_source_corroboration')
        elif family in pending and family in votes['agreement'] and corroborated:
            assessment = pending[family]['targeted_assessment']
            if assessment['status'] == 'INSUFFICIENT':
                findings[family] = dict(pending.pop(family), basis='source_diagnosis_at_native_report',
                                        corroboration=corroborated)
    return dict(report, findings=findings, pending=pending, retained=sorted(findings),
                unconfirmed=sorted(set(material['cards'])-findings.keys()))
