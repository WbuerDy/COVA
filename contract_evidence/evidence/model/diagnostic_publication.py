"""Bind independent compiler and model observations to the same source operation."""
import bisect
import copy
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.common.schema import digest
from contract_evidence.learning.small_model_schema import strip_comments
from .scoped_diagnostics import DEFINITIONS


def _source_lines(raw, material):
    _, files = _source_files(raw)
    units = material['sources']
    if len(units) != len(files):
        raise ValueError('Different files in source snapshot and judgment material')
    positions, aliases = {}, {}
    offset = 0
    for number, ((path, file), unit) in enumerate(zip(sorted(files.items()), units), 1):
        alias = 'F' + str(number)
        if (unit['file'], unit['snapshot'], unit['offset']) != (alias, file['snapshot_id'], offset):
            raise ValueError('Judgment source file, snapshot, or offset mismatch')
        source = file['source']
        lines = source.split('\n')
        display = strip_comments(source).split('\n')
        expected = {str(n): text for n, text in enumerate(display,offset+1) if text.strip()}
        if unit['lines'] != expected:
            raise ValueError('Judgment source lines differ from their snapshot')
        starts = [0] + [m.end() for m in re.finditer('\n',source)]
        data = source.encode()
        byte_starts = [0] + [m.end() for m in re.finditer(b'\n',data)]
        positions[path] = dict(file=alias, offset=offset, snapshot=unit['snapshot'], lines=lines,
                               display=display, starts=starts, data=data, byte_starts=byte_starts)
        aliases[alias] = path
        offset += len(lines)
    return positions, aliases


def _site(category, path, unit, local, start, end):
    """start/end are Python source offsets, as in the existing source-site schema."""
    first = unit['starts'][local-1]
    text = unit['lines'][local-1].removesuffix('\r')
    identity = [category, path, unit['snapshot'], start, end]
    return dict(category=category, site_id='D'+digest(identity)[:24], path=path, file=unit['file'],
                snapshot=unit['snapshot'], local_line=local, line=local+unit['offset'],
                quote=text, display_quote=unit['display'][local-1].removesuffix('\r'),
                start=start, end=end, column_start=start-first, column_end=min(end-first, len(text)),
                native=[], source_model=[])


def _native_site(w, units):
    unit = units.get(w.get('file'))
    local, span = w.get('line'), w.get('source_byte_range')
    if (not unit or w.get('snapshot_id') != unit['snapshot'] or type(local) is not int
            or not 1 <= local <= len(unit['lines']) or not isinstance(span, dict)
            or w.get('quote') != unit['lines'][local-1].removesuffix('\r')
            or not isinstance(w.get('observation'),str) or not w['observation'].strip()
            or not isinstance(w.get('basis'),str) or not w['basis'].strip()):
        return None
    lo, length = span.get('start'), span.get('length')
    if (type(lo) is not int or type(length) is not int or length <= 0
            or not 0 <= lo < lo+length <= len(unit['data'])
            or bisect.bisect_right(unit['byte_starts'], lo) != local):
        return None
    line_start = unit['byte_starts'][local-1]
    try:
        start = unit['starts'][local-1] + len(unit['data'][line_start:lo].decode())
        end = start + len(unit['data'][lo:lo+length].decode())
    except UnicodeDecodeError:
        return None
    return _site(w['category'],w['file'],unit,local,start,end)


def _occurrence(text, quote):
    if not isinstance(quote, str) or not quote.strip():
        return None
    start = text.find(quote)
    if start < 0 or text.find(quote,start+1) >= 0:
        return None
    return start, start+len(quote)


def _matches(site, quote):
    text = site['display_quote']
    occurrence = _occurrence(text, quote)
    if not occurrence:
        return False
    lo, hi = occurrence
    start, end = site['column_start'], site['column_end']
    overlap = text[max(lo,start):min(hi,end)] if max(lo,start)<min(hi,end) else ''
    if not re.search(r'[\w$]', overlap):
        return False
    # Reject a token fragment (e.g. "own" cited for "owner"). An entire line
    # may include surrounding control syntax, but not a second statement.
    if ((lo and re.fullmatch(r'[\w$]{2}',text[lo-1:lo+1]))
            or (hi<len(text) and re.fullmatch(r'[\w$]{2}',text[hi-1:hi+1]))):
        return False
    prefix = text[lo:min(hi,start)] if lo < start else ''
    suffix = text[max(end,lo):hi] if end < hi else ''
    return all(re.fullmatch(r'[\s;{}(),]*', piece) or not re.search(r'[;{}]', piece)
               for piece in (prefix,suffix))


def assemble(raw, material, native_witnesses, source_observations):
    """Return scoped SWC sites including independent, uncorroborated nominations."""
    units, aliases = _source_lines(raw,material)
    inventory = {}
    for w in native_witnesses:
        if w.get('category') not in DEFINITIONS:
            continue
        site = _native_site(w,units)
        if site:
            same = inventory.setdefault(site['site_id'], site)
            if w not in same['native']:
                same['native'].append(copy.deepcopy(w))

    for ob in source_observations:
        path = aliases.get(ob.get('file'))
        unit = units.get(path)
        cat, line, quote = ob.get('category'), ob.get('line'), ob.get('quote')
        if (cat not in DEFINITIONS or not unit or ob.get('snapshot') != unit['snapshot']
                or type(line) is not int or not isinstance(quote,str) or not quote.strip()
                or not isinstance(ob.get('reason'),str) or not ob['reason'].strip()):
            continue
        local = line-unit['offset']
        if not 1 <= local <= len(unit['lines']):
            continue
        text = unit['display'][local-1].removesuffix('\r')
        if quote not in text:
            continue
        matching = [s for s in inventory.values() if s['native'] and s['category']==cat
                    and s['file']==unit['file'] and s['line']==line and _matches(s,quote)]
        if len(matching) == 1:
            site = matching[0]
        else:
            occurrence = _occurrence(text,quote) or (0,len(text))
            first = unit['starts'][local-1]
            site = _site(cat,path,unit,local,first+occurrence[0],first+occurrence[1])
            # A broad or ambiguous nomination must not become a corroboration
            # by colliding with the native site's coordinates.
            site['site_id'] = 'M'+digest([site['site_id'],quote])[:24]
            site = inventory.setdefault(site['site_id'],site)
        if ob not in site['source_model']:
            site['source_model'].append(copy.deepcopy(ob))
    grouped = {}
    for s in sorted(inventory.values(),key=lambda s:(s['category'],s['line'],s['start'],s['site_id'])):
        grouped.setdefault(s['category'],[]).append(s)
    return grouped


def _candidate_site(site):
    return dict(file=site['path'], category=site['category'], snapshot_id=site['snapshot'],
                lines=[site['local_line']], start=site['start'], end=site['end'],
                quote=site['quote'][site['column_start']:site['column_end']], signal_id=site['site_id'],
                rule='scoped_diagnostic' if site['native'] else 'source_nomination', static_vote=False)


def publish(candidate_row, base_report, sites, confirmations):
    """Project the expanded shortlist and only three-way same-site confirmations."""
    if candidate_row['id'] != base_report['id']:
        raise ValueError('Candidate and report identifiers differ')
    row, report = copy.deepcopy(candidate_row), copy.deepcopy(base_report)
    existing = {r['family'] for r in row['categories']}
    snapshots = set(report['snapshots'])
    for category, candidates in sorted(sites.items()):
        if category not in DEFINITIONS or not candidates:
            continue
        if any(s['category'] != category or s['snapshot'] not in snapshots for s in candidates):
            raise ValueError('Diagnostic site refers to a different category or report snapshot')
        if category not in existing:
            row['categories'].append(dict(family=category,categories=[category],
                entry_ids=[s['site_id'] for s in candidates],report_ids=[],
                source_sites=[_candidate_site(s) for s in candidates], neural_sites=[]))
        if category in report['retained']:
            continue
        accepted = []
        by_site = {s['site_id']:s for s in candidates if s['native'] and s['source_model']}
        for conf in confirmations.get(category,[]):
            s = by_site.get(conf.get('site_id'))
            if (s and isinstance(conf.get('reason'),str) and conf['reason'].strip()
                    and _matches(s,conf.get('quote'))
                    and all(conf.get(k,s[k])==s[k] for k in ('file','line','snapshot','category'))):
                accepted.append((s,conf))
        if not accepted:
            if category not in report['unconfirmed'] and category not in existing:
                report['unconfirmed'].append(category)
            continue
        citations = [dict(file=s['file'],line=s['line'],local_line=s['local_line'],snapshot=s['snapshot'],
                          quote=s['quote'],claim=c['reason'],origin='targeted_diagnostic_review')
                     for s,c in accepted]
        witnesses = [dict(origin='scoped_diagnostic',witness=dict(site_id=s['site_id'],native=s['native'],
                          source_model=s['source_model'],confirmation=copy.deepcopy(c))) for s,c in accepted]
        report['findings'][category] = dict(basis='native_source_and_targeted_diagnostic',
            views=['native','source','targeted'],citations=citations,admissible_witnesses=witnesses)
        report['retained'].append(category)
        if category in report['unconfirmed']:
            report['unconfirmed'].remove(category)
        report.get('pending',{}).pop(category,None)
    return row, report
