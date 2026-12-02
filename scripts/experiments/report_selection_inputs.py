"""Numerical, label-free features and source-bound positions for DAppSCAN report selection."""
from collections import defaultdict
from math import log1p

from contract_evidence.evidence.model.compiler_priority import FEATURES, analyze
from contract_evidence.learning.report_selection import family


SOURCE = ('exact_constraints', 'caret_constraints', 'ordered_constraints', 'oldest_minor',
          'concrete_contracts', 'interfaces', 'libraries', 'functions', 'implicit_state_declarations')
COUNTS = ('complete', 'reviewed', 'corroborated', 'blind_nominations', 'matched_sites', 'verified_sites',
          'joint_sites', 'native_sites', 'candidate_source_sites', 'neural_sites', 'evidence_origin_types',
          'located_tool_alerts', 'tool_types', 'cited_positions', 'candidate_families', 'complete_families')
SCHEMA = (*COUNTS, *SOURCE)
INTERACTIONS = tuple(SCHEMA.index(k) for k in
                     ('reviewed', 'corroborated', 'matched_sites', 'cited_positions',
                      'exact_constraints', 'caret_constraints', 'oldest_minor', 'functions'))


def extract(raw, candidate, complete, reviewed, corroborated, audit, decisions):
    snapshot = raw['snapshot_id']
    if complete['snapshots'] != [snapshot] or reviewed['snapshots'] != [snapshot] or corroborated['snapshots'] != [snapshot]:
        raise ValueError('Report snapshots differ')
    source = raw['source']
    lines = source.splitlines()
    encoded = source.encode()
    tool_rows = {row['id']: row for row in raw['evidence']}
    by_family = defaultdict(list)
    for card in candidate['categories']:
        by_family[family(card['family'])].append(card)
    old = [{family(c) for c in r['retained']} for r in (complete, reviewed, corroborated)]
    structural, _ = analyze(source)
    shape = [structural[FEATURES.index(k)] for k in SOURCE]
    vectors, anchors = {}, {}
    for cat, cards in by_family.items():
        # Explicit positions remain in the review queue, never in the training matrix.
        positions = defaultdict(set)
        def anchor(number, text, origin):
            if (isinstance(number, int) and 1 <= number <= len(lines) and isinstance(text, str)
                    and text.strip() and text.strip() in lines[number - 1]):
                positions[(number, text.strip())].add(origin)
        candidate_sites = [s for card in cards for s in card.get('source_sites', [])]
        neural = [s for card in cards for s in card.get('neural_sites', [])]
        for site, origin in ([(s, s.get('rule') or 'candidate_source_site') for s in candidate_sites]
                             + [(s, 'neural') for s in neural]):
            if site.get('snapshot_id') == snapshot and site.get('file') == raw['filename']:
                for n in site.get('lines', []):
                    anchor(n, site.get('quote'), origin)
        tools = set()
        located_alerts = set()
        for rid in {rid for card in cards for rid in card.get('report_ids', [])}:
            entry = tool_rows.get(rid, {})
            if (entry.get('snapshot_id') != snapshot or entry.get('file') != raw['filename']
                    or entry.get('status') != 'ok'):
                continue
            # Source byte offset identifies the diagnostic start, even for a multiline range.
            extent = entry.get('source_byte_range') or {}
            start, length = extent.get('start'), extent.get('length')
            if isinstance(start, int) and isinstance(length, int) and 0 <= start < start + length <= len(encoded):
                n = encoded.count(b'\n', 0, start) + 1
                if n in entry.get('lines', []) and n <= len(lines) and lines[n - 1].strip():
                    anchor(n, lines[n - 1], entry['source'])
                    located_alerts.add(rid)
                    tools.add(entry['source'])
        sites = [s for label, items in audit['sites'].items() if family(label) == cat for s in items]
        for site in sites:
            if site['snapshot'] == snapshot and site['file'] == 'F1':
                anchor(site['local_line'], site['quote'], 'review_site')
        source_reviews = [s for s in decisions['source'] if family(s['category']) == cat and s['snapshot'] == snapshot]
        for s in source_reviews:
            if s['file'] == 'F1':
                anchor(s['line'], s['quote'], 'blind_source_review')
        findings = [f for label, f in complete['findings'].items() if family(label) == cat]
        origins = {w['origin'] for f in findings for w in f.get('admissible_witnesses', [])}
        citations = {(c.get('file'), c.get('line')) for f in findings for c in f.get('citations', [])}
        confirmed = {s['site_id'] for label, items in audit['confirmed'].items() if family(label) == cat for s in items}
        counts = [cat in old[0], cat in old[1], cat in old[2], len(source_reviews),
                  len({s['site_id'] for s in sites} & set(decisions['fresh_matched'])), len(confirmed),
                  sum(bool(s['native'] and s['source_model']) for s in sites),
                  sum(bool(s['native']) for s in sites), len(candidate_sites), len(neural), len(origins),
                  len(located_alerts), len(tools), len(citations), len(by_family), len(old[0])]
        vectors[cat] = tuple([log1p(x) for x in counts] + shape)
        anchors[cat] = [dict(line=n, quote=t, origins=sorted(positions[n, t])) for n, t in sorted(positions)]
    return vectors, anchors
