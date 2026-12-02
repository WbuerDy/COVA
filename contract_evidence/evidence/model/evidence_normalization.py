"""Re-normalize cached reports for protocol 7, without source or label inference.

Original records and known conflicting categories are never overwritten. The
audit stays local; only the usual typed projection may enter model requests.
"""
import copy
import re
from collections import Counter

from contract_evidence.common.taxonomy import TOOL_CATEGORY_MAPS

_LEGACY_OTHER = {'SWC-109', 'short_address'}


def normalize_record(record, labels):
    value = copy.deepcopy(record)
    runs = record.get('tool_runs', [])
    counts = Counter(run.get('id') for run in runs)
    by_id = {run.get('id'): run for run in runs if counts[run.get('id')] == 1}
    audit = dict(version=2, changes=[], conflicts=[], unverified_reports=[], out_of_scope_categories=[])
    for report in value.get('evidence', []):
        run = by_id.get(report.get('tool_run_id'))
        source = report.get('source')
        if not run or source != run.get('tool') or source not in TOOL_CATEGORY_MAPS:
            audit['unverified_reports'].append(report.get('id'))
            continue
        original = report.get('category')
        mapped = TOOL_CATEGORY_MAPS[source].get(report.get('detector'))
        cached = report.get('native_category')
        cached = cached if isinstance(cached, str) and re.fullmatch(r'SWC-\d{3}', cached) else None
        # The collector retained native IDs when filtering to a target label
        # set. Recover this information without guessing a benchmark family.
        if cached and mapped and cached != mapped:
            audit['conflicts'].append(dict(report_id=report.get('id'), stored=original,
                native_category=cached, mapped=mapped))
            continue
        mapping_source = 'cached_native_category' if cached else 'detector_map'
        mapped = cached or mapped
        native = original
        if original in (None, 'unknown') and mapped:
            native = mapped
        elif mapped and original != mapped:
            audit['conflicts'].append(dict(report_id=report.get('id'), stored=original, mapped=mapped))
        effective = native
        projection = None
        if native in _LEGACY_OTHER and native not in labels and 'benchmark_other' in labels:
            effective = 'benchmark_other'
            projection = 'legacy_storage_or_short_address'
        if effective != original:
            report['category'] = effective
            audit['changes'].append(dict(report_id=report.get('id'), **{'from': original},
                native_category=native, to=effective, projection=projection, mapping_source=mapping_source))
    audit['out_of_scope_categories'] = sorted({r['category'] for r in value.get('evidence', [])
        if isinstance(r.get('category'), str) and r['category'] != 'unknown' and r['category'] not in labels})
    return value, audit
