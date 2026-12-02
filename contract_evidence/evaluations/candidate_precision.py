"""Frozen hypothesis preservation and independently adjudicated scoped quality.

These are separate claims: identical pool content proves preservation, while
numerical precision requires a judgment for every normalized quality unit.
Unannotated predictions remain unknown. This module never loads benchmark truth
or derives judgments from source context, static votes, or model confidence.

Quality candidates explicitly provide ``id``, ``source_scope``, ``file``,
``snapshot_id``, ``swc_id``, and ``atomic_span={start,end}`` and/or a
``cause_group_id``. ``source_scope={compilation_id,files:{path:snapshot_sha256}}``
must be frozen by the caller against the complete compiler input, dependencies,
and compiler/settings identity. Atomic spans and cause groups must likewise be
source-proven before evaluation; this module cannot certify their construction.
AST variants, pages and tool attachments sharing that unit and SWC count once;
every complete input record is retained as provenance. Distinct SWCs count
separately. Judgments are exactly ``{candidate_id,label,source_scope}``, with
labels TP, FP or U. They must come from independent adjudication, not absence
from an annotation set. A canonical quality-unit ID may also be judged directly.
"""
import copy
import hashlib
import json
import math
import re

from contract_evidence.common.schema import strict_json

_SHA256 = re.compile(r'[0-9a-f]{64}\Z')
_SWC = re.compile(r'SWC-[0-9]{3}\Z')


def _json_value(value):
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError('canonical JSON object keys must be strings')
        for item in value.values():
            _json_value(item)
    elif isinstance(value, list):
        for item in value:
            _json_value(item)
    elif value is None or type(value) in (str, bool, int):
        return
    elif type(value) is float and math.isfinite(value):
        return
    else:
        raise ValueError('value must be finite JSON content')


def _canonical(value):
    _json_value(value)
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _abstention_signal(value):
    # Accepted paired-null wires have no hypothesis ID. Their complete query
    # and model identity still belongs to the immutable inventory.
    fields = {'query_id', 'query_sha256', 'model_identity', 'raw_response',
              'neural_signal', 'proposal', 'status', 'static_vote'}
    if (not isinstance(value, dict) or not fields <= set(value)
            or value['proposal'] is not None or value['status'] != 'abstained'
            or value['neural_signal'] is not True or value['static_vote'] is not False
            or not isinstance(value['query_sha256'], str)
            or not _SHA256.fullmatch(value['query_sha256'])
            or value['query_id'] != 'Q' + value['query_sha256'][:24]
            or not isinstance(value['raw_response'], str)):
        return False
    model = value['model_identity']
    if (not isinstance(model, dict) or set(model) != {'base_revision', 'adapter_sha256', 'run_id'}
            or not isinstance(model['base_revision'], str)
            or not re.fullmatch('[0-9a-f]{40}', model['base_revision'])
            or not _text(model['run_id'])
            or model['adapter_sha256'] is not None and (
                not isinstance(model['adapter_sha256'], str)
                or not _SHA256.fullmatch(model['adapter_sha256']))):
        return False
    try:
        return strict_json(value['raw_response']) == {
            'swc_id': None, 'ast_node_id': None}
    except (TypeError, ValueError):
        return False


def _pool_shape(pool, side):
    issues = []
    if not isinstance(pool, dict) or not isinstance(pool.get('entries'), list):
        return [side + '_pool_entries_invalid']
    for field in ('entries', 'signals'):
        values = pool.get(field, [])
        if not isinstance(values, list):
            issues.append(side + '_pool_' + field + '_invalid')
            continue
        ids = []
        for value in values:
            if field == 'signals' and isinstance(value, dict) and 'id' not in value:
                if not _abstention_signal(value):
                    issues.append(side + '_pool_signals_abstention_invalid')
            elif not isinstance(value, dict) or not _text(value.get('id')):
                issues.append(side + '_pool_' + field + '_id_invalid')
            else:
                ids.append(value['id'])
        if len(ids) != len(set(ids)):
            issues.append(side + '_pool_duplicate_' + field + '_id')
    return issues


def _pool_counts(pool):
    if not isinstance(pool, dict):
        return None
    entries = pool.get('entries')
    if not isinstance(entries, list) or any(not isinstance(e, dict) for e in entries):
        return None
    def size(value):
        return len(value) if isinstance(value, (list, dict)) else 0
    return dict(entries=len(entries), signals=size(pool.get('signals', [])),
        record_references=sum(size(e.get('record_ids', [])) for e in entries),
        native_anchors=sum(size(e.get('native_anchors', [])) for e in entries),
        neural_anchors=sum(size(e.get('neural_anchors', [])) for e in entries),
        neural_hypotheses=sum(size(e.get('neural_hypotheses', [])) for e in entries),
        static_vote_categories=sum(size(e.get('static_swc_votes', {})) for e in entries))


def audit_preserved_candidate_set(before_pool, after_pool):
    """Require equality of the complete canonical pool, including all provenance.

    Dict key order is immaterial; list order and all fields are frozen. This is
    intentionally stricter than counts, hypothesis IDs, votes, or a selected
    field inventory. Overlays must be stored outside the preserved parent pool.
    Invalid/non-JSON inputs fail closed without mutating either supplied pool.
    Counts are diagnostics and never the equivalence criterion.
    """
    issues, digests = [], {}
    for side, pool in (('before', before_pool), ('after', after_pool)):
        issues.extend(_pool_shape(pool, side))
        try:
            digests[side] = _digest(pool)
        except (TypeError, ValueError, OverflowError, RecursionError):
            issues.append(side + '_pool_not_canonical_json')
            digests[side] = None
    if all(digests.values()) and digests['before'] != digests['after']:
        issues.append('candidate_pool_content_changed')
    return dict(valid=not issues, issues=sorted(set(issues)),
        counts=dict(before=_pool_counts(before_pool), after=_pool_counts(after_pool)),
        digests=digests, basis='complete-canonical-pool-content',
        numerical_precision_certified=False)


def _scope(value):
    if (not isinstance(value, dict) or set(value) != {'compilation_id', 'files'}
            or not _text(value.get('compilation_id'))
            or not isinstance(value.get('files'), dict) or not value['files']):
        raise ValueError('source_scope requires complete compilation_id and files')
    if any(not _text(path) or not isinstance(snapshot, str) or not _SHA256.fullmatch(snapshot)
           for path, snapshot in value['files'].items()):
        raise ValueError('source_scope files require paths and SHA256 source snapshots')
    _canonical(value)
    return value


def _quality_identity(candidate):
    if not isinstance(candidate, dict) or not _text(candidate.get('id')):
        raise ValueError('candidate id must be nonempty text')
    _canonical(candidate)
    scope = _scope(candidate.get('source_scope'))
    file = candidate.get('file')
    if not _text(file) or file not in scope['files']:
        raise ValueError('candidate file is outside source_scope')
    if candidate.get('snapshot_id') != scope['files'][file]:
        raise ValueError('candidate source snapshot does not match source_scope')
    swc = candidate.get('swc_id')
    if not isinstance(swc, str) or not _SWC.fullmatch(swc):
        raise ValueError('candidate swc_id must be an explicit SWC hypothesis')
    span = candidate.get('atomic_span')
    if span is not None and (not isinstance(span, dict) or set(span) != {'start', 'end'}
            or type(span['start']) is not int or type(span['end']) is not int
            or not 0 <= span['start'] < span['end']):
        raise ValueError('candidate atomic_span requires nonempty half-open character offsets')
    cause = candidate.get('cause_group_id')
    if cause is not None and not _text(cause):
        raise ValueError('candidate cause_group_id must be nonempty source-proven identity')
    if span is None and cause is None:
        raise ValueError('candidate requires source-proven atomic_span or cause_group_id')
    unit = dict(cause_group_id=cause) if cause is not None else dict(atomic_span=span)
    return dict(source_scope=copy.deepcopy(scope), file=file,
                snapshot_id=candidate['snapshot_id'], unit=copy.deepcopy(unit), swc_id=swc)


def _normalize(candidates):
    if not isinstance(candidates, list):
        raise ValueError('candidates must be a list of explicitly scoped hypotheses')
    units, aliases = {}, {}
    for candidate in candidates:
        identity = _quality_identity(candidate)
        ident = 'quality:' + _digest(identity)
        alias = candidate['id']
        if alias in aliases and aliases[alias] != ident:
            raise ValueError('conflicting candidate id identifies different quality units')
        aliases[alias] = ident
        unit = units.setdefault(ident, dict(id=ident, identity=identity,
                                           candidate_ids=[], provenance=[]))
        unit['candidate_ids'].append(alias)
        unit['provenance'].append(copy.deepcopy(candidate))
    for ident, unit in units.items():
        if ident in aliases and aliases[ident] != ident:
            raise ValueError('candidate id conflicts with canonical quality-unit id')
        aliases[ident] = ident
        unit['candidate_ids'] = sorted(set(unit['candidate_ids']))
        unit['provenance'].sort(key=lambda value: (value['id'], _canonical(value)))
    return units, aliases


def _labels(judgments, units, aliases):
    if not isinstance(judgments, list):
        raise ValueError('judgments must be a list of explicit source-scoped labels')
    labels = {}
    for judgment in judgments:
        if (not isinstance(judgment, dict)
                or set(judgment) != {'candidate_id', 'label', 'source_scope'}
                or not _text(judgment.get('candidate_id'))
                or not isinstance(judgment.get('label'), str)
                or judgment['label'] not in {'TP', 'FP', 'U'}):
            raise ValueError('malformed judgment requires candidate_id, label TP/FP/U and source_scope')
        _canonical(judgment)
        target = aliases.get(judgment['candidate_id'])
        if target is None:
            raise ValueError('judgment candidate id is outside the candidate scope')
        if _scope(judgment['source_scope']) != units[target]['identity']['source_scope']:
            raise ValueError('judgment source_scope does not match candidate source scope')
        label = judgment['label']
        if target in labels and labels[target] != label:
            raise ValueError('conflicting judgments for one canonical quality unit')
        labels[target] = label
    return labels


def _metrics(candidates, units, labels):
    counts = dict(TP=0, FP=0, U=0)
    for ident in units:
        counts[labels.get(ident, 'U')] += 1
    total, judged = len(units), counts['TP'] + counts['FP']
    available = bool(total) and not counts['U']
    return dict(**counts, available=available,
        precision=counts['TP']/total if available else None,
        judged_only=dict(TP=counts['TP'], FP=counts['FP'], count=judged,
                         precision=counts['TP']/judged if judged else None),
        bounds=dict(lower=counts['TP']/total if total else None,
                    upper=(counts['TP']+counts['U'])/total if total else None),
        counts=dict(input_candidates=len(candidates), quality_units=total,
                    duplicate_candidates=len(candidates)-total),
        quality_units=[copy.deepcopy(units[k]) for k in sorted(units)],
        interpretation='source-scoped adjudicated candidate precision; unknown is never negative')


def scoped_precision(candidates, judgments):
    """Measure unique source-bound SWC claims; partial gold never certifies P.

    Report judged-only precision separately and bounds under all assignments of
    U. With zero predictions precision and its bounds remain undefined (None).
    Conflicting, malformed, stale-source and out-of-scope judgments are errors.
    """
    units, aliases = _normalize(candidates)
    return _metrics(candidates, units, _labels(judgments, units, aliases))


def precision_admission_gate(before_candidates, after_candidates, judgments):
    """Prove identical hypotheses or require complete, non-degraded scoped P.

    The identical-set route proves only the absence of new/removed canonical
    vulnerability hypotheses. It is explicitly labelled separately from a
    numerical precision certificate and does not replace the complete-pool
    preservation audit. Any changed set needs complete independent judgments,
    nonempty comparable sets, no removed hypothesis, and P(after) >= P(before).
    """
    before_units, _ = _normalize(before_candidates)
    after_units, _ = _normalize(after_candidates)
    all_units, aliases = _normalize(before_candidates + after_candidates)
    labels = _labels(judgments, all_units, aliases)
    before = _metrics(before_candidates, before_units, labels)
    after = _metrics(after_candidates, after_units, labels)
    before_ids, after_ids = set(before_units), set(after_units)
    removed, added = before_ids-after_ids, after_ids-before_ids
    complete = before['available'] and after['available']
    if not removed and not added:
        admitted, status = True, 'preserved-by-identical-hypotheses'
    elif removed:
        admitted, status = False, 'rejected-hypothesis-loss'
    elif not before_ids or not after_ids:
        admitted, status = False, 'unavailable-empty-evaluation'
    elif not complete:
        admitted, status = False, 'unavailable-incomplete-judgments'
    elif after['TP'] * len(before_ids) < before['TP'] * len(after_ids):
        admitted, status = False, 'rejected-precision-degradation'
    else:
        admitted, status = True, 'admitted-by-complete-scoped-judgments'
    return dict(admitted=admitted, status=status,
        numerical_precision_certified=bool(admitted and complete),
        hypothesis_set_identical=not removed and not added,
        no_hypothesis_loss=not removed,
        added_hypotheses=sorted(added), removed_hypotheses=sorted(removed),
        before=before, after=after)
