"""Complete supported reports: ELSA contract buckets and separate category metrics.

References: research_assets/Appendix.pdf, section .10, Tables 12/15; author's
ISSTA slides, physical pages 14/20. Matching here is by DISTINCT CATEGORY.
The paper's category/location matching and alarm deduplication are not fully
specified by those sources, so this is not a claim of matched reproduction.
"""
import copy
from collections import Counter

from contract_evidence.evaluations.evaluation import _cost
from contract_evidence.common.schema import validate_labels
from contract_evidence.common.taxonomy import SMARTBUGS_LABELS, expand_native_labels, family_policy_metadata


def _index(rows, name):
    if not isinstance(rows, list) or any(not isinstance(r, dict)
            or not isinstance(r.get('id'), str) or not r['id'].strip() for r in rows):
        raise ValueError(name + ' must have nonempty string IDs')
    indexed = {row['id']: row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError('Duplicate ' + name + ' IDs')
    return indexed


def project_supported_report(row):
    """Project accepted candidate checks, never the principal-label selection.

    Incomplete runs retain already accepted findings. Insufficient/refuted and
    unexamined candidates are not findings. This checks stored referential
    integrity; it does not rerun the historical semantic validator or model.
    """
    if not isinstance(row, dict):
        raise ValueError('A candidate result must be an object')
    # The runtime persists metadata before preparation. An explicit terminal
    # zero-call preparation failure is a valid empty report, not missing data.
    result = {key: copy.deepcopy(row[key]) for key in (
        'id', 'status', 'reason', 'calls', 'usage', 'upstream_cost', 'ledger', 'model', 'temperature',
        'elapsed_seconds', 'source_material_sha256') if key in row}
    initial = row.get('evidence_packet')
    packet = row.get('final_evidence_packet') or initial
    checks = row.get('checks')
    usage = row.get('usage')
    if (initial is None and row.get('final_evidence_packet') is None and checks in (None, [])
            and row.get('status') == 'failed' and row.get('execution_state') == 'terminal'
            and row.get('prediction') is None and type(row.get('calls')) is int and row['calls'] == 0
            and row.get('ledger') == [] and isinstance(usage, dict)
            and all(type(usage.get(k)) is int and usage[k] == 0 for k in ('input_tokens', 'output_tokens'))):
        result.update(findings=[], insufficient_candidate_ids=[], refuted_candidate_ids=[],
                      unfinished_candidate_ids=[], candidate_inventory_available=False,
                      projection='explicit_zero_call_preparation_failure_v1')
        return result
    if not isinstance(packet, dict) or not isinstance(initial, dict) or not isinstance(checks, list):
        raise ValueError('Stored evidence packets and accepted checks are required')
    candidates = _index(packet.get('candidates'), 'candidate')
    original = _index(initial.get('candidates'), 'original candidate')
    evidence = _index(packet.get('evidence'), 'evidence')
    if set(candidates) != set(original) or any(
            any(c.get(key) != original[cid].get(key) for key in (
                'category', 'location', 'locations', 'native_category', 'native_subtype'))
            for cid, c in candidates.items()):
        raise ValueError('Candidate identity/category/location changed between evidence versions')
    findings, insufficient, refuted, seen = [], [], [], set()
    for check in checks:
        if not isinstance(check, dict):
            raise ValueError('Each accepted check must be an object')
        cid, verdict = check.get('candidate_id'), check.get('verdict')
        if not isinstance(cid, str) or cid not in candidates or cid in seen:
            raise ValueError('Duplicate or unknown accepted candidate')
        if verdict not in {'supported', 'refuted', 'insufficient'}:
            raise ValueError('Invalid accepted verdict')
        seen.add(cid)
        if verdict != 'supported':
            (insufficient if verdict == 'insufficient' else refuted).append(cid)
            continue
        refs = check.get('evidence')
        allowed = candidates[cid].get('evidence_ids')
        if (not isinstance(refs, list) or not refs or any(not isinstance(r, str) for r in refs)
                or len(set(refs)) != len(refs) or not isinstance(allowed, list)
                or not set(refs) <= set(evidence) or not set(refs) <= set(allowed)):
            raise ValueError('Supported finding has missing or out-of-scope evidence')
        finding = dict(id=cid, category=candidates[cid]['category'], evidence=list(refs))
        # Retain supplied native identity/location; absence does not license
        # reconstructing a location from a family match or benchmark annotation.
        for key in ('location', 'locations', 'native_category', 'native_subtype'):
            if key in candidates[cid]:
                finding[key] = copy.deepcopy(candidates[cid][key])
        findings.append(finding)
    result.update(findings=findings, insufficient_candidate_ids=insufficient,
                  refuted_candidate_ids=refuted,
                  unfinished_candidate_ids=sorted(set(candidates) - seen),
                  candidate_inventory_available=True,
                  projection='all_accepted_supported_checks_v1')
    from contract_evidence.evidence.runtime.evidence_diagnostics import candidate_diagnostics, validate_diagnostics
    validate_diagnostics(row)
    result['candidate_diagnostics'] = candidate_diagnostics(row)
    return result


def _truth(row, labels):
    values = row.get('truth_labels', [row.get('truth')])
    if (not isinstance(values, list) or not values or any(
            not isinstance(v, str) or v not in labels or v == 'no_target' for v in values)
            or len(values) != len(set(values)) or row.get('label_status') == 'unlabeled'):
        raise ValueError('This positive-contract protocol requires explicit nonempty vulnerability truth')
    if row.get('truth') is not None and row['truth'] not in values:
        raise ValueError('Scalar truth disagrees with the authoritative truth set')
    return set(values)


def _rate(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def _validate_additional_labels(labels, additional_labels):
    if (not isinstance(additional_labels, (list, tuple))
            or any(not isinstance(v, str) or not v.strip() or v in labels
                   or v == 'no_target' for v in additional_labels)
            or len(set(additional_labels)) != len(additional_labels)):
        raise ValueError('Additional report labels must be distinct nonempty labels outside the target set')


def evaluate_reports(records, reports, labels, *, additional_labels=(), family_policy=None):
    """Score complete reports, opting into a predeclared dataset family policy.

    With no policy the historical category evaluator and schema are unchanged.
    With a policy, ``family_metrics`` is primary. Top-level category metrics are
    explicitly auxiliary historical label-identity comparisons, not SWC metrics.
    Native findings are preserved in ``family_projection`` with a separate family
    field; subtype and location correctness require independently adjudicated truth.
    """
    if family_policy is None:
        return _evaluate_category_reports(records, reports, labels, additional_labels=additional_labels)
    policy = family_policy_metadata(family_policy)
    labels = validate_labels(labels)
    if policy.get('target_labels') is not None and set(labels) - set(policy['target_labels']) - {'no_target'}:
        raise ValueError('Historical benchmark union policy requires original benchmark target labels')
    _validate_additional_labels(labels, additional_labels)
    expand_native_labels(labels, family_policy=family_policy)  # Validate dataset target vocabulary.
    # All registered families are valid reports, including out-of-target
    # families. Extra reports must never enlarge the target macro denominator.
    native_extras = list(dict.fromkeys([*additional_labels,
        *(category for category in (*SMARTBUGS_LABELS, 'benchmark_other') if category not in labels)]))
    historical = _evaluate_category_reports(records, reports, labels, additional_labels=native_extras)

    def family(category):
        return policy['category_to_family'].get(category, 'unmapped:' + category)

    family_labels = {family(label): family(label).replace('_', ' ')
                     for label in labels if label != 'no_target'}
    family_extras = list(dict.fromkeys(family(label) for label in native_extras
                                     if family(label) not in family_labels))
    family_records = []
    for record in records:
        truth = _truth(record, labels)
        # Original records remain untouched; historical encodings are projected
        # only in the evaluator's copy, equally for every method.
        projected = copy.deepcopy(record)
        projected['truth_labels'] = sorted({family(label) for label in truth})
        if projected.get('truth') is not None:
            projected['truth'] = family(projected['truth'])
        family_records.append(projected)
    family_reports, preserved = [], []
    for row in reports:
        original = dict(id=row['id'], findings=copy.deepcopy(row['findings']))
        projected = copy.deepcopy(row)
        for finding in original['findings']:
            finding['family'] = family(finding['category'])
        for finding in projected['findings']:
            finding['category'] = family(finding['category'])
        family_reports.append(projected)
        preserved.append(original)
    scored = _evaluate_category_reports(family_records, family_reports, family_labels,
                                       additional_labels=family_extras)
    family_metrics = {key: scored[key] for key in (
        'samples', 'statuses', 'non_ok_samples', 'contract_metrics', 'standard_metrics', 'per_sample')}
    family_metrics['matching_unit'] = 'distinct_family_per_contract'
    family_metrics['contract_metrics']['afpc_unit'] = 'distinct_extra_families_in_FP_contracts'
    historical.update(schema='supported-report-family-evaluation-v1', primary_metrics='family_metrics',
        category_metrics_role='auxiliary_historical_label_identity_not_native_subtype_accuracy',
        family_metrics=family_metrics, family_projection=preserved,
        taxonomy_policy=policy,
        native_subtype_metrics=dict(available=False,
            reason='Historical parent encodings and mixed OTHER lack independently adjudicated native-subtype truth.'),
        location_metrics=dict(available=False,
            reason='Family membership does not establish a match to an annotated vulnerability location.'))
    historical['paper_alignment']['verified'] += ' Explicit SmartBugs family scoring is separate from native label identity.'
    return historical


def _evaluate_category_reports(records, reports, labels, *, additional_labels=()):
    """Score positive annotated contracts; missing reports stay as empty FN rows.

    Findings have a unique id and category. Category identity is the scoring
    unit; all raw finding IDs/counts remain visible. Callers must include every
    accepted finding, including categories not in a sample's truth set.
    Predeclared additional labels retain out-of-target reports as errors without
    enlarging the target macro-F1 denominator or becoming valid truth labels.
    """
    labels = validate_labels(labels)
    _validate_additional_labels(labels, additional_labels)
    inputs, outputs = _index(records, 'record'), _index(reports, 'report')
    if not inputs or set(outputs) - set(inputs):
        raise ValueError('Evaluation needs records and no unexpected report IDs')
    truths = {identifier: _truth(row, labels) for identifier, row in inputs.items()}
    classes = [label for label in labels if label != 'no_target']
    report_classes = classes + list(additional_labels)
    per_class = {label: dict(support=0, predicted=0, true_positives=0) for label in report_classes}
    buckets = dict(TP=0, FP=0, FN=0)
    details, costs, upstream, partial_entries, partial_ids = [], [], [], [], []
    status_counts = Counter()
    for identifier, record in inputs.items():
        truth = truths[identifier]
        row = outputs.get(identifier, dict(id=identifier, status='missing', findings=[],
                                           calls=None, usage=None))
        findings = _index(row.get('findings'), 'finding')
        categories = [f.get('category') for f in findings.values()]
        if any(not isinstance(c, str) or c not in report_classes for c in categories):
            raise ValueError('Every finding needs a configured vulnerability category')
        predicted = set(categories)
        missing, extra = truth - predicted, predicted - truth
        bucket = 'FN' if missing else 'FP' if extra else 'TP'
        buckets[bucket] += 1
        for label in truth:
            per_class[label]['support'] += 1
        for label in predicted:
            per_class[label]['predicted'] += 1
            per_class[label]['true_positives'] += label in truth
        status = row.get('status', 'unknown')
        if not isinstance(status, str):
            raise ValueError('Report status must be a string')
        status_counts[status] += 1
        details.append(dict(id=identifier, truth_categories=sorted(truth),
            reported_categories=sorted(predicted), bucket=bucket,
            missing_categories=sorted(missing), extra_categories=sorted(extra),
            raw_findings=len(findings), extra_raw_findings=sum(c in extra for c in categories),
            finding_ids=list(findings), status=status, reason=row.get('reason'),
            candidate_inventory_available=row.get('candidate_inventory_available'),
            insufficient_candidates=copy.deepcopy(row.get('insufficient_candidate_ids', [])),
            unfinished_candidates=copy.deepcopy(row.get('unfinished_candidate_ids', []))))
        costs.append(row)
        upstream.append(row['upstream_cost'] if isinstance(row.get('upstream_cost'), dict) else {})
        if _cost([row])['unknown_usage_records'] and isinstance(row.get('ledger'), list) and row['ledger']:
            partial_ids.append(identifier)
            partial_entries.extend(dict(calls=1, usage=e.get('usage') if isinstance(e, dict) else None)
                                   for e in row['ledger'])

    for values in per_class.values():
        tp, predicted, support = values['true_positives'], values['predicted'], values['support']
        precision, recall = _rate(tp, predicted), _rate(tp, support)
        values.update(false_positives=predicted-tp, false_negatives=support-tp,
                      precision=precision, recall=recall, f1=_rate(2*precision*recall, precision+recall))
    true_hits = sum(v['true_positives'] for v in per_class.values())
    reported_count = sum(v['predicted'] for v in per_class.values())
    truth_count = sum(v['support'] for v in per_class.values())
    mp, mr = _rate(true_hits, reported_count), _rate(true_hits, truth_count)
    supported = [v['f1'] for v in per_class.values() if v['support']]
    n, tp, fp, fn = len(inputs), buckets['TP'], buckets['FP'], buckets['FN']
    final_cost, upstream_cost, partial = _cost(costs), _cost(upstream), _cost(partial_entries)
    total = (None if final_cost['total_tokens'] is None or upstream_cost['total_tokens'] is None
             else final_cost['total_tokens'] + upstream_cost['total_tokens'])
    return dict(schema='supported-report-evaluation-v1', samples=n,
        output_policy='All accepted supported findings; no principal-label selection or truth-based filtering.',
        incomplete_policy='Retain accepted findings before stopping; unconfirmed candidates are unreported. Missing truths remain FN.',
        matching_unit='distinct_category_per_contract',
        statuses=dict(status_counts), non_ok_samples=n-status_counts.get('ok', 0),
        contract_metrics=dict(counts=buckets, shares={k: v/n for k, v in buckets.items()},
            precision=_rate(tp, tp+fp), recall=_rate(tp, tp+fn), f1=2*tp/(n+tp),
            detection_coverage=(tp+fp)/n,
            afpc=(sum(len(d['extra_categories']) for d in details if d['bucket']=='FP')/fp if fp else None),
            afpc_denominator=fp, afpc_unit='distinct_extra_categories_in_FP_contracts',
            definitions=dict(TP='All truth categories recovered, no extra categories',
                FP='All truth categories recovered, extra categories present',
                FN='At least one truth category missing or mislabelled, irrespective of extras'),
            precision_recall_basis='TP/(TP+FP) and TP/(TP+FN): numerical reconstruction of Appendix Tables 9/12/15, not per-alert precision.',
            f1_basis='Author slides p14: 2*TP_share/(1+TP_share)'),
        standard_metrics=dict(per_class=per_class, micro_precision=mp, micro_recall=mr,
            micro_f1=_rate(2*mp*mr, mp+mr),
            macro_f1=sum(per_class[c]['f1'] for c in classes)/len(classes),
            macro_f1_supported_classes=sum(supported)/len(supported),
            macro_labels=classes, true_category_hits=true_hits,
            reported_categories=reported_count, truth_categories=truth_count),
        cost=final_cost, upstream_cost=upstream_cost, all_calls_total_tokens=total,
        ledger_known_partial_cost=dict(sample_ids=partial_ids, known_tokens=partial['known_tokens'],
            known_input_tokens=partial['known_input_tokens'], known_output_tokens=partial['known_output_tokens'],
            known_usage_entries=len(partial_entries)-partial['unknown_usage_records'],
            unknown_usage_entries=partial['unknown_usage_records']),
        paper_alignment=dict(matched_reproduction=False,
            verified='Contract TP/FP/FN definitions and F1; report-level scoring does not require a single label.',
            unresolved=['Exact matching by category versus vulnerability location and alarm deduplication.',
                'A matched comparison also requires frozen identical data/taxonomy, ELSA branch, model and full call accounting.',
                'Timeout, insufficient-evidence and budget-stop handling is an explicit local policy, not specified in the cited paper sources.']),
        per_sample=details)
