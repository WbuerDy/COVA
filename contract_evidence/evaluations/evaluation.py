"""Full-sample single-label metrics and separately reported collection/final cost."""
from contract_evidence.common.schema import digest, validate_labels


def valid_response_envelope(response, output_limit):
    """Check response shape after callers verify model and token accounting.

    A null body needs explicit reasoning text and positive, bounded reasoning
    usage. A stopped response can end before its final answer; a length-limited
    null response must still prove that reasoning consumed the whole allowance.
    This validates receipt of inference, never its semantic verdict.
    """
    if not isinstance(response, dict):
        return False
    choices = response.get('choices')
    if (not isinstance(choices, list) or len(choices) != 1
            or not isinstance(choices[0], dict)
            or choices[0].get('finish_reason') not in ('stop', 'length')
            or not isinstance(choices[0].get('message'), dict)):
        return False
    choice = choices[0]
    message = choice['message']
    if message.get('refusal') is not None:
        return False
    if isinstance(message.get('content'), str):
        return True
    usage = response.get('usage')
    if not isinstance(usage, dict):
        return False
    details = usage.get('completion_tokens_details')
    verified_reasoning = ('content' in message and message['content'] is None
            and isinstance(message.get('reasoning'), str) and bool(message['reasoning'].strip())
            and type(output_limit) is int and output_limit > 0
            and type(usage.get('completion_tokens')) is int
            and 0 < usage['completion_tokens'] <= output_limit
            and isinstance(details, dict) and type(details.get('reasoning_tokens')) is int
            and 0 < details['reasoning_tokens'] <= usage['completion_tokens'])
    return (verified_reasoning and (choice['finish_reason'] == 'stop'
            or details['reasoning_tokens'] == usage['completion_tokens'] == output_limit))


def inference_coverage(rows, model):
    """Count validated fixed-model responses separately from request attempts.

    Semantic verdict failure or truncation can still prove actual inference.
    Connection errors and unverified model/usage metadata cannot.
    """
    def received(row):
        if row.get('model') != model:
            return False
        for entry in row.get('ledger', []):
            usage, response = entry.get('usage'), entry.get('response')
            if (not isinstance(usage, dict) or not isinstance(response, dict)
                    or response.get('model') != model):
                continue
            if any(type(usage.get(k)) is not int or usage[k] <= 0 for k in ('input_tokens', 'output_tokens')):
                continue
            raw = response.get('usage') or {}
            if (not isinstance(raw, dict)
                    or type(raw.get('prompt_tokens')) is not int
                    or type(raw.get('completion_tokens')) is not int
                    or usage['input_tokens'] != entry.get('input_tokens')
                    or type(entry.get('output_limit')) is not int
                    or usage['output_tokens'] > entry['output_limit']
                    or raw.get('prompt_tokens') != usage['input_tokens']
                    or raw.get('completion_tokens') != usage['output_tokens']):
                continue
            if valid_response_envelope(response, entry['output_limit']):
                return True
        return False

    missing = [row['id'] for row in rows if not received(row)]
    return dict(requested_samples=sum(type(row.get('calls')) is int and row['calls'] > 0 for row in rows),
                validated_response_samples=len(rows) - len(missing), no_validated_response_ids=missing)


def _cost(rows):
    known, unknown, calls = 0, 0, 0
    input_tokens = output_tokens = 0
    unknown_calls = 0
    for row in rows:
        if type(row.get('calls')) is int and row['calls'] >= 0:
            calls += row['calls']
        else:
            unknown_calls += 1
        usage = row.get('usage')
        if (not isinstance(usage, dict) or any(type(usage.get(k)) is not int or usage[k] < 0
                                               for k in ('input_tokens', 'output_tokens'))):
            unknown += 1
        else:
            input_tokens += usage['input_tokens']
            output_tokens += usage['output_tokens']
            known += usage['input_tokens'] + usage['output_tokens']
    return dict(calls=calls if not unknown_calls else None, known_calls=calls,
                unknown_call_records=unknown_calls, known_tokens=known, known_input_tokens=input_tokens,
                known_output_tokens=output_tokens, unknown_usage_records=unknown,
                total_tokens=known if not unknown else None)


def evaluate(records, predictions, labels):
    labels = validate_labels(labels)
    ids = [r['id'] for r in records]
    if not records or len(ids) != len(set(ids)):
        raise ValueError('Evaluation needs nonempty records with unique IDs')
    outputs = {r['id']: r for r in predictions}
    if len(outputs) != len(predictions) or set(outputs) - set(ids):
        raise ValueError('Duplicate or unexpected prediction IDs')
    confusion = {label: dict.fromkeys([*labels, '__failed__'], 0) for label in labels}
    failures, correct, costs, upstream = 0, 0, [], []
    for row in records:
        truth = row.get('truth')
        if not isinstance(truth, str) or truth not in labels:
            raise ValueError('Each evaluation record needs one explicit truth label')
        output = outputs.get(row['id'], dict(id=row['id'], status='missing', calls=None, usage=None))
        predicted = (output.get('prediction') or {}).get('label') if output.get('status') == 'ok' else None
        if not isinstance(predicted, str) or predicted not in labels:
            predicted = '__failed__'
            failures += 1
        correct += predicted == truth
        confusion[truth][predicted] += 1
        costs.append(output)
        # Missing upstream accounting is unknown, never assumed free.
        upstream.append(output.get('upstream_cost') or {})
    per_class = {}
    for label in labels:
        tp = confusion[label][label]
        support = sum(confusion[label].values())
        predicted = sum(row[label] for row in confusion.values())
        precision = tp / predicted if predicted else 0.0
        recall = tp / support if support else 0.0
        per_class[label] = dict(precision=precision, recall=recall,
                               f1=2*precision*recall/(precision+recall) if precision+recall else 0.0,
                               support=support)
    final_cost, upstream_cost = _cost(costs), _cost(upstream)
    total = None if final_cost['total_tokens'] is None or upstream_cost['total_tokens'] is None else final_cost['total_tokens'] + upstream_cost['total_tokens']
    return dict(samples=len(records), failures=failures, accuracy=correct/len(records),
                macro_f1=sum(p['f1'] for p in per_class.values())/len(labels),
                per_class=per_class, confusion_matrix=confusion, cost=final_cost,
                upstream_cost=upstream_cost, all_calls_total_tokens=total,
                evaluation_scope='development unless an independently frozen test set is supplied')


def evaluate_label_sets(records, predictions, labels):
    """Score one predicted label against each record's authoritative truth set.

    Every annotated record stays in the denominator, including missing/failed
    outputs. Empty truth sets require label_status='unlabeled'; these records
    retain failure/cost accounting but have no positive or negative truth.
    Per-class metrics compare prediction singletons with complete supplied
    annotation sets, so set hit rate is not full multilabel recovery accuracy.
    """
    labels = validate_labels(labels)
    if not records or any(not isinstance(r, dict) or not isinstance(r.get('id'), str)
                          or not r['id'].strip() for r in records):
        raise ValueError('Evaluation needs nonempty records with nonempty string IDs')
    ids = [r['id'] for r in records]
    if len(ids) != len(set(ids)):
        raise ValueError('Evaluation record IDs must be unique')
    if any(not isinstance(r, dict) or not isinstance(r.get('id'), str)
           or not r['id'].strip() for r in predictions):
        raise ValueError('Prediction IDs must be nonempty strings')
    outputs = {r['id']: r for r in predictions}
    if len(outputs) != len(predictions) or set(outputs) - set(ids):
        raise ValueError('Duplicate or unexpected prediction IDs')

    truths = {}
    for row in records:
        values = row.get('truth_labels')
        if (not isinstance(values, list) or any(not isinstance(v, str) or v not in labels for v in values)
                or len(values) != len(set(values))):
            raise ValueError('Each record needs an explicit list of unique valid truth labels')
        if (not values and row.get('label_status') != 'unlabeled'
                or values and row.get('label_status') == 'unlabeled'):
            raise ValueError('Empty truth sets require explicit unlabeled status, and annotated sets cannot be unlabeled')
        if 'no_target' in values and len(values) != 1:
            raise ValueError('no_target cannot coexist with vulnerability truth labels')
        scalar = row.get('truth')
        if scalar is not None and (not isinstance(scalar, str) or scalar not in values):
            raise ValueError('Scalar truth must agree with the authoritative truth_labels set')
        truths[row['id']] = set(values)

    counts = {label: dict(support=0, predicted=0, true_positives=0) for label in labels}
    failure_counts = dict(missing=0, non_ok=0, invalid_prediction=0)
    failure_ids, unlabeled_ids, costs, upstream = [], [], [], []
    hits = annotated_failures = multilabel_samples = 0
    partial_ids, partial_entries = [], []
    for row in records:
        identifier, truth = row['id'], truths[row['id']]
        output = outputs.get(identifier, dict(id=identifier, status='missing', calls=None, usage=None))
        prediction = output.get('prediction')
        predicted = prediction.get('label') if isinstance(prediction, dict) else None
        failure = ('missing' if identifier not in outputs else 'non_ok' if output.get('status') != 'ok'
                   else 'invalid_prediction' if not isinstance(predicted, str) or predicted not in labels else None)
        if failure is not None:
            failure_counts[failure] += 1
            failure_ids.append(identifier)
            predicted = None
        costs.append(output)
        upstream.append(output['upstream_cost'] if isinstance(output.get('upstream_cost'), dict) else {})
        # This sidecar only counts observed ledger usage from rows whose full
        # usage is unknown. It never fills an unknown total or double-counts a
        # fully accounted row, and reservations/input estimates are not usage.
        ledger = output.get('ledger')
        if _cost([output])['unknown_usage_records'] and isinstance(ledger, list) and ledger:
            partial_ids.append(identifier)
            partial_entries.extend(dict(calls=1, usage=e.get('usage') if isinstance(e, dict) else None)
                                   for e in ledger)
        if not truth:
            unlabeled_ids.append(identifier)
            continue
        annotated_failures += failure is not None
        multilabel_samples += len(truth) > 1
        hits += predicted in truth
        for label in truth:
            counts[label]['support'] += 1
        if predicted is not None:
            counts[predicted]['predicted'] += 1
            counts[predicted]['true_positives'] += predicted in truth

    annotated = len(records) - len(unlabeled_ids)
    per_class = {}
    for label, values in counts.items():
        tp, support, predicted = values['true_positives'], values['support'], values['predicted']
        precision = tp / predicted if predicted else 0.0
        recall = tp / support if support else 0.0
        per_class[label] = dict(values, false_positives=predicted - tp, false_negatives=support - tp,
            precision=precision, recall=recall,
            f1=2 * precision * recall / (precision + recall) if precision + recall else 0.0)
    true_positives = sum(p['true_positives'] for p in per_class.values())
    predicted_count = sum(p['predicted'] for p in per_class.values())
    truth_count = sum(p['support'] for p in per_class.values())
    micro_precision = true_positives / predicted_count if predicted_count else 0.0
    micro_recall = true_positives / truth_count if truth_count else 0.0
    micro_f1 = (2 * micro_precision * micro_recall / (micro_precision + micro_recall)
                if micro_precision + micro_recall else 0.0)
    final_cost, upstream_cost, partial_cost = _cost(costs), _cost(upstream), _cost(partial_entries)
    total = (None if final_cost['total_tokens'] is None or upstream_cost['total_tokens'] is None
             else final_cost['total_tokens'] + upstream_cost['total_tokens'])
    return dict(samples=len(records), annotated_samples=annotated,
                unlabeled_samples=len(unlabeled_ids), unlabeled_ids=unlabeled_ids,
                annotated_coverage=annotated / len(records), multilabel_samples=multilabel_samples,
                failures=len(failure_ids), failure_ids=failure_ids, failure_counts=failure_counts,
                annotated_failures=annotated_failures, set_hits=hits, set_hit_denominator=annotated,
                set_hit_rate=hits / annotated if annotated else None,
                macro_f1=sum(p['f1'] for p in per_class.values()) / len(labels) if annotated else None,
                per_class=per_class, micro_precision=micro_precision if annotated else None,
                micro_recall=micro_recall if annotated else None, micro_f1=micro_f1 if annotated else None,
                single_label_micro_recall_ceiling=annotated / truth_count if truth_count else None,
                cost=final_cost, upstream_cost=upstream_cost, all_calls_total_tokens=total,
                ledger_known_partial_cost=dict(sample_ids=partial_ids,
                    known_tokens=partial_cost['known_tokens'],
                    known_input_tokens=partial_cost['known_input_tokens'],
                    known_output_tokens=partial_cost['known_output_tokens'],
                    known_usage_entries=len(partial_entries) - partial_cost['unknown_usage_records'],
                    unknown_usage_entries=partial_cost['unknown_usage_records']),
                scoring_scope='All annotated records, including failed or missing outputs; unlabeled records are unscored.',
                metric_limitations=[
                    'Set hit rate asks whether the single prediction belongs to the supplied truth set; it is not exact label-set accuracy.',
                    'Per-class and micro metrics compare prediction singletons with annotation sets; full micro recall is impossible when any truth set has multiple labels.',
                    'False positives are relative to supplied annotations, which may not enumerate every vulnerability.',
                    'Macro F1 averages every configured label, including labels with zero annotated support.',
                    'Ledger-known partial cost is separate from aggregate cost and does not establish complete token usage.',
                ],
                evaluation_scope='development unless an independently frozen test set is supplied')


def compare(records, runs, labels):
    """Require identical material, model and output cap for paired comparisons."""
    expected = {r['id'] for r in records}
    reference = None
    bounded_budget = None
    reports = {}
    if not runs:
        raise ValueError('No comparison runs supplied')
    for mode, rows in runs.items():
        if any(r.get('mode') != mode for r in rows):
            raise ValueError('Prediction mode does not match comparison method')
        if {r['id'] for r in rows} != expected or len(rows) != len(expected):
            raise ValueError('Every method must report all samples, including failures')
        configurations = {(r.get('model'), r.get('output_limit'), r.get('labels_sha256'), r.get('tokenizer_sha256')) for r in rows}
        if len(configurations) != 1:
            raise ValueError('All samples must use one fixed classifier configuration')
        signature = {r['id']: (r.get('material_sha256'), r.get('model'), r.get('output_limit'),
                               r.get('labels_sha256'), r.get('tokenizer_sha256')) for r in rows}
        if any(any(v is None for v in signature[i]) for i in signature):
            raise ValueError('Missing comparison configuration')
        if reference is not None and signature != reference:
            raise ValueError('Comparison model, materials or output limit differ')
        reference = signature
        if any(r['labels_sha256'] != digest(labels) for r in rows):
            raise ValueError('Evaluation labels differ from classifier labels')
        if mode != 'full':
            budgets = {r.get('input_budget') for r in rows}
            if len(budgets) != 1 or None in budgets or (bounded_budget is not None and budgets != bounded_budget):
                raise ValueError('Budget-constrained methods must use the same input budget')
            bounded_budget = budgets
        reports[mode] = evaluate(records, rows, labels)
    return reports
