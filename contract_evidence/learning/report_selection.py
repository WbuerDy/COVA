"""Group-held-out selection among previously evidenced contract report families."""
from collections import Counter
from copy import deepcopy
from itertools import product

import numpy as np

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILY_MAP


def family(category):
    return 'uninitialized_storage' if category == 'SWC-109' else SMARTBUGS_FAMILY_MAP.get(category, category)


def primary_report(report, selected):
    """Keep selected families' original findings intact in the principal report."""
    if not selected <= {family(c) for c in report['retained']}:
        raise ValueError('Selected family lacks an existing finding')
    result = deepcopy(report)
    for category in report['retained']:
        if family(category) not in selected:
            result.setdefault('secondary_findings', {})[category] = result['findings'].pop(category)
            result['retained'].remove(category)
            if category not in result['unconfirmed']:
                result['unconfirmed'].append(category)
            result['pending'].setdefault(category, {'reason': 'secondary_report_priority'})
    return result


def _design(category, features, vocabulary, interaction_indices):
    indicators = [float(c == category) for c in vocabulary]
    return [1., *indicators, *features,
            *(active * features[i] for active in indicators for i in interaction_indices)]


def _sigmoid(x):
    return 1. / (1. + np.exp(-np.clip(x, -35., 35.)))


def fit(cases, labels, groups, method, interaction_indices=()):
    """Fit on this partition only. Cases map family names to finite numeric features."""
    if method not in {'frequency', 'evidence'} or cases.keys() != labels.keys() or cases.keys() != groups.keys():
        raise ValueError('Invalid training method or roster')
    group_sizes = Counter(groups.values())
    support, hits = Counter(), Counter()
    rows = []
    for cid in sorted(cases):
        weight = 1. / group_sizes[groups[cid]]
        for category, values in sorted(cases[cid].items()):
            target = float(category in labels[cid])
            rows.append((category, values, target, weight))
            support[category] += weight
            hits[category] += weight * target
    vocabulary = sorted(support)
    frequencies = {c: (hits[c] + 1) / (support[c] + 2) if hits[c] else 0. for c in vocabulary}
    model = dict(method=method, frequencies=frequencies, vocabulary=vocabulary,
                 interaction_indices=list(interaction_indices))
    if method == 'frequency' or not any(frequencies.values()):
        return model
    matrix = np.array([_design(c, v, vocabulary, interaction_indices) for c, v, _, _ in rows], dtype=float)
    targets = np.array([y for _, _, y, _ in rows])
    weights = np.array([w for _, _, _, w in rows])
    if not np.isfinite(matrix).all():
        raise ValueError('Non-finite report features')
    # The intercept has a weak symmetric prior, also keeping single-class folds finite.
    ridge = np.ones(matrix.shape[1])
    ridge[0] = .01
    coef = np.zeros_like(ridge)
    for _ in range(40):
        probs = _sigmoid(matrix @ coef)
        slope = matrix.T @ (weights * (probs - targets)) + ridge * coef
        hessian = (matrix.T * (weights * probs * (1 - probs))) @ matrix + np.diag(ridge)
        delta = np.linalg.solve(hessian, slope)
        # Standard damped Newton step for a penalized logistic objective.
        old_loss = np.sum(weights * (np.logaddexp(0., matrix @ coef) - targets * (matrix @ coef))) + .5 * (ridge @ coef**2)
        step = 1.
        while step > 1e-7:
            proposed = coef - step * delta
            scores = matrix @ proposed
            loss = np.sum(weights * (np.logaddexp(0., scores) - targets * scores)) + .5 * (ridge @ proposed**2)
            if loss <= old_loss + 1e-12:
                break
            step *= .5
        coef -= step * delta
        if max(abs(step * delta)) < 1e-7:
            break
    model['coefficients'] = coef.tolist()
    return model


def predict(case, model):
    probabilities = {}
    for category, values in sorted(case.items()):
        score = model['frequencies'].get(category, 0.)
        if score and model['method'] == 'evidence':
            vector = _design(category, values, model['vocabulary'], model['interaction_indices'])
            score = float(_sigmoid(np.dot(vector, model['coefficients'])))
        probabilities[category] = score
    return probabilities


def choose(probabilities, threshold):
    absolute, relative = threshold
    cutoff = max(absolute, relative * max(probabilities.values(), default=0.))
    return {c for c, score in probabilities.items() if score > 0 and score >= cutoff}


def _subset(rows, ids):
    return {cid: rows[cid] for cid in ids}


def _threshold(scores, truth, groups):
    sizes = Counter(groups[cid] for cid in scores)
    def objective(threshold):
        exact = hits = reported = gold = 0.
        for cid, probabilities in scores.items():
            selected = choose(probabilities, threshold)
            weight = 1. / sizes[groups[cid]]
            actual = truth[cid]
            exact += weight * (selected == actual)
            hits += weight * len(selected & actual)
            reported += weight * len(selected)
            gold += weight * len(actual)
        return (round(exact, 10), round(2 * hits / (reported + gold), 10) if reported + gold else 0.,
                round(hits, 10), *threshold)
    return max(product((.1, .2, .3, .4, .5), (0., .5, .8, 1.)), key=objective)


def outer_fold(cases, truth, groups, folds, held_out, method, interaction_indices=()):
    """Calibrate only on inner out-of-project predictions. Return outer scores and receipt."""
    if not cases.keys() == truth.keys() == groups.keys() == folds.keys():
        raise ValueError('Feature, truth and fold rosters differ')
    group_fold = {}
    for cid, group in groups.items():
        if group_fold.setdefault(group, folds[cid]) != folds[cid]:
            raise ValueError('Project group crosses folds')
    levels = set(folds.values())
    if held_out not in levels or len(levels) < 3:
        raise ValueError('Nested selection requires at least three folds')
    train_ids = sorted(k for k in cases if folds[k] != held_out)
    test_ids = sorted(set(cases) - set(train_ids))
    def train(ids):
        return fit(_subset(cases, ids), _subset(truth, ids), _subset(groups, ids), method, interaction_indices)
    inner, calibration = [], {}
    for fold in sorted(levels - {held_out}):
        fitting = [k for k in train_ids if folds[k] != fold]
        validation = [k for k in train_ids if folds[k] == fold]
        model = train(fitting)
        calibration.update({cid: predict(cases[cid], model) for cid in validation})
        inner.append(dict(fold=fold, train_ids=fitting, test_ids=validation))
    threshold = _threshold(calibration, _subset(truth, train_ids), _subset(groups, train_ids))
    model = train(train_ids)
    scores = {cid: predict(cases[cid], model) for cid in test_ids}
    return scores, dict(fold=held_out, train_ids=train_ids, test_ids=test_ids, inner=inner, threshold=list(threshold),
                        model=model)


def refit(cases, truth, groups, heldout_scores, method, interaction_indices=()):
    """Model for subsequent unseen projects. Its threshold uses only prior out-of-fold scores."""
    if cases.keys() != heldout_scores.keys():
        raise ValueError('Incomplete cross-fitted calibration')
    return dict(model=fit(cases, truth, groups, method, interaction_indices),
                threshold=list(_threshold(heldout_scores, truth, groups)))
