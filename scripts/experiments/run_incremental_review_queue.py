"""Prioritize previously unconfirmed, source-anchored families within fixed review budgets."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.learning import report_selection as rank
from scripts.experiments.report_selection_inputs import INTERACTIONS
from scripts.experiments import run_report_selection as experiment


def remaining(triage, complete):
    result = {}
    for cid, features in triage.items():
        known = {rank.family(c) for c in complete[cid]['retained']}
        result[cid] = {cat: values for cat, values in features.items() if cat not in known}
    return result


def ranked(scores, limit):
    return sorted((c for c, p in scores.items() if p > 0.), key=lambda c: (-scores[c], c))[:limit]


def run(output):
    _, triage, positions, records, panels = experiment.prepare()
    complete = panels['complete']
    cases = remaining(triage, complete)
    manifest = experiment.index(experiment.load(experiment.GOLD, '2f36ee7dc5d434e6328655caeec4603af23324ccfd7d4c2e6d0d7e454eeb482b')['records'])
    protocol_path = experiment.EXPERIMENT/'review-queue/incremental-protocol.md'
    for method in ('frequency', 'evidence'):
        rows, receipts = [], []
        for fold in sorted({r['fold'] for r in records.values()}):
            train = sorted(k for k, r in records.items() if r['fold'] != fold)
            test = sorted(set(records) - set(train))
            groups = {k: records[k]['group'] for k in train}
            if set(groups.values()) & {records[k]['group'] for k in test}:
                raise ValueError('Related project in train and test')
            if any(records[k]['snapshot'] != manifest[k]['snapshot_id'] for k in train):
                raise ValueError('Training truth belongs to another source')
            labels = {k: {rank.family(c) for c in manifest[k]['truth_labels']} for k in train}
            model = rank.fit({k: cases[k] for k in train}, labels, groups, method, INTERACTIONS)
            receipts.append(dict(fold=fold, train_ids=train, test_ids=test, model=model))
            for cid in test:
                scores = rank.predict(cases[cid], model)
                rows.append(dict(id=cid, snapshot=records[cid]['snapshot'], eligible=sorted(cases[cid]),
                                 prior=sorted({rank.family(c) for c in complete[cid]['retained']}),
                                 ranked=[dict(family=c, probability=scores[c], sites=positions[cid][c])
                                         for c in ranked(scores, 3)]))
        experiment.save(output/(method + '.json'), dict(
            folds=receipts, records=sorted(rows, key=lambda r: r['id']), method=method,
            protocol_sha256=sha256(protocol_path.read_bytes()).hexdigest(),
            code_sha256={p.name: sha256(p.read_bytes()).hexdigest() for p in
                         (Path(__file__), Path(rank.__file__), Path(experiment.__file__),
                          Path(__file__).with_name('report_selection_inputs.py'))},
            inputs_sha256={k: v[1] for k, v in experiment.FILES.items()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=experiment.EXPERIMENT/'incremental-queue')
    run(parser.parse_args().output)
