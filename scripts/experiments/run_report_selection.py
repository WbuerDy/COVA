"""Cross-fit principal report selection, frequency baseline and a source-anchored review queue."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.learning import report_selection as rank
from scripts.experiments.report_selection_inputs import extract, SCHEMA, INTERACTIONS
from scripts.experiments.run_no_effect_review import _write

PREVIOUS = ROOT / 'work/dappscan-recall-20261121'
EXPERIMENT = ROOT / 'work/dappscan-local-review-20261121'
GOLD = ROOT / 'datasets/prepared-full-20261030/DAppSCAN/manifest.json'
FILES = {
    'cards': (PREVIOUS / 'complete/dappscan/candidates.json', 'edc3b2a2eabca22a61197ba11caae4403e9303b5e218e4a1b47d96887cd10476'),
    'complete': (PREVIOUS / 'complete/dappscan/reports.json', 'c7f14158b18df5417f75f3f3226a75bea025df6ba99eb5f2972f8f125f1b6863'),
    'reviewed': (PREVIOUS / 'dappscan/reports.json', 'b8f3a4f67804e3245064c86fb20b2383aefe545fc71627793b3ae9881b273f3d'),
    'corroborated': (PREVIOUS / 'source-review/corroborated/dappscan/reports.json', '62bbfa5349c7259be7f63e1e58366dc835cceeaf4f6c741abedd801e27bab5e0'),
    'sites': (PREVIOUS / 'complete/dappscan/review-sites.json', '3f229b3c6882732ade0deb34ffc89015b5fd0da3ac2c9d0c9e8946e245544ee6'),
    'decisions': (PREVIOUS / 'source-review/audit/decisions.json', 'c295dd487b5a86c969e3ac2056b34600d094ff48f54fe596d069e7488704be9a'),
    'groups': (EXPERIMENT / 'groups.json', '4560ef5eb7e8d12bede4fc0dc9f08f374e8cc36aeaeea1cccbb279acb86f281f')
}


def load(path, expected):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f'Unexpected file digest for {path}')
    return json.loads(raw)


def index(rows):
    result = {r['id']: r for r in rows}
    if len(rows) != len(result):
        raise ValueError('Duplicate case')
    return result


def prepare():
    bound = {key: load(*item) for key, item in FILES.items()}
    records = index(bound.pop('groups')['records'])
    sites = bound.pop('sites')
    panels = {key: index(rows) for key, rows in bound.items()}
    if any(rows.keys() != records.keys() for rows in [sites, *panels.values()]):
        raise ValueError('Experiment inputs differ in roster')
    primary, triage, locations = {}, {}, {}
    for cid, record in records.items():
        cards, complete, reviewed, corroborated, decisions = (
            panels[k][cid] for k in ('cards', 'complete', 'reviewed', 'corroborated', 'decisions'))
        raw = load(ROOT / cards['input'], cards['input_sha256'])
        if raw['id'] != cid or sha256(raw['source'].encode()).hexdigest() != raw['snapshot_id'] or raw['snapshot_id'] != record['snapshot']:
            raise ValueError('Invalid masked source')
        vectors, anchors = extract(raw, cards, complete, reviewed, corroborated, sites[cid], decisions)
        primary[cid] = {cat: vectors[cat] for cat in sorted({rank.family(c) for c in complete['retained']})}
        triage[cid] = {cat: v for cat, v in vectors.items() if anchors[cat]}
        locations[cid] = anchors
    return primary, triage, locations, records, panels


def save(path, obj):
    if path.is_file():
        if json.loads(path.read_bytes()) != obj:
            raise ValueError('Replay differs: ' + str(path))
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('x') as out:
            json.dump(obj, out, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
            out.write('\n')


def run(output):
    primary, triage, locations, records, panels = prepare()
    labels = index(load(GOLD, '2f36ee7dc5d434e6328655caeec4603af23324ccfd7d4c2e6d0d7e454eeb482b')['records'])
    if labels.keys() != records.keys() or any(labels[k]['snapshot_id'] != records[k]['snapshot'] for k in records):
        raise ValueError('Labels do not cover frozen snapshots')
    truth = {k: {rank.family(c) for c in r['truth_labels']} for k, r in labels.items()}
    folds = {k: r['fold'] for k, r in records.items()}
    groups = {k: r['group'] for k, r in records.items()}
    code = [Path(__file__), Path(rank.__file__), Path(__file__).with_name('report_selection_inputs.py'),
            EXPERIMENT/'protocol.md']
    binding = {f.name: sha256(f.read_bytes()).hexdigest() for f in code}
    for arm, method, cases in [('frequency', 'frequency', primary), ('evidence-ranked', 'evidence', primary),
                               ('review-queue', 'evidence', triage)]:
        directory = output / arm
        scores, selected, receipts = {}, {}, []
        for fold in sorted(set(folds.values())):
            heldout, receipt = rank.outer_fold(cases, truth, groups, folds, fold, method, INTERACTIONS)
            scores.update(heldout)
            selected.update({k: rank.choose(values, receipt['threshold']) for k, values in heldout.items()})
            receipts.append(receipt)
        protocol = dict(schema='group-held-out-report-selection-v1', arm=arm,
                        inputs_sha256={k: v[1] for k, v in FILES.items()}, code_sha256=binding,
                        gold_sha256='2f36ee7dc5d434e6328655caeec4603af23324ccfd7d4c2e6d0d7e454eeb482b',
                        features=list(SCHEMA), family_interactions=[SCHEMA[i] for i in INTERACTIONS])
        save(directory/'training.json', dict(folds=receipts, protocol=protocol))
        save(directory/'scores.json', scores)
        save(directory/'refit.json', dict(protocol=protocol, **rank.refit(cases, truth, groups, scores, method, INTERACTIONS)))
        if arm == 'review-queue':
            queue = [dict(id=k, snapshot=records[k]['snapshot'], eligible=sorted(cases[k]),
                          selected={c: locations[k][c] for c in sorted(selected[k])}) for k in sorted(records)]
            save(directory/'queue.json', queue)
        else:
            reports = [rank.primary_report(panels['complete'][k], selected[k]) for k in sorted(records)]
            publication = directory/'dappscan'
            _write(publication, {'reports.json': reports, 'candidates.json': list(panels['cards'].values()),
                                 'protocol.json': protocol}, publication.exists())
        print(arm, len(scores), 'records', sum(map(len, cases.values())), 'eligible,', sum(map(len, selected.values())), 'selected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=EXPERIMENT)
    run(parser.parse_args().output)
