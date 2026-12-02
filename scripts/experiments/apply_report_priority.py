"""Apply the fitted DAppSCAN frequency profile to existing single-source principal findings."""
import argparse
from hashlib import sha256
import json
import math
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.learning import report_selection as rank
from scripts.experiments.run_no_effect_review import _write


def read(path):
    data = path.read_bytes()
    return json.loads(data), sha256(data).hexdigest()


def validate_evidence(value, snapshot):
    if isinstance(value, list):
        for item in value:
            validate_evidence(item, snapshot)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in {'snapshot', 'snapshot_id', 'callee_snapshot', 'source_snapshot'}:
                if item != snapshot and item != [snapshot]:
                    raise ValueError('Finding cites a different source snapshot')
            else:
                validate_evidence(item, snapshot)


def select(reports, full, heldout, known_ids=None):
    identifiers, outputs, decisions = set(), [], []
    for row in reports:
        cid, retained = row['id'], row['retained']
        if (cid in identifiers or set(retained) != row['findings'].keys() or len(set(retained)) != len(retained)
                or set(retained).intersection(row['unconfirmed']) or len(row['snapshots']) != 1):
            raise ValueError('Expected distinct reports with consistent findings and one source snapshot')
        identifiers.add(cid)
        snapshot = row['snapshots'][0]
        if not isinstance(snapshot, str) or not re.fullmatch(r'[0-9a-f]{64}', snapshot):
            raise ValueError('Invalid report source digest')
        validate_evidence(row['findings'], snapshot)
        validate_evidence(row.get('secondary_findings', {}), snapshot)
        by_id = (known_ids or {}).get(cid)
        if by_id and snapshot in heldout and by_id[0] != heldout[snapshot][0]:
            raise ValueError('Contract ID and source snapshot belong to different held-out groups')
        fold, artifact = heldout.get(snapshot, by_id or (None, full))
        model = artifact['model']
        if model['method'] != 'frequency' or any(not math.isfinite(p) or not 0 <= p <= 1 for p in model['frequencies'].values()):
            raise ValueError('Expected a frequency-only principal report profile')
        threshold = artifact['threshold']
        if len(threshold) != 2 or not all(0 <= t <= 1 for t in threshold):
            raise ValueError('Invalid probability thresholds')
        probabilities = rank.predict({rank.family(c): () for c in retained}, model)
        selected = rank.choose(probabilities, threshold)
        outputs.append(rank.primary_report(row, selected))
        decisions.append(dict(id=cid, snapshot=snapshot, fold=fold, scores=probabilities, threshold=threshold))
    return outputs, decisions


def run(reports_path, profile, groups_path, output):
    full, full_hash = read(profile/'refit.json')
    training, training_hash = read(profile/'training.json')
    groups, groups_hash = read(groups_path)
    protocol = full['protocol']
    if (protocol != training['protocol'] or protocol.get('arm') != 'frequency'
            or groups_hash != protocol['inputs_sha256']['groups']):
        raise ValueError('Model, fold record and project roster do not match')
    levels = {record['fold']: record for record in training['folds']}
    heldout, by_id, group_folds = {}, {}, {}
    roster = {r['id'] for r in groups['records']}
    if len(roster) != len(groups['records']) or set(levels) != {r['fold'] for r in groups['records']} or len(levels) != len(training['folds']):
        raise ValueError('Duplicate or missing folds or contracts')
    for fold, record in levels.items():
        test = {r['id'] for r in groups['records'] if r['fold'] == fold}
        if set(record['test_ids']) != test or set(record['train_ids']) != roster-test:
            raise ValueError('Training or test membership differs from project roster')
    for row in groups['records']:
        fold = row['fold']
        record = levels[fold]
        if group_folds.setdefault(row['group'], fold) != fold or row['snapshot'] in heldout:
            raise ValueError('Invalid held-out model assignment')
        heldout[row['snapshot']] = by_id[row['id']] = fold, record
    reports, input_hash = read(reports_path)
    outputs, decisions = select(reports, full, heldout, by_id)
    _write(output, {'reports.json': outputs, 'decisions.json': decisions, 'protocol.json': dict(
        model_sha256=full_hash, fit_records_sha256=training_hash, group_sha256=groups_hash, reports_sha256=input_hash,
        input_contracts=len(reports), original_snapshots=sum(d['snapshot'] in heldout for d in decisions))}, output.exists())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reports', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--profile', type=Path, default=ROOT/'work/dappscan-local-review-20261121/frequency')
    parser.add_argument('--groups', type=Path, default=ROOT/'work/dappscan-local-review-20261121/groups.json')
    args = parser.parse_args()
    run(args.reports, args.profile, args.groups, args.output)
